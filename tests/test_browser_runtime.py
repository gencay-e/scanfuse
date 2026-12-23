from collections.abc import Iterator
from contextlib import contextmanager
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Thread

from playwright.sync_api import sync_playwright

from scanfuse.engine import ScanfuseEngine
from scanfuse.models import Evidence, Finding

# Records every Content-Security-Policy violation of the page, from before its first script runs.
_RECORD_CSP_VIOLATIONS = """
window.cspViolations = [];
document.addEventListener('securitypolicyviolation', event => {
  window.cspViolations.push(event.violatedDirective + ' ' + event.blockedURI);
});
"""


class _QuietHandler(SimpleHTTPRequestHandler):
    def log_message(self, format: str, *args: object) -> None:
        return


@contextmanager
def _local_http_root(directory: Path) -> Iterator[str]:
    handler = partial(_QuietHandler, directory=str(directory))
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        host, port = server.server_address[:2]
        yield f"http://{host!s}:{port}"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def test_report_browser_controls_and_untrusted_input(tmp_path):
    payload = '<img src="https://example.test/track" onerror="window.injected=1"><script>window.injected=1</script>'
    engine = ScanfuseEngine(str(tmp_path))
    engine.export_findings([
        Finding(title="Unsafe " + payload, severity="High", description=payload, source_tool="test",
                evidence=[Evidence(type="raw", data=payload)]),
        Finding(title="Low finding", severity="Low", description="Safe", source_tool="test",
                references=["https://example.test/" + "x" * 200],
                evidence=[Evidence(type="raw", data="x" * 200)]),
    ])
    with sync_playwright() as p:
        edge = Path("C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe")
        browser = p.chromium.launch(executable_path=str(edge) if edge.exists() else None)
        try:
            page = browser.new_page()
            page.add_init_script(_RECORD_CSP_VIOLATIONS)
            requests = []
            errors = []
            console_errors = []
            page.on("pageerror", lambda error: errors.append(str(error)))
            page.on("console", lambda message: console_errors.append(message.text) if message.type == "error" else None)
            page.on("request", lambda request: requests.append(request.url) if request.url.startswith(("http:", "https:")) else None)
            page.goto((tmp_path / "report.html").as_uri())
            assert page.locator(".finding-block").count() == 2
            page.set_viewport_size({"width": 320, "height": 800})
            assert page.evaluate("document.documentElement.scrollWidth") == 320
            assert page.locator("pre").last.evaluate("el => el.scrollWidth > el.clientWidth")
            assert page.evaluate("window.injected") is None
            assert page.locator("script").count() == 1
            for theme in ["light", "dark"]:
                page.select_option("#reportTheme", theme)
                assert page.evaluate("document.documentElement.dataset.theme") == theme
                expected = "rgb(255, 255, 255)" if theme == "light" else "rgb(13, 17, 23)"
                assert page.locator("body").evaluate("element => getComputedStyle(element).backgroundColor") == expected
            page.select_option("#reportTheme", "system")
            assert page.evaluate("document.documentElement.dataset.theme") is None
            for scheme, expected in [("dark", "rgb(13, 17, 23)"), ("light", "rgb(255, 255, 255)")]:
                page.emulate_media(color_scheme=scheme)
                assert page.locator("body").evaluate("element => getComputedStyle(element).backgroundColor") == expected
            overview = page.locator('li:visible > a[href^="#"]')
            assert overview.count() == 2
            page.select_option("#filterSeverity", "High")
            assert page.locator(".finding-block:visible").count() == 1
            assert overview.count() == 1
            assert page.locator("#filterCount").inner_text() == "1 of 2 findings"
            page.fill("#searchTitle", "missing")
            assert page.locator(".finding-block:visible").count() == 0
            assert overview.count() == 0
            page.fill("#searchTitle", "Unsafe")
            assert page.locator(".finding-block:visible").count() == 1
            assert requests == []
            assert errors == []
            assert page.evaluate("window.cspViolations") == []
            assert console_errors == []

            # The policy is enforced and the check above sees violations: a script added later is blocked.
            page.evaluate("""() => {
              const script = document.createElement('script');
              script.textContent = 'window.injected = 2';
              document.body.appendChild(script);
            }""")
            page.wait_for_function("window.cspViolations.length > 0", timeout=5000)
            assert page.evaluate("window.injected") is None
            assert page.evaluate("window.cspViolations") == ["script-src-elem inline"]

            # file:// uses an opaque origin where Chromium is not required to persist localStorage across reloads.
            with _local_http_root(tmp_path) as base_url:
                external_requests = []
                http_page = browser.new_page()
                http_page.add_init_script(_RECORD_CSP_VIOLATIONS)
                http_page.on("pageerror", lambda error: errors.append(str(error)))
                http_page.on(
                    "request",
                    lambda request: external_requests.append(request.url)
                    if request.url.startswith(("http:", "https:")) and not request.url.startswith(base_url)
                    else None,
                )
                http_page.goto(f"{base_url}/report.html")
                for theme in ["light", "dark"]:
                    http_page.select_option("#reportTheme", theme)
                    http_page.reload()
                    assert http_page.locator("#reportTheme").input_value() == theme
                    assert http_page.evaluate("localStorage.getItem('scanfuse.report.theme')") == theme
                http_page.select_option("#reportTheme", "system")
                http_page.reload()
                assert http_page.locator("#reportTheme").input_value() == "system"
                assert http_page.evaluate("localStorage.getItem('scanfuse.report.theme')") is None
                assert external_requests == []
                assert errors == []
                assert http_page.evaluate("window.cspViolations") == []
        finally:
            browser.close()
