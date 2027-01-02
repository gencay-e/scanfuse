"""Write the licenses of the packages bundled into the standalone program.

Run inside the build environment: `uv run python tools/third_party_licenses.py > THIRD_PARTY_LICENSES.txt`.
Walks the runtime requirements of scanfuse (no extras) and prints name, version, license and
the license files shipped in each package's metadata.
"""

import importlib.metadata as md
import re
import sys
from pathlib import Path


def runtime_requirements(name: str) -> list[str]:
    result = []
    for req in md.requires(name) or []:
        if re.search(r"\bextra\s*==", req):
            continue
        marker = req.split(";", 1)[1] if ";" in req else ""
        if marker and "sys_platform" in marker:
            platform = sys.platform
            if f'"{platform}"' not in marker and f"'{platform}'" not in marker and "!=" not in marker:
                continue
        match = re.match(r"[A-Za-z0-9._-]+", req)
        if match:
            result.append(match.group(0))
    return result


def main() -> None:
    # License texts contain non-ASCII names; Windows consoles default to cp1252.
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    seen: dict[str, md.Distribution] = {}
    todo = runtime_requirements("scanfuse")
    while todo:
        name = todo.pop()
        key = name.lower().replace("_", "-")
        if key in seen:
            continue
        try:
            dist = md.distribution(name)
        except md.PackageNotFoundError:
            continue
        seen[key] = dist
        todo.extend(runtime_requirements(name))
    print("Third-party software bundled in the scanfuse standalone program")
    print("=" * 64)
    print()
    print(f"Python {sys.version.split()[0]} (Python Software Foundation License)")
    print("The program is built with PyInstaller; its bootloader is GPL-2.0 with an exception that allows")
    print("distributing the bundled program under any license.")
    print()
    print("fpdf2 is licensed under LGPL-3.0-only. Its source is available at https://pypi.org/project/fpdf2/.")
    print("You can replace it by installing scanfuse from source (pip install scanfuse) with another fpdf2")
    print("version, or by rebuilding this program from the scanfuse source with build.py.")
    print()
    for key in sorted(seen):
        dist = seen[key]
        meta = dist.metadata
        license_name = meta.get("License-Expression") or ""
        if not license_name:
            raw = (meta.get("License") or "").strip()
            classifiers = [c.split("::")[-1].strip() for c in meta.get_all("Classifier") or []
                           if c.startswith("License ::")]
            license_name = raw if raw and len(raw) <= 80 and "\n" not in raw else ", ".join(classifiers)
        print("-" * 64)
        print(f"{meta['Name']} {dist.version}  License: {license_name or 'see below'}")
        print("-" * 64)
        for file in dist.files or []:
            parts = str(file).replace("\\", "/").split("/")
            if parts[0].endswith(".dist-info") and re.match(r"(?i)(licen[cs]e|copying|notice|authors)", parts[-1]):
                try:
                    with open(str(dist.locate_file(file)), encoding="utf-8", errors="replace") as handle:
                        print(handle.read().strip())
                    print()
                except OSError:
                    pass
        print()
    print("-" * 64)
    print("GNU GENERAL PUBLIC LICENSE 3.0, which the LGPL-3.0 of fpdf2 refers to")
    print("-" * 64)
    print((Path(__file__).parent / "GPL-3.0.txt").read_text(encoding="utf-8").strip())


if __name__ == "__main__":
    main()
