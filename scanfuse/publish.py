"""Write report files into the output directory without overwriting a report by accident."""

import hashlib
import json
import os
import shutil
import signal
import tempfile
import threading
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any


class OutputExistsError(Exception):
    """The output directory already contains files that would be overwritten."""


@contextmanager
def _no_interruption() -> Iterator[None]:
    """Ctrl-C and SIGTERM do nothing while the files are replaced, which takes a moment. The
    standalone program gets each signal twice: the second one would interrupt the recovery."""
    if threading.current_thread() is not threading.main_thread():
        yield
        return
    signals = (signal.SIGINT, signal.SIGTERM)
    before = [signal.signal(number, signal.SIG_IGN) for number in signals]
    try:
        yield
    finally:
        for number, handler in zip(signals, before, strict=True):
            signal.signal(number, signal.SIG_DFL if handler is None else handler)


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _matches_digest(path: Path, expected: object) -> bool:
    """True if `path` is a regular file whose SHA-256 equals `expected`."""
    if not isinstance(expected, str) or path.is_symlink() or not path.is_file():
        return False
    try:
        return _sha256(path) == expected.lower()
    except OSError:
        return False


def publish(output_dir: Path, kind: str, produce: Callable[[Path], list[str]], replace: bool) -> list[str]:
    """Write a report so that an existing report is never overwritten by accident and is kept
    intact if writing fails.

    `produce(staging_dir)` writes all files into a private staging directory and returns
    their names. Only after that succeeded, the files are moved into the output directory.
    Without `replace`, existing files with the same names abort the export. With `replace`,
    they are overwritten and files of an earlier export of the same kind that are no longer
    part of the report are removed. A stale file is removed only if its SHA-256 still matches
    the digest in the manifest. The manifest is not authenticated, so this is a check against
    changed files, not proof that scanfuse wrote a file.
    """
    if output_dir.exists() and not output_dir.is_dir():
        raise OSError(f"Output path exists and is not a directory: {output_dir}")
    output_dir.mkdir(parents=True, exist_ok=True)
    staging = Path(tempfile.mkdtemp(prefix=".scanfuse-staging-", dir=output_dir))
    keep_staging = False
    try:
        names = produce(staging)
        existing = sorted(n for n in names if (output_dir / n).exists())
        if existing and not replace:
            shown = ", ".join(existing[:5]) + (" ..." if len(existing) > 5 else "")
            raise OutputExistsError(
                f"{len(existing)} file(s) already exist in {output_dir} ({shown}). "
                "Use --replace to overwrite them, or choose another output directory."
            )

        manifest = output_dir / f".scanfuse-manifest-{kind}.json"
        old_names: list[str] = []
        old_digests: dict[str, Any] = {}
        if manifest.exists():
            try:
                old = json.loads(manifest.read_text(encoding="utf-8"))
                old_names = list(old.get("files", []))
                if isinstance(old.get("sha256"), dict):
                    old_digests = old["sha256"]
            except (OSError, ValueError, AttributeError, TypeError, RecursionError):
                old_names = []

        staged_manifest = staging / manifest.name
        digests = {name: _sha256(staging / name) for name in sorted(names)}
        staged_manifest.write_text(
            json.dumps({"files": sorted(names), "sha256": digests}, indent=2), encoding="utf-8"
        )
        # A stale file is removed only if its digest still matches the manifest (which is
        # not authenticated). Entries without a digest (manifest of scanfuse 1.0.2 or earlier) are left in place.
        stale_names = sorted(
            name for name in {name for name in old_names if isinstance(name, str)} - set(names)
            if replace and isinstance(name, str) and name
            and Path(name).name == name and not name.startswith(".")
            and _matches_digest(output_dir / name, old_digests.get(name))
        )
        affected = list(dict.fromkeys([*names, manifest.name, *stale_names]))
        backup = staging / "backup"
        backup.mkdir()
        originals = set()
        for name in affected:
            target = output_dir / name
            if target.exists():
                shutil.copy2(target, backup / name)
                originals.add(name)

        with _no_interruption():
            try:
                for name in names:
                    os.replace(staging / name, output_dir / name)
                os.replace(staged_manifest, manifest)
                for name in stale_names:
                    (output_dir / name).unlink(missing_ok=True)
            except BaseException:
                try:
                    for name in affected:
                        target = output_dir / name
                        if name in originals:
                            shutil.copy2(backup / name, target)
                        else:
                            target.unlink(missing_ok=True)
                except BaseException as rollback_error:
                    keep_staging = True
                    raise OSError(f"Report recovery failed; backups retained in {backup}") from rollback_error
                raise
        return names
    finally:
        if not keep_staging:
            shutil.rmtree(staging, ignore_errors=True)
