"""Write report files into the output directory without overwriting a report by accident."""

import hashlib
import json
import os
import shutil
import signal
import sys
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
    if not isinstance(expected, str):
        return False
    try:
        if path.is_symlink() or not path.is_file():
            return False
        return _sha256(path) == expected.lower()
    except (OSError, ValueError):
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
        existing = sorted(n for n in names if os.path.lexists(output_dir / n))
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
            json.dumps({"files": sorted(names), "sha256": digests}, indent=2), encoding="utf-8", newline="\n"
        )
        # A stale file is removed only if its digest still matches the manifest (which is
        # not authenticated). Entries without a digest (manifest of scanfuse 1.0.2 or earlier) are left in place.
        case_insensitive = os.name == "nt" or sys.platform == "darwin"
        new_folded = {n.casefold() for n in names}
        seen_stale_folded: set[str] = set()
        stale_names: list[str] = []
        for name in sorted(
            n for n in {n for n in old_names if isinstance(n, str)} - set(names)
            if replace and n and "\x00" not in n and Path(n).name == n and not n.startswith(".")
            and (os.name != "nt" or ":" not in n)
            and (not case_insensitive or n.casefold() not in new_folded)
            and _matches_digest(output_dir / n, old_digests.get(n))
        ):
            key = name.casefold() if case_insensitive else name
            if key not in seen_stale_folded:
                seen_stale_folded.add(key)
                stale_names.append(name)
        backup = staging / "b"
        backup.mkdir()
        backup_paths: dict[str, Path] = {}
        original_links: dict[str, tuple[str, bool]] = {}
        for idx, name in enumerate(list(dict.fromkeys([*names, manifest.name, *stale_names]))):
            target = output_dir / name
            if target.is_symlink():
                original_links[name] = (os.readlink(target), target.is_dir())
            elif os.path.lexists(target):
                bpath = backup / str(idx)
                shutil.copy2(target, bpath)
                backup_paths[name] = bpath

        replaced: list[str] = []
        with _no_interruption():
            try:
                for name in names:
                    os.replace(staging / name, output_dir / name)
                    replaced.append(name)
                os.replace(staged_manifest, manifest)
                replaced.append(manifest.name)
                for name in stale_names:
                    (output_dir / name).unlink(missing_ok=True)
                    replaced.append(name)
            except BaseException:
                rollback_errors: list[BaseException] = []
                for name in reversed(replaced):
                    target = output_dir / name
                    try:
                        if name in original_links:
                            link_target, is_dir = original_links[name]
                            if os.path.lexists(target):
                                if is_dir and os.name == "nt":
                                    target.rmdir()
                                else:
                                    target.unlink(missing_ok=True)
                            os.symlink(link_target, target, target_is_directory=is_dir)
                        elif name in backup_paths:
                            os.replace(backup_paths[name], target)
                        else:
                            target.unlink(missing_ok=True)
                    except BaseException as rollback_error:
                        rollback_errors.append(rollback_error)
                if rollback_errors:
                    keep_staging = True
                    raise OSError(f"Report recovery failed; backups retained in {backup}") from rollback_errors[0]
                raise
        return names
    finally:
        if not keep_staging:
            shutil.rmtree(staging, ignore_errors=True)


def check_target(target: Path, replace: bool) -> None:
    if target.parent.exists() and not target.parent.is_dir():
        raise OSError(f"Output path exists and is not a directory: {target.parent}")
    if os.path.lexists(target) and not replace:
        raise OutputExistsError(
            f"1 file(s) already exist in {target.parent} ({target.name}). "
            "Use --replace to overwrite them, or choose another output directory."
        )


def publish_file(target: Path, write: Callable[[str], object], replace: bool) -> list[str]:
    """Write a report of one file next to `target` and move it there when it is complete."""
    target.parent.mkdir(parents=True, exist_ok=True)
    fd, temporary = tempfile.mkstemp(prefix=".report-", suffix=target.suffix, dir=target.parent)
    os.close(fd)
    try:
        write(temporary)
        check_target(target, replace)
        os.replace(temporary, target)
    except BaseException:  # also Ctrl-C
        try:
            os.unlink(temporary)
        except FileNotFoundError:
            pass
        raise
    return [target.name]
