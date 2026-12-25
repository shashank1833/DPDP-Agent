"""Standalone container entrypoint that extracts a ZIP safely and runs scanner.py.

This module intentionally depends only on the Python standard library and
scanner.py so the container image has no API, database, or secret dependencies.
"""

from __future__ import annotations

import errno
import json
import stat
import sys
import tempfile
import zipfile
from pathlib import Path, PurePosixPath

try:
    from .scanner import scan_directory
except ImportError:  # standalone container entrypoint
    from scanner import scan_directory

MAX_ARCHIVE_FILES = 3000
MAX_EXTRACTED_BYTES = 50 * 1024 * 1024
MAX_OUTPUT_BYTES = 2 * 1024 * 1024
EXIT_PERMANENT_ERROR = 10
EXIT_INTERNAL_ERROR = 11


class ArchiveValidationError(Exception):
    """Raised when an uploaded archive is invalid or violates extraction limits."""


def _emit_error(message: str, exit_code: int) -> int:
    payload = json.dumps({"error": message[:300]}, ensure_ascii=True, separators=(",", ":"))
    sys.stderr.write(payload + "\n")
    sys.stderr.flush()
    return exit_code


def _validate_member(item: zipfile.ZipInfo, *, allow_symlinks: bool = False) -> tuple[PurePosixPath, bool]:
    raw_name = item.filename
    if "\x00" in raw_name:
        raise ArchiveValidationError("ZIP contains an unsafe file path or link.")
    normalized = raw_name.replace("\\", "/")
    relative = PurePosixPath(normalized)
    mode = item.external_attr >> 16
    file_type = stat.S_IFMT(mode)
    is_symlink = stat.S_ISLNK(mode)
    if is_symlink:
        if allow_symlinks:
            return relative, True
        raise ArchiveValidationError("ZIP contains a symbolic link.")
    if file_type not in (0, stat.S_IFREG, stat.S_IFDIR):
        raise ArchiveValidationError("ZIP contains a special file entry.")
    if (relative.is_absolute() or ".." in relative.parts or not relative.parts or
            any(part.endswith(":") for part in relative.parts)):
        raise ArchiveValidationError("ZIP contains an unsafe file path or link.")
    return relative, False


def _detect_single_top_level_prefix(members: list[zipfile.ZipInfo]) -> str | None:
    roots: set[str] = set()
    for item in members:
        parts = PurePosixPath(item.filename.replace("\\", "/")).parts
        if not parts:
            return None
        roots.add(parts[0])
        if len(roots) > 1:
            return None
    return next(iter(roots)) if len(roots) == 1 else None


def extract_zip_safely(
    zip_path: Path,
    destination_root: Path,
    *,
    github_archive: bool = False,
) -> int:
    """Extract a ZIP archive while enforcing limits on actual decompressed bytes.

    Returns the number of skipped symlinks (only non-zero when github_archive=True).
    """
    root_resolved = destination_root.resolve()
    expanded = 0
    skipped_symlinks = 0
    try:
        with zipfile.ZipFile(zip_path) as archive:
            members = archive.infolist()
            if len(members) > MAX_ARCHIVE_FILES:
                raise ArchiveValidationError(f"ZIP contains more than {MAX_ARCHIVE_FILES} entries.")
            strip_prefix = _detect_single_top_level_prefix(members) if github_archive else None
            for item in members:
                relative, is_symlink = _validate_member(item, allow_symlinks=github_archive)
                if is_symlink:
                    skipped_symlinks += 1
                    continue
                if item.is_dir():
                    continue
                if strip_prefix is not None and relative.parts[0] == strip_prefix:
                    stripped = relative.parts[1:]
                    if not stripped:
                        continue
                    relative = PurePosixPath(*stripped)
                target = (root_resolved.joinpath(*relative.parts)).resolve()
                if not target.is_relative_to(root_resolved):
                    raise ArchiveValidationError("ZIP contains an unsafe file path or link.")
                target.parent.mkdir(parents=True, exist_ok=True)
                with archive.open(item) as source, target.open("wb") as destination:
                    while chunk := source.read(64 * 1024):
                        expanded += len(chunk)
                        if expanded > MAX_EXTRACTED_BYTES:
                            raise ArchiveValidationError("Expanded ZIP exceeds the 50 MB scan limit.")
                        destination.write(chunk)
    except ArchiveValidationError:
        raise
    except (zipfile.BadZipFile, zipfile.LargeZipFile, NotImplementedError, RuntimeError) as exc:
        raise ArchiveValidationError("The scan upload is not a valid ZIP archive.") from exc
    except OSError as exc:
        if exc.errno == errno.ENOSPC:
            raise ArchiveValidationError("Expanded ZIP exceeds the sandbox temporary disk limit.") from exc
        raise
    return skipped_symlinks


def main(argv: list[str] | None = None) -> int:
    raw_args = list(argv if argv is not None else sys.argv[1:])
    github_archive = False
    if "--github-archive" in raw_args:
        raw_args.remove("--github-archive")
        github_archive = True
    if len(raw_args) != 1:
        return _emit_error("Expected a single ZIP archive path.", EXIT_INTERNAL_ERROR)
    zip_path = Path(raw_args[0])
    if not zip_path.is_file():
        return _emit_error("The scan upload is missing.", EXIT_PERMANENT_ERROR)

    try:
        with tempfile.TemporaryDirectory(prefix="dpdp-scan-") as temp_dir:
            source_root = Path(temp_dir) / "source"
            source_root.mkdir()
            skipped_symlinks = extract_zip_safely(zip_path, source_root, github_archive=github_archive)
            findings = scan_directory(source_root)
            if skipped_symlinks > 0:
                findings.append({
                    "id": "scanner_skipped_symlinks:summary:1",
                    "rule": "scanner_skipped_symlinks",
                    "title": f"{skipped_symlinks} symbolic link(s) skipped",
                    "severity": "low",
                    "file": "(scan-summary)",
                    "line": 1,
                    "explanation": (
                        f"Skipped {skipped_symlinks} symbolic link(s) in the GitHub repository archive."
                    ),
                    "status": "needs_review",
                })
    except ArchiveValidationError as exc:
        return _emit_error(str(exc), EXIT_PERMANENT_ERROR)
    except MemoryError:
        return _emit_error("Sandbox ran out of memory while scanning.", EXIT_INTERNAL_ERROR)
    except Exception:
        return _emit_error("Sandbox scanner failed unexpectedly.", EXIT_INTERNAL_ERROR)

    output = json.dumps({"findings": findings}, ensure_ascii=True, separators=(",", ":")).encode("utf-8")
    if len(output) > MAX_OUTPUT_BYTES:
        return _emit_error("Sandbox output exceeded the maximum allowed size.", EXIT_INTERNAL_ERROR)
    sys.stdout.buffer.write(output)
    sys.stdout.buffer.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
