"""Isolated Docker sandbox runner for untrusted source-code scans."""

from __future__ import annotations

import json
import logging
import os
import re
import subprocess
import threading
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from .scanner import MAX_FILE_PATH_LENGTH, MAX_FINDING_ID_LENGTH, MAX_FINDINGS

EXIT_PERMANENT_ERROR = 10
DEFAULT_IMAGE = "dpdp-scanner:latest"
DEFAULT_CPUS = "1"
DEFAULT_MEMORY = "256m"
DEFAULT_PIDS_LIMIT = 64
DEFAULT_TMPFS_SIZE = "128m"
DEFAULT_TIMEOUT_SECONDS = 60.0
DEFAULT_MAX_OUTPUT_BYTES = 2 * 1024 * 1024
DEFAULT_MAX_STDERR_BYTES = 64 * 1024
DEFAULT_STALE_CONTAINER_SECONDS = 300.0
UPLOAD_ID_RE = re.compile(r"^[0-9a-f]{32}$")
logger = logging.getLogger(__name__)


class PermanentScanError(Exception):
    """The source upload is invalid and retrying cannot fix it."""


class SandboxUnavailableError(Exception):
    """Docker or the sandbox image is unavailable; retry later without host fallback."""


class SandboxExecutionError(Exception):
    """The sandbox failed due to timeout, resource limit, or untrusted/invalid output."""


class SandboxAbortedError(Exception):
    """The scan was aborted because the worker lost ownership of the job lease."""


class FindingSchema(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    id: str = Field(min_length=1, max_length=MAX_FINDING_ID_LENGTH)
    rule: str = Field(min_length=1, max_length=100)
    title: str = Field(min_length=1, max_length=200)
    severity: Literal["low", "medium", "high"]
    file: str = Field(min_length=1, max_length=MAX_FILE_PATH_LENGTH)
    line: int = Field(ge=1, le=10_000_000)
    explanation: str = Field(min_length=1, max_length=1000)
    status: Literal["needs_review"] = "needs_review"


class SandboxOutputSchema(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    findings: list[FindingSchema] = Field(max_length=MAX_FINDINGS)


@dataclass(frozen=True)
class SandboxConfig:
    image: str = DEFAULT_IMAGE
    docker_bin: str = "docker"
    cpus: str = DEFAULT_CPUS
    memory: str = DEFAULT_MEMORY
    pids_limit: int = DEFAULT_PIDS_LIMIT
    tmpfs_size: str = DEFAULT_TMPFS_SIZE
    timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS
    max_output_bytes: int = DEFAULT_MAX_OUTPUT_BYTES
    max_stderr_bytes: int = DEFAULT_MAX_STDERR_BYTES
    stale_after_seconds: float = DEFAULT_STALE_CONTAINER_SECONDS
    worker_id: str = field(default_factory=lambda: f"pid-{os.getpid()}-{uuid.uuid4().hex[:8]}")


def load_sandbox_config() -> SandboxConfig:
    timeout = float(os.getenv("DPDP_SANDBOX_TIMEOUT_SECONDS", str(DEFAULT_TIMEOUT_SECONDS)))
    stale_after = float(
        os.getenv("DPDP_SANDBOX_STALE_SECONDS", str(max(timeout * 2, DEFAULT_STALE_CONTAINER_SECONDS)))
    )
    return SandboxConfig(
        image=os.getenv("DPDP_SCANNER_IMAGE", DEFAULT_IMAGE),
        docker_bin=os.getenv("DPDP_DOCKER_BIN", "docker"),
        cpus=os.getenv("DPDP_SANDBOX_CPUS", DEFAULT_CPUS),
        memory=os.getenv("DPDP_SANDBOX_MEMORY", DEFAULT_MEMORY),
        pids_limit=int(os.getenv("DPDP_SANDBOX_PIDS_LIMIT", str(DEFAULT_PIDS_LIMIT))),
        tmpfs_size=os.getenv("DPDP_SANDBOX_TMPFS_SIZE", DEFAULT_TMPFS_SIZE),
        timeout_seconds=timeout,
        max_output_bytes=int(os.getenv("DPDP_SANDBOX_MAX_OUTPUT_BYTES", str(DEFAULT_MAX_OUTPUT_BYTES))),
        stale_after_seconds=stale_after,
        worker_id=os.getenv("DPDP_WORKER_ID") or f"pid-{os.getpid()}-{uuid.uuid4().hex[:8]}",
    )


def _validate_upload_path(spool_dir: Path, upload_id: str) -> Path:
    if not isinstance(upload_id, str) or not UPLOAD_ID_RE.fullmatch(upload_id):
        raise PermanentScanError("Scan upload reference is invalid.")
    resolved_spool = spool_dir.resolve()
    candidate = resolved_spool / f"{upload_id}.zip"
    if candidate.is_symlink():
        raise PermanentScanError("Scan upload reference is invalid.")
    resolved_zip = candidate.resolve()
    if resolved_zip.parent != resolved_spool or not resolved_zip.is_file():
        raise PermanentScanError("The scan upload is missing.")
    if "," in str(resolved_zip):
        raise SandboxUnavailableError("Upload path cannot be mounted safely in Docker.")
    return resolved_zip


def _build_docker_run_command(
    config: SandboxConfig,
    container_name: str,
    resolved_zip: Path,
    entrypoint_override: list[str] | None = None,
    *,
    github_archive: bool = False,
) -> list[str]:
    command = [
        config.docker_bin,
        "run",
        "--pull=never",
        "--rm",
        "--name", container_name,
        "--label", "dpdp.sandbox=true",
        "--label", f"dpdp.worker={config.worker_id}",
        "--label", f"dpdp.created_at={int(time.time())}",
        "--network=none",
        "--user=65534:65534",
        "--read-only",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges",
        "--ipc=none",
        "--cpus", str(config.cpus),
        "--memory", str(config.memory),
        "--memory-swap", str(config.memory),
        "--pids-limit", str(config.pids_limit),
        "--tmpfs", f"/tmp:rw,noexec,nosuid,nodev,size={config.tmpfs_size}",
        "--env", "PYTHONDONTWRITEBYTECODE=1",
        "--env", "HOME=/tmp",
        "--env", "TMPDIR=/tmp",
        "--mount", f"type=bind,source={resolved_zip},target=/input/source.zip,readonly",
    ]
    if entrypoint_override is not None:
        command.extend(["--entrypoint", entrypoint_override[0], config.image, *entrypoint_override[1:]])
    else:
        command.append(config.image)
        if github_archive:
            command.append("--github-archive")
    return command


def _read_bounded(stream, limit: int, overflow: threading.Event | None = None) -> bytes:
    chunks: list[bytes] = []
    total = 0
    while chunk := stream.read(64 * 1024):
        if total < limit:
            keep = chunk[: limit - total]
            chunks.append(keep)
            total += len(keep)
            if len(chunk) > len(keep) and overflow is not None:
                overflow.set()
                break
        elif overflow is not None:
            overflow.set()
            break
    return b"".join(chunks)


def _force_remove_container(config: SandboxConfig, container_name: str) -> None:
    try:
        subprocess.run(
            [config.docker_bin, "rm", "-f", container_name],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=10,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        logger.warning("failed to force-remove sandbox container", extra={"container": container_name})


def _extract_error_message(raw_stderr: bytes, default: str) -> str:
    text = raw_stderr.decode("utf-8", errors="replace").strip()
    if not text:
        return default
    last_line = text.splitlines()[-1].strip()
    try:
        parsed = json.loads(last_line)
        if isinstance(parsed, dict) and isinstance(parsed.get("error"), str):
            return parsed["error"][:300]
    except json.JSONDecodeError:
        pass
    return last_line[:300]


def _reject_json_constant(value: str) -> None:
    raise ValueError(f"Disallowed JSON constant: {value}")


def validate_sandbox_output(raw_stdout: bytes, max_output_bytes: int) -> list[dict[str, object]]:
    """Parse and strictly validate untrusted JSON output from the scanner container."""
    if len(raw_stdout) > max_output_bytes:
        raise SandboxExecutionError("Sandbox output exceeded the maximum allowed size.")
    try:
        parsed = json.loads(raw_stdout.decode("utf-8"), parse_constant=_reject_json_constant)
    except (UnicodeDecodeError, ValueError, json.JSONDecodeError) as exc:
        raise SandboxExecutionError("Sandbox returned malformed JSON output.") from exc
    if not isinstance(parsed, dict):
        raise SandboxExecutionError("Sandbox returned an unexpected output format.")
    try:
        validated = SandboxOutputSchema.model_validate(parsed)
    except ValidationError as exc:
        raise SandboxExecutionError("Sandbox output failed schema validation.") from exc

    results: list[dict[str, object]] = []
    for finding in validated.findings:
        file_path = finding.file
        if ("\x00" in file_path or file_path.startswith(("/", "\\")) or
                ".." in file_path.replace("\\", "/").split("/")):
            raise SandboxExecutionError("Sandbox output contained an unsafe file path.")
        results.append(finding.model_dump())
    return results


def _run_container_raw(
    config: SandboxConfig,
    command: list[str],
    container_name: str,
    abort: threading.Event | None = None,
) -> tuple[int, bytes, bytes]:
    try:
        process = subprocess.Popen(
            command,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
    except (FileNotFoundError, PermissionError, OSError) as exc:
        raise SandboxUnavailableError("Docker sandbox is unavailable.") from exc

    stdout_buf: list[bytes] = []
    stderr_buf: list[bytes] = []
    stdout_overflow = threading.Event()

    def read_stdout() -> None:
        if process.stdout is not None:
            stdout_buf.append(_read_bounded(process.stdout, config.max_output_bytes, stdout_overflow))

    def read_stderr() -> None:
        if process.stderr is not None:
            stderr_buf.append(_read_bounded(process.stderr, config.max_stderr_bytes))

    out_thread = threading.Thread(target=read_stdout, daemon=True)
    err_thread = threading.Thread(target=read_stderr, daemon=True)
    out_thread.start()
    err_thread.start()

    deadline = time.monotonic() + config.timeout_seconds
    killed = False
    try:
        while process.poll() is None:
            if abort is not None and abort.is_set():
                killed = True
                _force_remove_container(config, container_name)
                process.kill()
                raise SandboxAbortedError("Scan aborted because worker lease was lost.")
            if stdout_overflow.is_set():
                killed = True
                _force_remove_container(config, container_name)
                process.kill()
                raise SandboxExecutionError("Sandbox output exceeded the maximum allowed size.")
            if time.monotonic() >= deadline:
                killed = True
                _force_remove_container(config, container_name)
                process.kill()
                raise SandboxExecutionError("Sandbox scan timed out.")
            time.sleep(0.05)

        if stdout_overflow.is_set():
            raise SandboxExecutionError("Sandbox output exceeded the maximum allowed size.")
    finally:
        if killed or process.poll() is None:
            _force_remove_container(config, container_name)
            try:
                process.kill()
            except OSError:
                pass
        try:
            process.wait(timeout=10)
        except subprocess.TimeoutExpired:
            pass
        out_thread.join(timeout=2)
        err_thread.join(timeout=2)
        if process.stdout is not None:
            process.stdout.close()
        if process.stderr is not None:
            process.stderr.close()

    return process.returncode, b"".join(stdout_buf), b"".join(stderr_buf)


def _ensure_sandbox_available(config: SandboxConfig) -> None:
    """Confirm the Docker daemon responds and the scanner image exists locally."""
    try:
        result = subprocess.run(
            [config.docker_bin, "image", "inspect", config.image],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            timeout=10,
            check=False,
        )
    except (FileNotFoundError, PermissionError, OSError, subprocess.TimeoutExpired) as exc:
        raise SandboxUnavailableError("Docker sandbox is unavailable.") from exc
    if result.returncode != 0:
        detail = _extract_error_message(result.stderr or b"", "Docker daemon or scanner image is unavailable.")
        raise SandboxUnavailableError(f"Docker sandbox unavailable: {detail}")


def run_sandbox_scan(
    spool_dir: Path,
    upload_id: str,
    *,
    abort: threading.Event | None = None,
    config: SandboxConfig | None = None,
    github_archive: bool = False,
) -> list[dict[str, object]]:
    """Run one ZIP scan inside a fresh locked-down Docker container. Never falls back to host."""
    cfg = config or load_sandbox_config()
    resolved_zip = _validate_upload_path(spool_dir, upload_id)
    _ensure_sandbox_available(cfg)
    container_name = f"dpdp-scan-{uuid.uuid4().hex}"
    command = _build_docker_run_command(
        cfg, container_name, resolved_zip, github_archive=github_archive
    )

    returncode, raw_stdout, raw_stderr = _run_container_raw(cfg, command, container_name, abort=abort)
    if returncode == 0:
        return validate_sandbox_output(raw_stdout, cfg.max_output_bytes)
    if returncode == EXIT_PERMANENT_ERROR:
        raise PermanentScanError(
            _extract_error_message(raw_stderr, "The scan upload is invalid or violates scan limits.")
        )
    if returncode in (125, 126, 127):
        detail = _extract_error_message(raw_stderr, "Docker sandbox could not be started.")
        raise SandboxUnavailableError(f"Docker sandbox unavailable: {detail}")
    # Re-check daemon and image after any unexpected non-zero exit (including code 1),
    # rather than relying on exit codes or stderr wording alone.
    _ensure_sandbox_available(cfg)
    if returncode == 137:
        raise SandboxExecutionError("Sandbox scan was killed after exceeding resource limits.")
    detail = _extract_error_message(raw_stderr, f"Sandbox exited with status {returncode}.")
    raise SandboxExecutionError(detail)


def cleanup_stale_containers(
    config: SandboxConfig | None = None,
    *,
    now_timestamp: float | None = None,
    include_own_worker: bool = True,
) -> int:
    """Remove leftover dpdp.sandbox=true containers owned by this worker or older than stale_after_seconds."""
    cfg = config or load_sandbox_config()
    now_ts = time.time() if now_timestamp is None else now_timestamp
    try:
        listed = subprocess.run(
            [
                cfg.docker_bin,
                "ps",
                "-a",
                "--filter", "label=dpdp.sandbox=true",
                "--format", '{{.Names}}\t{{.Label "dpdp.worker"}}\t{{.Label "dpdp.created_at"}}',
            ],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
    except (FileNotFoundError, PermissionError, OSError, subprocess.TimeoutExpired):
        logger.warning("unable to list stale sandbox containers")
        return 0
    if listed.returncode != 0:
        logger.warning("docker ps failed while cleaning stale sandbox containers")
        return 0

    removed = 0
    for line in listed.stdout.splitlines():
        parts = line.split("\t")
        if len(parts) != 3:
            continue
        name, owner, created_raw = parts
        if not name.startswith("dpdp-scan-"):
            continue
        is_own = include_own_worker and owner == cfg.worker_id
        is_old = False
        try:
            is_old = (now_ts - float(created_raw)) >= cfg.stale_after_seconds
        except ValueError:
            is_old = True
        if is_own or is_old:
            _force_remove_container(cfg, name)
            removed += 1
    return removed
