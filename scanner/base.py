"""Common process execution and error handling for all scanner adapters."""

from __future__ import annotations

import json
import os
import shutil
import signal
# Processes are started from argument lists only, never through a shell.
import subprocess  # nosec B404
import sys
import tempfile
import time
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from pathlib import Path
from typing import List, Optional, Sequence, Tuple

from .models import Finding, ScannerResult, ScannerStatus
from .redaction import redact

DEFAULT_EXCLUDES = (".git", ".venv", "venv", "node_modules", "__pycache__", ".pytest_cache", ".angular", "dist")
MAX_OUTPUT_BYTES = 50 * 1024 * 1024


@dataclass
class ScanContext:
    target: Path
    timeout: float = 300.0
    excludes: Sequence[str] = DEFAULT_EXCLUDES
    image: Optional[str] = None


@dataclass
class ProcessOutput:
    returncode: int
    stdout: str
    stderr: str


@dataclass
class ParsedOutput:
    findings: List[Finding] = field(default_factory=list)
    # Set when the tool ran but could not inspect everything.
    incomplete_reason: Optional[str] = None


class ScannerFailure(Exception):
    def __init__(self, status: ScannerStatus, message: str):
        super().__init__(message)
        self.status = status
        self.message = message


def find_executable(name: str, target: Path) -> Optional[str]:
    """Locate a scanner without ever picking up a binary planted in the target."""
    interpreter_dir = os.path.dirname(os.path.abspath(sys.executable))
    found = shutil.which(name, path=interpreter_dir)
    if found and os.path.dirname(os.path.abspath(found)) == interpreter_dir:
        return found
    root = target.resolve()
    safe_entries = []
    for entry in os.environ.get("PATH", "").split(os.pathsep):
        if not entry or not os.path.isabs(entry):
            continue
        resolved = Path(entry).resolve()
        if resolved != root and root not in resolved.parents:
            safe_entries.append(entry)
    found = shutil.which(name, path=os.pathsep.join(safe_entries))
    # Windows' which() also searches the current directory.
    if found and os.path.dirname(os.path.abspath(found)) in {os.path.abspath(e) for e in safe_entries}:
        return found
    return None


def _kill_tree(process: subprocess.Popen) -> None:
    try:
        if os.name == "nt":
            system_root = os.environ.get("SystemRoot", r"C:\Windows")
            subprocess.run(  # nosec B603
                [os.path.join(system_root, "System32", "taskkill.exe"), "/F", "/T", "/PID", str(process.pid)],
                capture_output=True, check=False, timeout=30,
            )
        else:
            os.killpg(process.pid, signal.SIGKILL)
    except (OSError, subprocess.SubprocessError):
        pass  # the direct kill below still applies
    process.kill()
    process.wait()


def run_process(argv: Sequence[str], timeout: float, cwd: Optional[Path] = None) -> ProcessOutput:
    """Run a command, capturing output in files so child processes cannot hang us."""
    environment = dict(os.environ, PYTHONUTF8="1")
    with tempfile.TemporaryFile() as out, tempfile.TemporaryFile() as err:
        process = subprocess.Popen(  # nosec B603
            list(argv), cwd=str(cwd) if cwd else None, env=environment,
            stdin=subprocess.DEVNULL, stdout=out, stderr=err,
            start_new_session=os.name != "nt",
        )
        try:
            process.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            _kill_tree(process)
            raise
        except BaseException:
            _kill_tree(process)
            raise
        texts = []
        for handle in (out, err):
            handle.seek(0)
            data = handle.read(MAX_OUTPUT_BYTES + 1)
            if len(data) > MAX_OUTPUT_BYTES:
                raise ScannerFailure(ScannerStatus.INVALID_OUTPUT, "scanner output exceeded the size limit")
            texts.append(data.decode("utf-8", errors="replace"))
    return ProcessOutput(process.returncode, texts[0], texts[1])


def error_tail(stderr: str, limit: int = 400) -> str:
    text = (redact(stderr) or "").strip()
    return text[-limit:]


def load_json(text: str, tool: str) -> object:
    try:
        return json.loads(text)
    except (ValueError, RecursionError) as exc:
        raise ScannerFailure(ScannerStatus.INVALID_OUTPUT, f"{tool} did not produce valid JSON") from exc


class ScannerAdapter(ABC):
    name: str
    executable: str

    def scope(self, context: ScanContext) -> str:
        return self.name

    def version(self, path: str) -> Optional[str]:
        try:
            output = run_process([path, *self.version_args()], timeout=30)
        except (OSError, subprocess.SubprocessError, ScannerFailure):
            return None
        lines = output.stdout.strip().splitlines()
        return lines[0][:100] if output.returncode == 0 and lines else None

    def version_args(self) -> List[str]:
        return ["--version"]

    @abstractmethod
    def execute(self, path: str, context: ScanContext) -> Tuple[str, ProcessOutput]:
        """Run the tool; return the JSON report text and process output."""

    @abstractmethod
    def parse(self, payload: object, context: ScanContext) -> ParsedOutput:
        """Convert decoded JSON into findings. Raise on unexpected structure."""

    def check_exit(self, output: ProcessOutput) -> None:
        if output.returncode != 0:
            raise ScannerFailure(
                ScannerStatus.EXECUTION_ERROR,
                f"{self.name} exited with code {output.returncode}: {error_tail(output.stderr)}",
            )

    def scan(self, context: ScanContext) -> ScannerResult:
        started = time.monotonic()
        scope = self.scope(context)

        def result(status: ScannerStatus, **kwargs) -> ScannerResult:
            return ScannerResult(self.name, status, scope=scope,
                                 duration_seconds=time.monotonic() - started, **kwargs)

        path = find_executable(self.executable, context.target)
        if not path:
            return result(ScannerStatus.NOT_INSTALLED, message=f"'{self.executable}' was not found on PATH")
        version = None
        try:
            version = self.version(path)
            report_text, output = self.execute(path, context)
            self.check_exit(output)
            parsed = self.parse(load_json(report_text, self.name), context)
        except subprocess.TimeoutExpired:
            return result(ScannerStatus.TIMEOUT, version=version,
                          message=f"{self.name} exceeded {context.timeout:g}s")
        except ScannerFailure as failure:
            return result(failure.status, version=version, message=failure.message)
        except OSError as exc:
            return result(ScannerStatus.EXECUTION_ERROR, version=version,
                          message=f"could not run {self.name}: {exc.strerror or type(exc).__name__}")
        except (KeyError, TypeError, ValueError, AttributeError) as exc:
            # Valid JSON with an unexpected shape. Never include values.
            return result(ScannerStatus.INVALID_OUTPUT, version=version,
                          message=f"{self.name} JSON has an unexpected structure ({type(exc).__name__})")
        if parsed.incomplete_reason:
            return result(ScannerStatus.EXECUTION_ERROR, version=version,
                          findings=parsed.findings, message=parsed.incomplete_reason)
        return result(ScannerStatus.SUCCESS, version=version, findings=parsed.findings)
