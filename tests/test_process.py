"""The real process runner, using the Python interpreter as the child."""

import subprocess
import sys
import time

import pytest

from scanner.adapters.bandit import BanditAdapter
from scanner.base import find_executable, run_process
from scanner.models import ScannerStatus


def test_captures_output():
    result = run_process([sys.executable, "-c", "print('ok'); raise SystemExit(3)"], timeout=20)
    assert (result.returncode, result.stdout.strip()) == (3, "ok")


def test_timeout_kills_child_processes():
    code = ("import subprocess, sys, time;"
            "subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)']); time.sleep(60)")
    started = time.monotonic()
    with pytest.raises(subprocess.TimeoutExpired):
        run_process([sys.executable, "-c", code], timeout=1)
    assert time.monotonic() - started < 30


def test_adapter_reports_timeout(monkeypatch, context):
    def slow(path, ctx):
        raise subprocess.TimeoutExpired(path, ctx.timeout)

    monkeypatch.setattr("scanner.base.find_executable", lambda *a: "/fake/bandit")
    adapter = BanditAdapter()
    monkeypatch.setattr(adapter, "version", lambda path: None)
    monkeypatch.setattr(adapter, "execute", slow)
    assert adapter.scan(context).status is ScannerStatus.TIMEOUT


def test_binary_planted_in_target_is_ignored(monkeypatch, tmp_path):
    name = "planted-tool.exe" if sys.platform == "win32" else "planted-tool"
    planted = tmp_path / name
    planted.write_text("#!/bin/sh\n")
    planted.chmod(0o755)
    monkeypatch.setenv("PATH", str(tmp_path))
    assert find_executable("planted-tool", tmp_path) is None
