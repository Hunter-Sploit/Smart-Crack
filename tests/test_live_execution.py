from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from time import monotonic

import pytest
from typer.testing import CliRunner

from smartcrack import cli, execution
from smartcrack.execution import BackendResult, BackendStatus, hashcat_status
from smartcrack.utils import live_process
from smartcrack.utils.live_process import ProcessExit, run_live_process
from smartcrack.utils.subprocess_safe import CommandResult


def test_hashcat_status_only_prints_allowed_metrics():
    line = json.dumps({
        "status": 3, "progress": [10, 20], "recovered_hashes": [1, 2],
        "devices": [{"speed": 123}, {"speed": 45, "name": "\x1b]secret"}],
        "time_start": 100, "estimated_stop": 120, "target": "private-hash",
        "unknown": "plaintext-password",
    })
    assert hashcat_status(line, 110) == (
        "running | progress 10/20 (50.0%) | recovered 1/2 | speed 168 H/s | elapsed 10s | ETA 10s"
    )


@pytest.mark.parametrize("line", ['{"status":', '{"status":true}', '{"status":999}', "[]"])
def test_hashcat_ignores_invalid_status_records(line):
    assert hashcat_status(line, 0) is None


def test_hashcat_omits_missing_and_invalid_metrics():
    line = '{"status":3,"progress":[10,0],"devices":[{"speed":"secret"}],"time_start":-1}'
    assert hashcat_status(line, 100) == "running"


def test_hashcat_status_after_native_carriage_return_prompt():
    line = '[s]tatus [p]ause => \r                         \r{ "status": 5, "progress": [1, 1] }'
    assert hashcat_status(line, 100) == "exhausted | progress 1/1 (100.0%)"


def test_john_status_omits_candidates_and_does_not_invent_totals():
    reports = []
    monitor = BackendStatus("john", reports.append)
    monitor.read_line("stdout", "synthetic-password        (synthetic-account)")
    monitor.read_line(
        "stderr", "1g 0:00:00:15 25.00% (ETA: 12:00) 0.3g/s 2p/s 3c/s 3C/s secret\x1b]test",
    )
    assert reports == ["[john] guesses 1 | elapsed 0:00:00:15 | progress 25.00% | speed 3 crypts/s"]
    assert monitor.result(ProcessExit(0)).summary == "reported 1 successful guesses"


def test_rate_limit_flushes_latest_status_at_completion(monkeypatch):
    monkeypatch.setattr(execution, "monotonic", lambda: 100.0)
    reports = []
    monitor = BackendStatus("hashcat", reports.append)
    for line in ['{"status":3}', '{"status":4}', '{"status":5}']:
        monitor.read_line("stdout", line)
    assert reports == ["[hashcat] running"]
    monitor.flush()
    assert reports == ["[hashcat] running", "[hashcat] exhausted"]


@pytest.mark.parametrize(
    ("tool", "exit", "expected", "code"),
    [
        ("hashcat", ProcessExit(0), "targets recovered or already known", 0),
        ("hashcat", ProcessExit(1), "workload exhausted", 1),
        ("hashcat", ProcessExit(2), "backend aborted", 2),
        ("hashcat", ProcessExit(255), "backend failed (exit 255)", 255),
        ("john", ProcessExit(1), "backend failed (exit 1)", 1),
        ("john", ProcessExit(0), "completed; recovery unconfirmed", 0),
        ("john", ProcessExit(-15), "terminated by signal 15", 143),
        ("john", ProcessExit(reason="cancelled"), "cancelled", 130),
        ("hashcat", ProcessExit(reason="timed out"), "timed out", 124),
    ],
)
def test_backend_outcomes(tool, exit, expected, code):
    assert BackendStatus(tool, lambda _: None).result(exit) == BackendResult(expected, code, exit.code)


def test_john_exhaustion_requires_final_evidence():
    monitor = BackendStatus("john", lambda _: None)
    monitor.read_line("stderr", "0g 0:00:00:03 DONE (12:15) 0g/s 2p/s 3c/s 3C/s")
    assert monitor.result(ProcessExit(0)).summary == "completed; recovery unconfirmed"
    monitor.read_line("stderr", "Session completed")
    assert monitor.result(ProcessExit(0)).summary == "workload exhausted without a recovery"


def test_john_uses_explicit_no_hashes_messages():
    monitor = BackendStatus("john", lambda _: None)
    monitor.read_line("stdout", "No password hashes left to crack (see FAQ)")
    assert monitor.result(ProcessExit(0)).summary == "no hashes left to crack"
    monitor.read_line("stdout", "No password hashes loaded (see FAQ)")
    assert monitor.result(ProcessExit(0)).exit_code == 2


@pytest.mark.skipif(os.name != "posix", reason="POSIX pipe and process group semantics")
def test_streams_partial_stdout_and_stderr_before_child_exit(tmp_path):
    marker = tmp_path / "received"
    code = (
        "import os,sys,time;"
        "os.write(1,b'par');os.write(2,b'error\\n');os.write(1,b'tial\\nignored');"
        "\nwhile not os.path.exists(sys.argv[1]): time.sleep(.01)"
    )
    seen = []

    def receive(stream, line):
        seen.append((stream, line))
        if len(seen) == 2:
            marker.touch()

    result = run_live_process([sys.executable, "-c", code, str(marker)], timeout=5, on_line=receive)
    assert result == ProcessExit(0)
    assert set(seen) == {("stdout", "partial"), ("stderr", "error")}


@pytest.mark.skipif(os.name != "posix", reason="POSIX pipe and process group semantics")
def test_cancel_terminates_and_reaps_the_child():
    pid = 0

    def interrupt(stream, line):
        nonlocal pid
        pid = int(line)
        raise KeyboardInterrupt

    code = "import os,signal,time; signal.signal(signal.SIGINT,signal.SIG_IGN);print(os.getpid(),flush=True);time.sleep(30)"
    start = monotonic()
    result = run_live_process([sys.executable, "-c", code], timeout=5, on_line=interrupt)
    assert result.reason == "cancelled" and pid > 0 and monotonic() - start < 5
    with pytest.raises(ProcessLookupError):
        os.kill(pid, 0)


@pytest.mark.skipif(os.name != "posix", reason="POSIX pipe and process group semantics")
def test_timeout_is_bounded_when_the_child_ignores_terminate():
    code = "import signal,time; signal.signal(signal.SIGTERM,signal.SIG_IGN);time.sleep(30)"
    start = monotonic()
    result = run_live_process([sys.executable, "-c", code], timeout=1, on_line=lambda *_: None)
    assert result.reason == "timed out" and monotonic() - start < 5


@pytest.mark.skipif(os.name != "posix", reason="POSIX pipe and process group semantics")
def test_descendant_holding_pipes_cannot_delay_shutdown():
    code = "import subprocess,sys; subprocess.Popen([sys.executable,'-c','import time; time.sleep(30)'])"
    start = monotonic()
    result = run_live_process([sys.executable, "-c", code], timeout=5, on_line=lambda *_: None)
    assert result.reason == "output pipes stayed open" and monotonic() - start < 5


@pytest.mark.skipif(os.name != "posix", reason="POSIX pipe and process group semantics")
@pytest.mark.parametrize("single_record", [True, False])
def test_output_limits_stop_the_child_without_echo(monkeypatch, single_record):
    monkeypatch.setattr(live_process, "MAX_RECORD_BYTES", 128)
    monkeypatch.setattr(live_process, "MAX_STREAM_BYTES", 512)
    data = "b'x'*300" if single_record else "b'bad\\n'*300"
    code = f"import os,time;os.write(2,{data});time.sleep(30)"
    result = run_live_process([sys.executable, "-c", code], timeout=5, on_line=lambda *_: None)
    assert result.reason == "output limit exceeded"


def test_john_scratch_is_private_and_removed(monkeypatch):
    seen = []

    def child(command, **kwargs):
        assert "--no-log" in command and "--progress-every=5" in command
        session = next(arg for arg in command if arg.startswith("--session="))
        path = Path(session.partition("=")[2]).parent
        assert path.is_dir()
        if os.name == "posix":
            assert path.stat().st_mode & 0o077 == 0
        (path / "run.rec").write_text("synthetic private state", encoding="utf-8")
        seen.append(path)
        return ProcessExit(reason="cancelled")

    monkeypatch.setattr(execution, "run_live_process", child)
    result = execution.execute_backend("john", ["john", "synthetic"], timeout=5, report=lambda _: None)
    assert result.exit_code == 130 and len(seen) == 1 and not seen[0].exists()


def test_cli_cancel_cleans_snapshot_and_prints_no_sensitive_data(monkeypatch):
    monkeypatch.setattr(cli, "load_config", dict)
    monkeypatch.setattr(cli, "which", lambda tool: tool)
    monkeypatch.setattr(cli, "write_session", lambda *_a, **_kw: pytest.fail("session was written"))
    monkeypatch.setattr(cli, "run_command", lambda *_a, **_kw: CommandResult(0, "0 | MD5 | Raw Hash\n", ""))
    seen = []

    def child(command, *, timeout, on_line):
        assert "--logfile-disable" in command and "--restore-disable" in command
        path = Path(command[command.index("--") + 1])
        assert path.exists()
        seen.append(path)
        on_line("stderr", "\x1b[31msecret-password")
        on_line("stdout", '{"status":3,"target":"secret-target"}')
        return ProcessExit(reason="cancelled")

    monkeypatch.setattr(execution, "run_live_process", child)
    result = CliRunner().invoke(cli.app, ["crack", "a" * 32, "--mask", "?d", "-t", "hashcat", "-m", "0"])
    assert result.exit_code == 130
    assert "[hashcat] running" in result.output and "cancelled" in result.output
    assert "\x1b" not in result.output and "secret" not in result.output
    assert len(seen) == 1 and not seen[0].exists()
