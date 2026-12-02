from __future__ import annotations

import os
import selectors
import signal
import subprocess
from collections.abc import Callable
from dataclasses import dataclass
from time import monotonic, sleep

MAX_RECORD_BYTES = 1024 * 1024
MAX_STREAM_BYTES = 64 * 1024 * 1024
SHUTDOWN_GRACE = 0.5
PIPE_GRACE = 1.0


@dataclass(frozen=True)
class ProcessExit:
    code: int | None = None
    reason: str | None = None


def _signal_group(pid: int, signal_number: int) -> bool:
    try:
        os.killpg(pid, signal_number)
    except ProcessLookupError:
        return False
    return True


def _stop_group(process: subprocess.Popen[bytes], *, interrupted: bool) -> None:
    """Give this run's process group a bounded chance to stop."""
    initial = signal.SIGINT if interrupted else signal.SIGTERM
    present = True
    try:
        present = _signal_group(process.pid, initial)
        if present:
            deadline = monotonic() + SHUTDOWN_GRACE
            while monotonic() < deadline:
                process.poll()
                present = _signal_group(process.pid, 0)
                if not present:
                    break
                sleep(0.025)
    except KeyboardInterrupt:
        pass
    finally:
        if present:
            _signal_group(process.pid, signal.SIGKILL)
        try:
            process.wait(timeout=SHUTDOWN_GRACE)
        except (subprocess.TimeoutExpired, KeyboardInterrupt):
            pass


def _pump(
    process: subprocess.Popen[bytes], deadline: float, on_line: Callable[[str, str], None],
) -> ProcessExit:
    assert process.stdout is not None and process.stderr is not None
    pending = {"stdout": bytearray(), "stderr": bytearray()}
    total = 0
    drain_deadline: float | None = None
    with selectors.DefaultSelector() as selector:
        selector.register(process.stdout, selectors.EVENT_READ, "stdout")
        selector.register(process.stderr, selectors.EVENT_READ, "stderr")
        while True:
            now = monotonic()
            code = process.poll()
            if code is not None:
                if not selector.get_map():
                    return ProcessExit(code)
                if drain_deadline is None:
                    drain_deadline = now + PIPE_GRACE
                elif now >= drain_deadline:
                    return ProcessExit(code, "output pipes stayed open")
            if now >= deadline:
                return ProcessExit(reason="timed out")
            wake = min(deadline, now + 0.1, drain_deadline or deadline)
            for key, _ in selector.select(max(0.0, wake - now)):
                chunk = os.read(key.fd, 8192)
                if not chunk:
                    selector.unregister(key.fileobj)
                    continue
                total += len(chunk)
                if total > MAX_STREAM_BYTES:
                    return ProcessExit(reason="output limit exceeded")
                stream: str = key.data
                buffer = pending[stream]
                search_from = len(buffer)
                buffer.extend(chunk)
                while (end := buffer.find(b"\n", search_from)) >= 0:
                    if end > MAX_RECORD_BYTES:
                        return ProcessExit(reason="output limit exceeded")
                    line = bytes(buffer[:end]).decode("utf-8", errors="replace")
                    del buffer[:end + 1]
                    on_line(stream, line.strip("\r"))
                    search_from = 0
                if len(buffer) > MAX_RECORD_BYTES:
                    return ProcessExit(reason="output limit exceeded")


def run_live_process(
    command: list[str], *, timeout: int, on_line: Callable[[str, str], None],
) -> ProcessExit:
    """Stream complete records from both pipes without a shell or raw output retention."""
    if os.name != "posix":
        return ProcessExit(reason="live backend execution requires POSIX pipes")
    try:
        process: subprocess.Popen[bytes] = subprocess.Popen(
            command,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            shell=False,
            start_new_session=True,
        )
    except (OSError, ValueError):
        return ProcessExit(reason="could not start backend")
    except KeyboardInterrupt:
        return ProcessExit(reason="cancelled")

    result: ProcessExit | None = None
    try:
        result = _pump(process, monotonic() + timeout, on_line)
        return result
    except KeyboardInterrupt:
        result = ProcessExit(reason="cancelled")
        return result
    except OSError:
        result = ProcessExit(reason="could not read backend output")
        return result
    finally:
        try:
            if result is None or result.reason:
                _stop_group(process, interrupted=result is not None and result.reason == "cancelled")
        finally:
            assert process.stdout is not None and process.stderr is not None
            process.stdout.close()
            process.stderr.close()
