from __future__ import annotations

import shutil
import subprocess
import threading
from collections import deque
from collections.abc import Callable
from dataclasses import dataclass
from typing import BinaryIO


@dataclass
class CommandResult:
    code: int
    stdout: str
    stderr: str


MAX_CAPTURE_BYTES = 1024 * 1024


class _BoundedCapture:
    def __init__(self) -> None:
        self._chunks: deque[bytes] = deque()
        self._size = 0
        self._truncated = False
        self._lock = threading.Lock()

    def append(self, chunk: bytes) -> bool:
        with self._lock:
            if len(chunk) > MAX_CAPTURE_BYTES:
                self._chunks.clear()
                self._chunks.append(chunk[-MAX_CAPTURE_BYTES:])
                self._size = MAX_CAPTURE_BYTES
                self._truncated = True
                return True
            self._chunks.append(chunk)
            self._size += len(chunk)
            while self._size > MAX_CAPTURE_BYTES:
                excess = self._size - MAX_CAPTURE_BYTES
                first = self._chunks.popleft()
                self._size -= len(first)
                if len(first) > excess:
                    self._chunks.appendleft(first[excess:])
                    self._size += len(first) - excess
                self._truncated = True
            return self._truncated

    def text(self) -> str:
        with self._lock:
            output = b"".join(self._chunks).decode("utf-8", errors="replace")
            truncated = self._truncated
        if truncated:
            return f"[output truncated; showing last {MAX_CAPTURE_BYTES} bytes]\n{output}"
        return output


def _drain_output(
    stream: BinaryIO, capture: _BoundedCapture, stop: Callable[[], None] | None = None,
) -> None:
    # Read available bytes immediately when an overflow must stop the process.
    read = getattr(stream, "read1", stream.read) if stop is not None else stream.read
    try:
        while chunk := read(8192):
            if capture.append(chunk) and stop is not None:
                stop()
                break
    finally:
        stream.close()


def which(binary: str) -> str | None:
    return shutil.which(binary)


def run_command(
    command: list[str], timeout: int | None = None, *, stop_on_stdout_overflow: bool = False,
) -> CommandResult:
    if not command or any(not isinstance(argument, str) or "\x00" in argument for argument in command):
        return CommandResult(code=-1, stdout="", stderr="Invalid command arguments")
    if timeout is not None and timeout <= 0:
        return CommandResult(code=-1, stdout="", stderr="Timeout must be greater than zero")
    stdout_capture = _BoundedCapture()
    stderr_capture = _BoundedCapture()
    try:
        proc = subprocess.Popen(
            command,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            shell=False,
        )
    except FileNotFoundError:
        return CommandResult(code=-1, stdout="", stderr=f"Command not found: {command[0]}")
    except (PermissionError, OSError, ValueError) as exc:
        return CommandResult(code=-1, stdout="", stderr=f"Could not run command: {exc}")

    assert proc.stdout is not None and proc.stderr is not None
    stop = proc.kill if stop_on_stdout_overflow else None
    readers = [
        threading.Thread(target=_drain_output, args=(proc.stdout, stdout_capture, stop), daemon=True),
        threading.Thread(target=_drain_output, args=(proc.stderr, stderr_capture), daemon=True),
    ]
    for reader in readers:
        reader.start()
    timed_out = False
    wait_error: str | None = None
    try:
        return_code = proc.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        timed_out = True
        proc.kill()
        return_code = proc.wait()
    except (OSError, ValueError) as exc:
        wait_error = f"Could not wait for command: {exc}"
        proc.kill()
        return_code = proc.wait()
    finally:
        for reader in readers:
            # A descendant may still hold inherited pipe descriptors.
            reader.join(timeout=1)

    stderr = stderr_capture.text()
    if wait_error:
        return CommandResult(-1, stdout_capture.text(), wait_error)
    if timed_out:
        stderr += f"\nCommand timed out after {timeout} seconds"
        return_code = -1
    elif any(reader.is_alive() for reader in readers):
        stderr += "\nCommand exited before its output pipes closed"
        return_code = -1
    return CommandResult(code=return_code, stdout=stdout_capture.text(), stderr=stderr)
