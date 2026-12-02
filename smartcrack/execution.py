from __future__ import annotations

import json
import re
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from tempfile import TemporaryDirectory
from time import monotonic, time

from smartcrack.utils.live_process import ProcessExit, run_live_process

HASHCAT_STATUS = {
    0: "initializing", 1: "autotuning", 2: "self-test", 3: "running",
    4: "paused", 5: "exhausted", 6: "recovered", 7: "aborted",
    8: "quit", 9: "bypass", 10: "checkpoint", 11: "runtime limit",
    13: "error", 14: "finish requested", 16: "autodetecting",
}
JOHN_RATE = r"[0-9]{1,16}(?:\.[0-9]{1,8})?[KMGTPE]?"
JOHN_STATUS = re.compile(
    r"^(?P<guesses>[0-9]{1,18})g(?: [0-9]{1,20}p)? "
    r"(?P<elapsed>[0-9]{1,7}:[0-9]{2}:[0-9]{2}:[0-9]{2}) +"
    r"(?:(?P<progress>DONE|N/A|[0-9]{1,3}(?:\.[0-9]{1,2})?%) *)?"
    r"(?:\([^()\r\n]{0,100}\) *){0,2}"
    rf"{JOHN_RATE}g/s"
    rf"(?: {JOHN_RATE}p/s (?P<speed>{JOHN_RATE})c/s)?"
    r"(?= |$)"
)


@dataclass(frozen=True)
class BackendResult:
    summary: str
    exit_code: int
    backend_code: int | None


def _count(value: object) -> int | None:
    if isinstance(value, int) and not isinstance(value, bool) and 0 <= value < 10**40:
        return value
    return None


def _pair(value: object) -> tuple[int, int] | None:
    if isinstance(value, list) and len(value) == 2:
        done, total = _count(value[0]), _count(value[1])
        if done is not None and total is not None and 0 <= done <= total and total:
            return done, total
    return None


def hashcat_status(line: str, now: int) -> str | None:
    # Hashcat 6.2.6 clears its keyboard prompt with CR before writing JSON.
    # Parse only the last display record and never relay the prompt text.
    line = line.rpartition("\r")[2]
    if not line.lstrip().startswith("{"):
        return None
    try:
        data = json.loads(line)
    except (ValueError, RecursionError):
        return None
    if not isinstance(data, dict):
        return None
    status = _count(data.get("status"))
    if status is None or status not in HASHCAT_STATUS:
        return None
    fields = [HASHCAT_STATUS[status]]
    progress = _pair(data.get("progress"))
    if progress:
        fields.append(f"progress {progress[0]}/{progress[1]} ({progress[0] / progress[1]:.1%})")
    recovered = _pair(data.get("recovered_hashes"))
    if recovered:
        fields.append(f"recovered {recovered[0]}/{recovered[1]}")
    devices = data.get("devices")
    if isinstance(devices, list) and devices:
        speed = [_count(item.get("speed")) if isinstance(item, dict) else None for item in devices]
        if all(value is not None for value in speed):
            fields.append(f"speed {sum(value for value in speed if value is not None):,} H/s")
    start = _count(data.get("time_start"))
    stop = _count(data.get("estimated_stop"))
    if start is not None and 0 < start <= now:
        fields.append(f"elapsed {now - start}s")
        if status == 3 and stop is not None and now <= stop <= 2**63 - 1:
            fields.append(f"ETA {stop - now}s")
    return " | ".join(fields)


class BackendStatus:
    """Allowlist status metrics and retain only evidence used for classification."""

    def __init__(self, tool: str, report: Callable[[str], None]) -> None:
        self.tool = tool
        self.report = report
        self.latest: str | None = None
        self.emitted: str | None = None
        self.last_report = float("-inf")
        self.john_guesses: int | None = None
        self.john_done = False
        self.john_completed = False
        self.john_no_remaining = False
        self.john_no_loaded = False
        self.john_aborted = False

    def read_line(self, stream: str, line: str) -> None:
        if self.tool == "hashcat":
            message = hashcat_status(line, int(time())) if stream == "stdout" else None
        elif stream == "stdout":
            if line == "No password hashes left to crack (see FAQ)":
                self.john_no_remaining = True
            elif line == "No password hashes loaded (see FAQ)":
                self.john_no_loaded = True
            message = None
        else:
            message = self._john_line(line) if stream == "stderr" else None
        if message is not None:
            self.latest = message
            if monotonic() - self.last_report >= 1:
                self.flush()

    def _john_line(self, line: str) -> str | None:
        if re.fullmatch(r"Session(?: [^\r\n]+)? completed", line):
            self.john_completed = True
        elif line == "Session aborted" or line.startswith("Session stopped ("):
            self.john_aborted = True
        match = JOHN_STATUS.match(line)
        if match is None:
            return None
        self.john_guesses = int(match["guesses"])
        progress = match["progress"]
        self.john_done = progress == "DONE"
        fields = [f"guesses {self.john_guesses}", f"elapsed {match['elapsed']}"]
        if self.john_done:
            fields.append("wordlist complete")
        elif progress and progress.endswith("%") and float(progress[:-1]) <= 100:
            fields.append(f"progress {progress}")
        if match["speed"]:
            fields.append(f"speed {match['speed']} crypts/s")
        return " | ".join(fields)

    def flush(self) -> None:
        if self.latest is not None and self.latest != self.emitted:
            self.report(f"[{self.tool}] {self.latest}")
            self.emitted = self.latest
            self.last_report = monotonic()

    def result(self, process: ProcessExit) -> BackendResult:
        code = process.code
        if process.reason is not None:
            mapped = {"cancelled": 130, "timed out": 124}
            return BackendResult(process.reason, mapped.get(process.reason, 2), code)
        if code is None:
            return BackendResult("missing exit status", 2, None)
        if code < 0:
            return BackendResult(f"terminated by signal {-code}", 128 - code, code)
        if self.tool == "hashcat":
            outcome = {
                0: "targets recovered or already known",
                1: "workload exhausted",
                2: "backend aborted",
                3: "backend stopped at checkpoint",
                4: "backend runtime limit reached",
                5: "backend stopped after finishing the current attack",
            }.get(code, f"backend failed (exit {code})")
        elif self.john_aborted:
            return BackendResult("backend aborted or stopped", code or 2, code)
        elif code != 0:
            outcome = f"backend failed (exit {code})"
        elif self.john_no_loaded:
            return BackendResult("no hashes loaded; check the input and selected format", 2, code)
        elif self.john_no_remaining:
            outcome = "no hashes left to crack"
        elif self.john_guesses:
            outcome = f"reported {self.john_guesses} successful guesses"
        elif self.john_completed and self.john_done and self.john_guesses == 0:
            outcome = "workload exhausted without a recovery"
        else:
            outcome = "completed; recovery unconfirmed"
        return BackendResult(outcome, code, code)


def execute_backend(
    tool: str, command: list[str], *, timeout: int, report: Callable[[str], None],
) -> BackendResult:
    status = BackendStatus(tool, report)
    if tool == "hashcat":
        options = ["--status", "--status-json", "--status-timer=5", "--logfile-disable", "--restore-disable"]
        result = run_live_process([command[0], *options, *command[1:]], timeout=timeout, on_line=status.read_line)
    else:
        with TemporaryDirectory(prefix="smartcrack-john-") as scratch:
            options = ["--no-log", "--progress-every=5", f"--session={Path(scratch) / 'run'}"]
            result = run_live_process([command[0], *options, *command[1:]], timeout=timeout, on_line=status.read_line)
    status.flush()
    return status.result(result)
