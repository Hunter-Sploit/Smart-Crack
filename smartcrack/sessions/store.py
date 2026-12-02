from __future__ import annotations

import json
import os
import tempfile
from datetime import datetime, timezone
from pathlib import Path

SESSION_DIR = Path.home() / ".smartcrack" / "sessions"


def write_session(payload: dict, session_dir: Path | str | None = None) -> Path:
    directory = Path(session_dir) if session_dir is not None else SESSION_DIR
    directory.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
    out = directory / f"session_{stamp}.json"
    fd, temp_name = tempfile.mkstemp(prefix="session-", suffix=".tmp", dir=directory)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as stream:
            json.dump(payload, stream, indent=2)
            stream.write("\n")
        os.replace(temp_name, out)
    except BaseException:
        Path(temp_name).unlink(missing_ok=True)
        raise
    return out


def read_sessions(limit: int | None = None, session_dir: Path | str | None = None) -> list[dict]:
    directory = Path(session_dir) if session_dir is not None else SESSION_DIR
    if not directory.exists():
        return []
    files = sorted(directory.glob("session_*.json"), reverse=True)
    if limit is not None:
        files = files[: max(0, limit)]
    sessions = []
    for f in files:
        try:
            sessions.append(json.loads(f.read_text(encoding="utf-8")))
        except (json.JSONDecodeError, OSError):
            continue
    return sessions


def get_latest_session(session_dir: Path | str | None = None) -> dict | None:
    sessions = read_sessions(limit=1, session_dir=session_dir)
    return sessions[0] if sessions else None
