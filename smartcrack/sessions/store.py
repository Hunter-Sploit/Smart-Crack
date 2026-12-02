from __future__ import annotations

import json
import os
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from uuid import uuid4

SESSION_DIR = Path.home() / ".smartcrack" / "sessions"


def write_session(payload: dict, session_dir: Path | str | None = None) -> Path:
    directory = Path(session_dir) if session_dir is not None else SESSION_DIR
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
    out = directory / f"session_{stamp}_{uuid4().hex}.json"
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
    sessions: list[dict] = []
    for file in files:
        if limit is not None and len(sessions) >= limit:
            break
        try:
            payload = json.loads(file.read_text(encoding="utf-8"))
        except (ValueError, OSError):
            continue
        if isinstance(payload, dict):
            sessions.append(payload)
    return sessions


def get_latest_session(session_dir: Path | str | None = None) -> dict | None:
    sessions = read_sessions(limit=1, session_dir=session_dir)
    return sessions[0] if sessions else None
