from __future__ import annotations

import os
import platform
import re
from pathlib import Path
from typing import TypedDict

from smartcrack import __version__
from smartcrack.backends import parse_john_formats
from smartcrack.extractors.john_extractors import EXTRACTOR_MAP
from smartcrack.utils.subprocess_safe import CommandResult, run_command, which

PROBE_TIMEOUT = 5


class ToolStatus(TypedDict):
    available: bool
    version: str | None
    status: str


class JohnStatus(ToolStatus):
    jumbo: bool | None
    format_catalog: bool


def path_status(value: object, *, directory: bool = False) -> str:
    if value is None:
        return "not configured"
    if not isinstance(value, str) or not value.strip():
        return "invalid"
    try:
        path = Path(value).expanduser()
        path.stat()
        matches_type = path.is_dir() if directory else path.is_file()
        if not matches_type:
            return "invalid type"
        mode = os.R_OK | os.W_OK | os.X_OK if directory else os.R_OK
        return "available" if os.access(path, mode) else "inaccessible"
    except FileNotFoundError:
        return "missing"
    except (OSError, ValueError, RuntimeError):
        return "inaccessible"


def _probe(binary: str, *options: str) -> CommandResult | None:
    result = run_command([binary, *options], timeout=PROBE_TIMEOUT)
    if result.code != 0 or result.stdout.startswith("[output truncated;"):
        return None
    return result


def _hashcat_status() -> ToolStatus:
    binary = which("hashcat")
    result = _probe(binary, "--version") if binary else None
    match = re.fullmatch(r"v?([0-9][a-zA-Z0-9.+-]{0,47})", result.stdout.strip()) if result else None
    return {
        "available": bool(binary),
        "version": match[1] if match else None,
        "status": "ok" if match else "probe failed" if binary else "missing",
    }


def _john_status() -> JohnStatus:
    binary = which("john")
    if binary is None:
        return {"available": False, "version": None, "status": "missing", "jumbo": None, "format_catalog": False}
    build = _probe(binary, "--list=build-info")
    catalog = _probe(binary, "--list=formats")
    readable = False
    if catalog:
        try:
            parse_john_formats(catalog.stdout)
            readable = True
        except ValueError:
            pass
    match = re.search(r"(?m)^Version:[ \t]*([0-9][a-zA-Z0-9.+-]{0,47})(?=[ \t\n]|$)",
                      build.stdout) if build else None
    if match is None:
        # John Core advertises its version in the usage banner when invoked without arguments.
        banner = run_command([binary], timeout=PROBE_TIMEOUT)
        if banner.code in (0, 1) and not banner.stdout.startswith("[output truncated;"):
            match = re.search(r"(?m)^John the Ripper(?: password cracker)?(?:,)?(?: version)?[ \t]+"
                              r"([0-9][a-zA-Z0-9.+-]{0,47})(?=[ \t\n]|$)",
                              banner.stdout + "\n" + banner.stderr)
    version = match[1] if match else None
    jumbo = True if readable or (version and "jumbo" in version.lower()) else False if version else None
    return {"available": True, "version": version, "status": "ok" if version else "probe failed",
            "jumbo": jumbo, "format_catalog": readable}


def _opencl_status() -> str:
    binary = which("clinfo")
    if binary is None:
        return "unverified (clinfo missing)"
    result = _probe(binary, "-l")
    if result is None:
        return "probe failed"
    if re.search(r"(?m)^[ \t]*\x60?--[ \t]+Device #[0-9]+:", result.stdout):
        return "available"
    if not result.stdout.strip() or re.search(r"(?m)^Platform #[0-9]+:", result.stdout):
        return "no devices found"
    return "probe returned unrecognized output"


def collect_diagnostics() -> dict[str, object]:
    from smartcrack.config.settings import inspect_configuration

    hashcat = _hashcat_status()
    john = _john_status()
    opencl = _opencl_status()
    extractors = {kind: [name for name in names if which(name)] for kind, names in EXTRACTOR_MAP.items()}
    config_status, config = inspect_configuration()
    wordlist = path_status(config.get("default_wordlist"))
    sessions = path_status(config.get("session_dir"), directory=True)
    try:
        os_name = platform.freedesktop_os_release().get("PRETTY_NAME", platform.system())
    except OSError:
        os_name = platform.system()
    recommendations = []
    if not hashcat["available"]:
        recommendations.append("Install Hashcat and put it on PATH, then rerun doctor.")
    elif hashcat["status"] != "ok":
        recommendations.append("Check that hashcat --version runs from your terminal.")
    if not john["format_catalog"]:
        recommendations.append("Install John the Ripper Jumbo and verify john --list=formats.")
    if any(not names for names in extractors.values()):
        recommendations.append("For archive or document input, add the matching John helper to PATH.")
    if opencl != "available":
        recommendations.append("Check clinfo -l and install an OpenCL runtime such as PoCL for CPU use.")
    if config_status == "invalid":
        recommendations.append("Review config.json and .env. Correct invalid settings before running crack.")
    elif wordlist != "available":
        recommendations.append("Set a readable default wordlist with smartcrack config --wordlist <path>.")
    if sessions not in {"available", "missing", "not configured"}:
        recommendations.append("Configure a readable and writable session directory.")
    return {
        "smartcrack_version": __version__,
        "python_version": platform.python_version(),
        "operating_system": os_name,
        "hashcat": hashcat,
        "john": john,
        "extractors": extractors,
        "opencl": opencl,
        "wordlist": wordlist,
        "configuration": config_status,
        "session_directory": sessions,
        "recommendations": recommendations,
    }
