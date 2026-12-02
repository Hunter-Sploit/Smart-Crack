from __future__ import annotations

import json
import os
import re
import tempfile
from fnmatch import fnmatchcase
from pathlib import Path
from typing import Any

import typer
from rich.console import Console
from rich.table import Table

from smartcrack.config.settings import load_config, reset_config, set_default_wordlist
from smartcrack.detectors.input_detector import DetectionResult, detect_input
from smartcrack.extractors.john_extractors import extract_hash
from smartcrack.identifiers.hash_identifier import (
    extract_hash_from_credential_string,
    get_identification_table_data,
    identify_hash,
)
from smartcrack.sessions.store import write_session
from smartcrack.utils.subprocess_safe import run_command, which

app = typer.Typer(name="smartcrack", help="SmartCrack: identify hashes and crack with hashcat/john")
console = Console()
MAX_HASH_LINE_LENGTH = 1024 * 1024


def _first_hash_line(path: Path) -> str:
    """Read the first non-comment hash line without loading the whole file."""
    with path.open("r", encoding="utf-8", errors="replace") as stream:
        while line := stream.readline(MAX_HASH_LINE_LENGTH + 1):
            if len(line) > MAX_HASH_LINE_LENGTH:
                raise ValueError("Hash input line exceeds 1 MiB")
            value = line.strip()
            if value and not value.startswith(("#", "//", ";")):
                return value
    raise ValueError("Input file contains no hash lines")


def _identification_lines(target: str, path: Path | None) -> list[str]:
    if path is None:
        source = target.splitlines() or [target]
        return [line.strip() for line in source if line.strip() and not line.strip().startswith(("#", "//", ";"))][:50]

    lines: list[str] = []
    with path.open("r", encoding="utf-8", errors="replace") as stream:
        while len(lines) < 50:
            line = stream.readline(MAX_HASH_LINE_LENGTH + 1)
            if not line:
                break
            if len(line) > MAX_HASH_LINE_LENGTH:
                raise ValueError("Hash input line exceeds 1 MiB")
            value = line.strip()
            if value and not value.startswith(("#", "//", ";")):
                lines.append(value)
    return lines


def _write_temporary_hash(content: str) -> str:
    fd, tmp_path = tempfile.mkstemp(suffix=".hash", text=True)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as stream:
            stream.write(content.rstrip("\r\n") + "\n")
        return tmp_path
    except BaseException:
        Path(tmp_path).unlink(missing_ok=True)
        raise


@app.command()
def identify(
    target: str = typer.Argument(None, help="Hash string, dump line, or file path"),
    wordlist: str = typer.Option("wordlist.txt", "--wordlist", "-w", help="Wordlist for command examples"),
    json_output: bool = typer.Option(False, "--json", help="Output as JSON"),
) -> None:
    """Identify hash type(s) and show candidate hashcat/john commands."""
    if not target:
        target = typer.prompt("Enter hash, dump line, or file path to identify", default="")
        if not target.strip():
            console.print("No input provided. Usage: smartcrack identify <hash_or_file>")
            return
    detection = detect_input(target.strip())
    try:
        lines = _identification_lines(target, detection.input_path)
    except (OSError, ValueError) as exc:
        raise typer.BadParameter(f"Could not read input: {exc}") from exc
    if not lines:
        raise typer.BadParameter("Input contains no hashes")

    all_results: list[dict[str, Any]] = []
    for line in lines:
        candidates = identify_hash(line, wordlist)
        rows = get_identification_table_data(candidates) if candidates else [{
            "candidate": "Unknown", "confidence": "0%", "hashcat_mode": "-", "john_format": "-",
            "hashcat_cmd": "-", "john_cmd": "-", "notes": "no match"
        }]
        all_results.append({"input": line[:80], "candidates": rows})

    if json_output:
        console.print_json(json.dumps(all_results))
        return

    for result in all_results:
        if len(all_results) > 1:
            console.print(f"\n[bold]Input:[/bold] {result['input']}")
        table = Table(title="Identification Results" if len(all_results) == 1 else None)
        for column in ("Candidate", "Conf.", "Hashcat Mode", "John Format", "Hashcat Command", "John Command", "Notes"):
            table.add_column(column)
        for row in result["candidates"]:
            table.add_row(row["candidate"], row["confidence"], row["hashcat_mode"], row["john_format"],
                          row["hashcat_cmd"], row["john_cmd"], row["notes"])
        console.print(table)


@app.command()
def config(
    wordlist: str = typer.Option(None, help="Set default wordlist path"),
    show: bool = typer.Option(False, "--show", help="Display current configuration"),
    reset: bool = typer.Option(False, "--reset", help="Reset configuration to defaults"),
) -> None:
    """Manage configuration."""
    if reset:
        reset_config()
        console.print("[yellow]Configuration reset to defaults[/yellow]")
    elif wordlist:
        set_default_wordlist(wordlist)
        console.print(f"[green]Default wordlist set:[/green] {wordlist}")
    else:
        console.print(load_config())


def _prepare_hash_input(target: str, detection: DetectionResult) -> tuple[str, str, str | None]:
    """Return backend input path, first hash value, and any temporary path."""
    path = detection.input_path
    if path is not None:
        if detection.kind in {"pdf", "zip", "rar", "7z", "office", "ssh"}:
            extracted = extract_hash(path.resolve(), detection.kind)
            if not extracted:
                raise ValueError(
                    f"Could not extract a hash from this {detection.kind} file; "
                    "check that the matching John extractor is installed and supports it"
                )
            content = "\n".join(item.raw_hash for item in extracted)
            tmp_path = _write_temporary_hash(content)
            return tmp_path, extracted[0].raw_hash, tmp_path
        return str(path.resolve()), extract_hash_from_credential_string(_first_hash_line(path))[0], None

    if detection.kind == "private_key":
        raise ValueError("Pass a private-key file so the John SSH extractor can process it")
    value = "\n".join(extract_hash_from_credential_string(line)[0]
                      for line in target.splitlines() if line.strip())
    if not value:
        raise ValueError("Hash input is empty")
    tmp_path = _write_temporary_hash(value)
    return tmp_path, value.splitlines()[0].strip(), tmp_path


def _wordlist_error(wordlist: str | None) -> str | None:
    if not wordlist:
        return "No wordlist configured. Use `smartcrack config --wordlist <path>` or --wordlist."
    try:
        if not Path(wordlist).is_file():
            return f"Wordlist does not exist or is not a file: {wordlist}"
    except OSError:
        return f"Wordlist path is not accessible: {wordlist}"
    return None


def _validate_john_format(binary: str, format_name: str) -> None:
    result = run_command([binary, "--list=formats"], timeout=30)
    if result.code != 0:
        message = result.stderr.strip() or result.stdout.strip() or "no format list returned"
        raise ValueError(f"Could not check John formats: {message}")
    available = {
        token.casefold()
        for token in re.findall(r"[A-Za-z0-9_+.-]+", f"{result.stdout}\n{result.stderr}")
    }
    requested = [part.strip().casefold() for part in format_name.split(",") if part.strip()]
    if not requested or any(not any(fnmatchcase(candidate, pattern) for candidate in available) for pattern in requested):
        raise ValueError(f"John format '{format_name}' is not available in this build")


@app.command()
def crack(
    target: str = typer.Argument(None, help="Hash string, dump line, or file path"),
    toolname: str = typer.Option(None, "--toolname", "-t", help="Cracking tool: hashcat or john"),
    hashcat_mode: int = typer.Option(None, "--hashcat-mode", "-m", help="Override auto-detected hashcat mode"),
    john_format: str = typer.Option(None, "--john-format", "-f", help="Override auto-detected john format"),
    wordlist: str = typer.Option(None, "--wordlist", "-w", help="Path to wordlist"),
    mask: str = typer.Option(None, "--mask", help="Hashcat mask for brute-force (implies -a 3)"),
    rules: str = typer.Option(None, "--rules", help="John rules section or config file containing rules"),
) -> None:
    """Crack a hash using Hashcat or John."""
    if not target:
        target = typer.prompt("Enter hash string or file path to crack", default="")
        if not target.strip():
            console.print("No target provided. Usage: smartcrack crack <target>")
            return
    toolname = toolname.lower() if toolname else ""
    if toolname and toolname not in {"hashcat", "john"}:
        raise typer.BadParameter("toolname must be 'hashcat' or 'john'")
    if mask and toolname and toolname != "hashcat":
        raise typer.BadParameter("--mask is supported only with hashcat")
    if rules and toolname and toolname != "john":
        raise typer.BadParameter("--rules is supported only with john")

    cfg = load_config()
    selected_wordlist = wordlist or cfg.get("default_wordlist")
    if not selected_wordlist and not mask:
        for candidate in (Path("wordlist_sample.txt"), Path(__file__).parent.parent / "wordlist_sample.txt",
                          Path("/usr/share/wordlists/rockyou.txt"), Path("/usr/share/john/password.lst")):
            if candidate.is_file():
                selected_wordlist = str(candidate)
                console.print(f"Using detected wordlist: {selected_wordlist}", markup=False)
                break
        if not selected_wordlist:
            selected_wordlist = typer.prompt("Enter path to wordlist (or press Enter to cancel)", default="").strip()
    if not mask:
        error = _wordlist_error(selected_wordlist)
        if error:
            raise typer.BadParameter(error)
    detection = detect_input(target)
    temp_hash_file: str | None = None
    try:
        hash_input, hash_value, temp_hash_file = _prepare_hash_input(target, detection)
        candidates = identify_hash(hash_value, selected_wordlist or "wordlist.txt")
        top = candidates[0] if candidates else None
        if not toolname:
            has_hashcat, has_john = which("hashcat"), which("john")
            if mask or hashcat_mode is not None:
                toolname = "hashcat"
            elif rules or john_format:
                toolname = "john"
            elif has_hashcat and top and top.hashcat_mode is not None:
                toolname = "hashcat"
            elif has_john and top and top.john_format:
                toolname = "john"
            else:
                toolname = "hashcat" if has_hashcat else "john"
            console.print(f"Auto-detected cracking tool: {toolname}")
        binary = which(toolname)
        if not binary:
            console.print(f"{toolname} not found in PATH")
            raise typer.Exit(code=2)
        if toolname == "hashcat":
            mode = hashcat_mode if hashcat_mode is not None else (top.hashcat_mode if top else None)
            if hashcat_mode is not None and hashcat_mode < 0:
                raise typer.BadParameter("Hashcat mode must be a non-negative integer")
            if mode is None:
                raise typer.BadParameter(
                    "No unambiguous hashcat mode detected. Use --hashcat-mode with a verified mode."
                )
            command = [binary, "-m", str(mode), "-a", "3" if mask else "0", hash_input]
            if mask:
                command.append(mask)
            elif selected_wordlist:
                command.append(str(Path(selected_wordlist).resolve()))
        else:
            fmt = john_format or (top.john_format if top else None)
            if fmt:
                _validate_john_format(binary, fmt)
            command = [binary, f"--wordlist={selected_wordlist}", hash_input]
            if fmt:
                command.insert(1, f"--format={fmt}")
            if rules:
                rules_path = Path(rules)
                if rules_path.is_file():
                    command[1:1] = [f"--config={rules_path}", "--rules"]
                else:
                    command.insert(1, f"--rules={rules}")

        console.print(f"[bold]Running:[/bold] {' '.join(command)}", markup=False, highlight=False)
        result = run_command(command, timeout=cfg.get("timeout_seconds", 3600))
        if result.stdout:
            console.print(result.stdout, markup=False, highlight=False, end="")
        if result.stderr:
            console.print(result.stderr, markup=False, highlight=False, end="")
        if result.code == -1:
            raise typer.Exit(code=2)
        if result.code != 0:
            raise typer.Exit(code=result.code if result.code > 0 else 1)

        if selected_wordlist:
            set_default_wordlist(selected_wordlist)
        session_dir = Path(cfg.get("session_dir", Path.home() / ".smartcrack" / "sessions")).expanduser()
        write_session({
            "target": target,
            "tool": toolname,
            "detected_kind": detection.kind,
            "hash_candidates": [candidate.__dict__ for candidate in candidates],
            "command": command,
            "return_code": result.code,
        }, session_dir=session_dir)
    except (OSError, ValueError) as exc:
        raise typer.BadParameter(str(exc)) from exc
    finally:
        if temp_hash_file:
            Path(temp_hash_file).unlink(missing_ok=True)


if __name__ == "__main__":
    app()
