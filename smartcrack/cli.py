from __future__ import annotations

import json
import os
import re
import tempfile
from collections.abc import Generator, Iterable
from contextlib import closing
from fnmatch import fnmatchcase
from itertools import islice
from pathlib import Path
from typing import Any

import typer
from rich.console import Console
from rich.table import Table
from rich.text import Text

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


def _hash_lines(path: Path) -> Generator[str, None, None]:
    with path.open("r", encoding="utf-8-sig", errors="replace") as stream:
        while line := stream.readline(MAX_HASH_LINE_LENGTH + 1):
            if len(line) > MAX_HASH_LINE_LENGTH:
                raise ValueError("Hash input line exceeds 1 MiB")
            value = line.strip()
            if value and not value.startswith(("#", "//", ";")):
                yield value


def _first_hash_line(path: Path) -> str:
    with closing(_hash_lines(path)) as lines:
        first = next(lines, None)
    if first is None:
        raise ValueError("Input file contains no hash lines")
    return first


def _identification_lines(target: str, path: Path | None) -> list[str]:
    if path is None:
        return [line.strip() for line in target.splitlines()
                if line.strip() and not line.strip().startswith(("#", "//", ";"))][:50]
    with closing(_hash_lines(path)) as lines:
        return list(islice(lines, 50))


def _terminal_text(value: str) -> str:
    return re.sub(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]", "", value)


def _write_temporary_hash(content: str | Iterable[str]) -> str:
    fd, tmp_path = tempfile.mkstemp(suffix=".hash", text=True)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as stream:
            if isinstance(content, str):
                stream.write(content.rstrip("\r\n") + "\n")
            else:
                stream.writelines(f"{line}\n" for line in content)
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
            console.print("Input:", _terminal_text(result["input"]), markup=False)
        table = Table(title="Identification Results" if len(all_results) == 1 else None,
                      caption="Scores rank candidates and do not confirm a format.")
        for column in ("Candidate", "Conf.", "Hashcat Mode", "John Format", "Hashcat Command", "John Command", "Notes"):
            table.add_column(column)
        for row in result["candidates"]:
            table.add_row(*(Text(_terminal_text(row[key])) for key in (
                "candidate", "confidence", "hashcat_mode", "john_format", "hashcat_cmd",
                "john_cmd", "notes",
            )))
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
        console.print("Default wordlist set:", _terminal_text(wordlist), markup=False)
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
        first = _first_hash_line(path)
        if extract_hash_from_credential_string(first)[0] != first:
            with closing(_hash_lines(path)) as file_lines:
                tmp_path = _write_temporary_hash(
                    clean for line in file_lines if (clean := extract_hash_from_credential_string(line)[0])
                )
            return tmp_path, first, tmp_path
        return str(path.resolve()), first, None

    if detection.kind == "private_key":
        raise ValueError("Pass a private-key file so the John SSH extractor can process it")
    lines = [line.strip() for line in target.splitlines()
             if line.strip() and not line.strip().startswith(("#", "//", ";"))]
    if not lines:
        raise ValueError("Hash input is empty")
    hashes = [extract_hash_from_credential_string(line)[0] for line in lines]
    if not all(hashes):
        raise ValueError("Hash input is empty")
    tmp_path = _write_temporary_hash("\n".join(hashes))
    return tmp_path, hashes[0], tmp_path


def _wordlist_error(wordlist: str | None) -> str | None:
    if not wordlist:
        return "No wordlist configured. Use `smartcrack config --wordlist <path>` or --wordlist."
    try:
        if not Path(wordlist).is_file():
            return f"Wordlist does not exist or is not a file: {wordlist}"
    except OSError:
        return f"Wordlist path is not accessible: {wordlist}"
    return None


def _backend_catalog(command: list[str], name: str) -> str:
    result = run_command(command, timeout=30)
    if result.code != 0:
        message = next(
            (line for line in reversed((result.stderr or result.stdout).splitlines()) if line.strip()),
            "no diagnostic returned",
        )
        raise ValueError(f"Could not check {name}: {_terminal_text(message)[:300]}")
    return result.stdout


def _validate_hashcat_mode(binary: str, mode: int, alternate: int | None = None) -> int:
    catalog = _backend_catalog([binary, "--help"], "Hashcat modes")
    modes = {int(value) for value in re.findall(r"(?m)^[ \t]*([0-9]{1,8})[ \t]+\|[^|\n]+\|[^|\n]+$", catalog)}
    if not modes:
        raise ValueError("Hashcat returned no readable mode catalog")
    if mode in modes:
        return mode
    if alternate is not None and alternate in modes:
        return alternate
    requested = f"{mode} or {alternate}" if alternate is not None else str(mode)
    raise ValueError(f"Hashcat mode {requested} is not available in this build")


def _john_labels(catalog: str) -> set[str]:
    if not catalog.strip():
        raise ValueError("John returned an empty format catalog")
    if not re.fullmatch(r"[A-Za-z0-9_+.,\s-]+", catalog):
        raise ValueError("John returned an unreadable format catalog")
    return {token.casefold() for token in re.findall(r"[A-Za-z0-9_+.-]+", catalog)}


def _validate_john_format(binary: str, format_name: str) -> None:
    available = _john_labels(_backend_catalog([binary, "--list=formats"], "John formats"))
    requested = [part.strip().casefold() for part in format_name.split(",")]
    for part in requested:
        if part and any(fnmatchcase(candidate, part) for candidate in available - {"dynamic_n"}):
            continue
        # The unfiltered Jumbo list may show only "dynamic_n". A targeted listing
        # validates that this particular built-in or user-defined format exists.
        if re.fullmatch(r"dynamic_[0-9]{1,6}", part):
            filtered = _backend_catalog([binary, "--list=formats", f"--format={part}"], "John formats")
            if part in _john_labels(filtered):
                continue
        raise ValueError(f"John format '{_terminal_text(format_name)}' is not available in this build")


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
    if (rules or john_format) and (mask or hashcat_mode is not None):
        raise typer.BadParameter("Choose options for one backend")
    if hashcat_mode is not None and toolname == "john":
        raise typer.BadParameter("--hashcat-mode is supported only with hashcat")
    if john_format and toolname == "hashcat":
        raise typer.BadParameter("--john-format is supported only with john")
    if rules and toolname and toolname != "john":
        raise typer.BadParameter("--rules is supported only with john")

    try:
        cfg = load_config()
    except (ValueError, OSError) as exc:
        raise typer.BadParameter("Could not load SmartCrack configuration") from exc
    selected_wordlist = wordlist or cfg.get("default_wordlist")
    if not selected_wordlist and not mask:
        for candidate in (Path("wordlist_sample.txt"), Path(__file__).parent.parent / "wordlist_sample.txt",
                          Path("/usr/share/wordlists/rockyou.txt"), Path("/usr/share/john/password.lst")):
            if candidate.is_file():
                selected_wordlist = str(candidate)
                console.print("Using detected wordlist:", _terminal_text(selected_wordlist), markup=False)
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
        candidate_input = _identification_lines(target, None)[0] if detection.input_path is None else hash_value
        candidates = identify_hash(candidate_input, selected_wordlist or "wordlist.txt")
        if not candidates and candidate_input != hash_value:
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
            alternate = top.hashcat_alternate_mode if top and hashcat_mode is None else None
            mode = _validate_hashcat_mode(binary, mode, alternate)
            command = [binary, "-m", str(mode), "-a", "3" if mask else "0", "--", hash_input]
            if mask:
                command.append(mask)
            elif selected_wordlist:
                command.append(str(Path(selected_wordlist).resolve()))
        else:
            fmt = john_format or (top.john_format if top else None)
            if fmt:
                _validate_john_format(binary, fmt)
            elif top is not None:
                raise typer.BadParameter("No John format mapped for this candidate; specify --john-format if appropriate")
            command = [binary, f"--wordlist={selected_wordlist}", hash_input]
            if fmt:
                command.insert(1, f"--format={fmt}")
            if rules:
                rules_path = Path(rules)
                if rules_path.is_file():
                    command[1:1] = [f"--config={rules_path}", "--rules"]
                else:
                    command.insert(1, f"--rules={rules}")

        if len(candidates) > 1 and hashcat_mode is None and not john_format:
            console.print("Multiple possible formats. Review the selected mode or format before relying on results.")
        console.print(f"Running {toolname}.")
        result = run_command(command, timeout=cfg.get("timeout_seconds", 3600))
        if result.stdout:
            console.print(_terminal_text(result.stdout), markup=False, highlight=False, end="")
        if result.stderr:
            console.print(_terminal_text(result.stderr), markup=False, highlight=False, end="")
        if result.code == -1:
            raise typer.Exit(code=2)
        if result.code != 0:
            raise typer.Exit(code=result.code if result.code > 0 else 1)

        if selected_wordlist and not mask:
            set_default_wordlist(selected_wordlist)
        session_dir = Path(cfg.get("session_dir", Path.home() / ".smartcrack" / "sessions")).expanduser()
        write_session({
            "tool": toolname,
            "detected_kind": detection.kind,
            "hash_candidates": [candidate.name for candidate in candidates],
            "return_code": result.code,
        }, session_dir=session_dir)
    except (OSError, ValueError) as exc:
        raise typer.BadParameter(str(exc)) from exc
    finally:
        if temp_hash_file:
            Path(temp_hash_file).unlink(missing_ok=True)


if __name__ == "__main__":
    app()
