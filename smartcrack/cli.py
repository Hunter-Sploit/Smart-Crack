from __future__ import annotations

import json
import os
import re
import stat
import sys
import tempfile
from collections.abc import Generator, Iterable
from contextlib import closing
from io import StringIO
from itertools import islice
from pathlib import Path
from typing import Any

import typer
from rich.console import Console
from rich.table import Table
from rich.text import Text

from smartcrack.backends import has_john_format, parse_hashcat_modes, parse_john_formats
from smartcrack.detectors.input_detector import DetectionResult, detect_input
from smartcrack.diagnostics import collect_diagnostics, path_status
from smartcrack.execution import execute_backend
from smartcrack.extractors.john_extractors import EXTRACTOR_MAP, check_inline_payload, extract_hash
from smartcrack.identifiers.hash_identifier import (
    extract_hash_from_credential_string,
    get_identification_table_data,
    identify_hash,
)
from smartcrack.models import HashCandidate
from smartcrack.sessions.store import write_session
from smartcrack.utils.subprocess_safe import run_command, which

app = typer.Typer(name="smartcrack", help="SmartCrack: identify hashes and crack with hashcat/john")
console = Console()
MAX_HASH_LINE_LENGTH = 1024 * 1024
MAX_HASH_INPUT_BYTES = 16 * 1024 * 1024
MAX_BATCH_RECORDS = 100_000
DEFAULT_IDENTIFY_LIMIT = 50
MAX_IDENTIFY_LIMIT = 200


def load_config() -> dict[str, object]:
    from smartcrack.config.settings import load_cli_config

    return load_cli_config()


def set_default_wordlist(path: str) -> None:
    from smartcrack.config.settings import set_default_wordlist as save_wordlist

    save_wordlist(path)


def _hash_lines(path: Path) -> Generator[str, None, None]:
    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
    with os.fdopen(os.open(path, flags), "rb") as stream:
        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
            raise ValueError("Hash input must be a regular file")
        total = 0
        while line := stream.readline(min(MAX_HASH_LINE_LENGTH, MAX_HASH_INPUT_BYTES - total) + 1):
            if len(line) > MAX_HASH_LINE_LENGTH:
                raise ValueError("Hash input line exceeds 1 MiB")
            first = total == 0
            total += len(line)
            if total > MAX_HASH_INPUT_BYTES:
                raise ValueError("Hash input exceeds the 16 MiB byte budget")
            try:
                value = line.decode("utf-8-sig" if first else "utf-8").strip()
            except UnicodeDecodeError:
                raise ValueError("Hash input is not valid UTF-8") from None
            if value and not value.startswith(("#", "//", ";")):
                yield value


def _first_hash_line(path: Path) -> str:
    with closing(_hash_lines(path)) as lines:
        first = next(lines, None)
    if first is None:
        raise ValueError("Input file contains no hash lines")
    return first


def _raw_lines(target: str) -> Generator[str, None, None]:
    with StringIO(target.removeprefix("\ufeff"), newline=None) as stream:
        total = 0
        while line := stream.readline(MAX_HASH_LINE_LENGTH + 1):
            size = len(line.encode("utf-8"))
            total += size
            if size > MAX_HASH_LINE_LENGTH:
                raise ValueError("Hash input line exceeds 1 MiB")
            if total > MAX_HASH_INPUT_BYTES:
                raise ValueError("Hash input exceeds the 16 MiB byte budget")
            value = line.strip()
            if value and not value.startswith(("#", "//", ";")):
                yield value


def _identification_lines(target: str, path: Path | None, limit: int = DEFAULT_IDENTIFY_LIMIT) -> list[str]:
    if path is None:
        return list(islice(_raw_lines(target), limit))
    with closing(_hash_lines(path)) as lines:
        return list(islice(lines, limit))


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
    limit: int = typer.Option(DEFAULT_IDENTIFY_LIMIT, "--limit", min=1, max=MAX_IDENTIFY_LIMIT,
                              help="Maximum number of input records to identify"),
) -> None:
    """Identify hash type(s) and show candidate hashcat/john commands."""
    if not target:
        target = typer.prompt("Enter hash, dump line, or file path to identify", default="")
        if not target.strip():
            console.print("No input provided. Usage: smartcrack identify <hash_or_file>")
            return
    detection = detect_input(target.strip())
    try:
        if detection.kind in EXTRACTOR_MAP or detection.kind == "private_key":
            raise ValueError("Identify expects hash text. Use an authorized file with crack for extraction.")
        if detection.kind in {"binary_file", "unreadable_file", "non_regular_file"}:
            raise ValueError("Identify expects a readable text file or a hash string")
        lines = _identification_lines(target, detection.input_path, limit + 1)
    except (OSError, ValueError) as exc:
        raise typer.BadParameter(f"Could not read input: {exc}") from exc
    if not lines:
        raise typer.BadParameter("Input contains no hashes")

    if len(lines) > limit:
        lines.pop()
        typer.echo(f"Identification results truncated to {limit} records. Use --limit to adjust the cap.",
                   err=True)

    all_results: list[dict[str, Any]] = []
    for line in lines:
        candidates = identify_hash(line, wordlist)
        rows = get_identification_table_data(candidates) if candidates else [{
            "candidate": "Unknown", "confidence": "0%", "hashcat_mode": "-", "john_format": "-",
            "hashcat_cmd": "-", "john_cmd": "-", "notes": "no match"
        }]
        payload, account, _ = extract_hash_from_credential_string(line)
        credential = account or any(c.john_format == "netntlmv2" for c in candidates)
        credential = credential or payload.casefold().startswith("$krb5")
        all_results.append({"input": "[credential record]" if credential else payload[:80], "candidates": rows})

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
def doctor(
    json_output: bool = typer.Option(False, "--json", help="Output diagnostics as JSON"),
) -> None:
    """Check the Linux environment, backends, and configuration without making changes."""
    report = collect_diagnostics()
    if json_output:
        console.print_json(json.dumps(report))
        return
    console.print(f"SmartCrack {report['smartcrack_version']}  •  Python {report['python_version']}")
    for label, key in (
        ("OS", "operating_system"), ("Hashcat", "hashcat"), ("John", "john"),
        ("OpenCL", "opencl"), ("Wordlist", "wordlist"), ("Configuration", "configuration"),
        ("Session directory", "session_directory"),
    ):
        value = report[key]
        if isinstance(value, dict):
            version = value.get("version")
            details = str(value["status"]) + (f" ({version})" if version else "")
            if key == "john":
                details += f", Jumbo: {value.get('jumbo')}, format catalog: {value.get('format_catalog')}"
        else:
            details = str(value)
        console.print(f"{label}: {_terminal_text(details)}", markup=False)
    extractors = report["extractors"]
    if isinstance(extractors, dict):
        for kind, names in extractors.items():
            console.print(f"{kind} helper: {', '.join(names) if names else 'missing'}", markup=False)
    recommendations = report["recommendations"]
    if isinstance(recommendations, list):
        for recommendation in recommendations:
            console.print(f"- {recommendation}", markup=False)


@app.command()
def config(
    wordlist: str = typer.Option(None, help="Set default wordlist path"),
    show: bool = typer.Option(False, "--show", help="Display current configuration"),
    reset: bool = typer.Option(False, "--reset", help="Reset configuration to defaults"),
) -> None:
    """Manage configuration."""
    if reset:
        from smartcrack.config.settings import reset_config

        reset_config()
        console.print("[yellow]Configuration reset to defaults[/yellow]")
    elif wordlist:
        set_default_wordlist(wordlist)
        console.print("Default wordlist set:", _terminal_text(wordlist), markup=False)
    else:
        try:
            console.print(load_config())
        except (OSError, ValueError) as exc:
            raise typer.BadParameter("Invalid SmartCrack configuration. Review config.json and .env.") from exc


def _prepare_hash_input(
    target: str, detection: DetectionResult, following: list[str] | None = None,
) -> tuple[str, str, str | None]:
    """Return backend input path, first hash value, and any temporary path."""
    path = detection.input_path
    if path is not None:
        if detection.kind in EXTRACTOR_MAP:
            extracted = extract_hash(path.resolve(), detection.kind)
            if not extracted:
                raise ValueError(
                    f"Could not extract a hash from this {detection.kind} file; "
                    "check that the matching John extractor is installed and supports it"
                )
            records = [item.raw_hash for item in extracted]
            if following is not None:
                following.extend(records[1:])
            tmp_path = _write_temporary_hash(records)
            return tmp_path, records[0], tmp_path
        if detection.kind == "binary_file":
            return str(path.resolve()), "", None
    if detection.kind == "private_key":
        raise ValueError("Pass a private-key file so the John SSH extractor can process it")
    first = ""
    hashes: dict[str, str] = {}
    with closing(_hash_lines(path) if path is not None else _raw_lines(target)) as lines:
        for index, line in enumerate(lines, 1):
            if index > MAX_BATCH_RECORDS:
                raise ValueError("Hash input exceeds 100,000 records; split the batch")
            clean = extract_hash_from_credential_string(line)[0]
            if not clean or re.search(r"[\x00-\x1f\x7f-\x9f]", clean):
                raise ValueError(f"Invalid hash text in record {index}")
            check_inline_payload(clean)
            if not first:
                first = line if path is not None else clean
            hashes.setdefault(clean, line)
    if not hashes:
        raise ValueError("Input contains no hash lines")
    if following is not None:
        following.extend(islice(hashes.values(), 1, None))
    tmp_path = _write_temporary_hash(hashes)
    return tmp_path, first, tmp_path


def _check_batch_route(tool: str, selector: int | str, following: list[str]) -> None:
    if len(following) >= MAX_IDENTIFY_LIMIT:
        raise ValueError(
            "Automatic selection checks up to 200 unique records. Split the input or use a verified override."
        )
    for index, line in enumerate(following, 2):
        candidates = identify_hash(line)
        if tool == "hashcat":
            compatible = any(selector in (c.hashcat_mode, c.hashcat_alternate_mode) for c in candidates)
        else:
            compatible = any(c.john_format and c.john_format.casefold() == selector for c in candidates)
        if not compatible:
            raise ValueError(
                f"Unique record {index} has no candidate for the selected {tool} format. "
                "Identify the input and separate mixed or unsupported records."
            )


def _wordlist_error(wordlist: str | None) -> str | None:
    status = path_status(wordlist)
    if status == "not configured":
        return "No wordlist configured. Use smartcrack config --wordlist <path> or --wordlist."
    if status in {"missing", "invalid type"}:
        return "Wordlist does not exist or is not a file. Pass a readable file with --wordlist."
    if status != "available":
        return "Wordlist path is not accessible. Pass a readable file with --wordlist."
    return None


def _backend_catalog(command: list[str], name: str) -> str:
    result = run_command(command, timeout=5)
    if result.code != 0:
        reason = "timed out" if result.code == -1 and "Command timed out" in result.stderr else "probe failed"
        raise ValueError(f"Could not check {name}: {reason}. Run smartcrack doctor.")
    if result.stdout.startswith("[output truncated;"):
        raise ValueError(f"Could not check {name}: catalog output exceeded the limit.")
    return result.stdout


def _hashcat_modes(binary: str) -> set[int]:
    return parse_hashcat_modes(_backend_catalog([binary, "--help"], "Hashcat modes"))


def _validate_hashcat_mode(binary: str, mode: int, alternate: int | None = None) -> int:
    modes = _hashcat_modes(binary)
    if mode in modes:
        return mode
    if alternate is not None and alternate in modes:
        return alternate
    requested = f"{mode} or {alternate}" if alternate is not None else str(mode)
    raise ValueError(f"Hashcat mode {requested} is not available in this build. Run smartcrack doctor.")


def _john_formats(binary: str) -> set[str]:
    return parse_john_formats(_backend_catalog([binary, "--list=formats"], "John formats"))


def _has_john_format(binary: str, label: str, available: set[str]) -> bool:
    if has_john_format(label, available):
        return True
    # Jumbo's unfiltered catalog may use a placeholder for dynamic formats.
    if re.fullmatch(r"dynamic_[0-9]{1,6}", label):
        filtered = _backend_catalog([binary, "--list=formats", f"--format={label}"], "John formats")
        return label in parse_john_formats(filtered)
    return False


def _validate_john_format(binary: str, format_name: str) -> None:
    available = _john_formats(binary)
    requested = [part.strip().casefold() for part in format_name.split(",")]
    if any(not _has_john_format(binary, part, available) for part in requested):
        raise ValueError(f"John format '{_terminal_text(format_name)[:100]}' is not available in this build")


def _interactive() -> bool:
    return sys.stdin.isatty() and sys.stdout.isatty() and sys.stderr.isatty()


def _compatible_routes(tool: str, binary: str, candidates: list[HashCandidate]) -> dict[int | str, str]:
    routes: dict[int | str, str] = {}
    if tool == "hashcat":
        mapped = [candidate for candidate in candidates if candidate.hashcat_mode is not None]
        if mapped:
            modes = _hashcat_modes(binary)
            for candidate in mapped:
                for mode in (candidate.hashcat_mode, candidate.hashcat_alternate_mode):
                    if mode is not None and mode in modes:
                        routes.setdefault(mode, candidate.name)
                        break
    else:
        mapped = [candidate for candidate in candidates if candidate.john_format is not None]
        if mapped:
            formats = _john_formats(binary)
            checked: dict[str, bool] = {}
            for candidate in mapped:
                if candidate.john_format is None:
                    continue
                label = candidate.john_format.casefold()
                if label not in checked:
                    checked[label] = _has_john_format(binary, label, formats)
                if checked[label]:
                    routes.setdefault(label, candidate.name)
    return routes


def _select_route(
    tool: str, binary: str, candidates: list[HashCandidate], mode: int | None, john_format: str | None,
    *, prompt: bool,
) -> tuple[int | str, str]:
    if tool == "hashcat" and mode is not None:
        return _validate_hashcat_mode(binary, mode), "explicit override"
    if tool == "john" and john_format:
        _validate_john_format(binary, john_format)
        return john_format, "explicit override"
    override = "--hashcat-mode" if tool == "hashcat" else "--john-format"
    if not candidates:
        if tool == "hashcat":
            raise ValueError("No unambiguous hashcat mode detected. Use identify or --hashcat-mode with a verified mode.")
        raise ValueError("Unknown hash format. Use identify or --john-format with a verified format.")
    routes = _compatible_routes(tool, binary, candidates)
    if not routes:
        raise ValueError(f"No compatible {tool} format for these candidates. Run doctor or specify {override}.")
    if len(routes) == 1:
        return next(iter(routes.items()))
    if not prompt:
        summary = ", ".join(f"{name} ({selector})" for selector, name in routes.items())
        raise ValueError(f"Ambiguous hash format. Compatible candidates: {summary}. Select one with {override}.")
    options = list(routes.items())
    typer.echo("Select a heuristic candidate after verifying the input format:", err=True)
    for number, (selector, name) in enumerate(options, start=1):
        typer.echo(f"  {number}. {name} ({selector})", err=True)
    choice = typer.prompt("Candidate", type=int, err=True)
    if not 1 <= choice <= len(options):
        raise ValueError(f"Choose a candidate number between 1 and {len(options)}.")
    return options[choice - 1][0], options[choice - 1][1]


def _auto_backend(
    candidates: list[HashCandidate], mode: int | None, john_format: str | None, mask: str | None,
    rules: str | None,
) -> str:
    if mask or mode is not None:
        return "hashcat"
    if rules or john_format:
        return "john"
    has_hashcat, has_john = which("hashcat"), which("john")
    top = candidates[0] if candidates else None
    if has_hashcat and top and top.hashcat_mode is not None:
        return "hashcat"
    if has_john and any(candidate.john_format for candidate in candidates):
        return "john"
    return "hashcat" if has_hashcat else "john"


def _candidates(value: str, target: str, detection: DetectionResult, wordlist: str | None) -> list[HashCandidate]:
    if not value:
        return []
    first = next(_raw_lines(target), value) if detection.input_path is None else value
    candidates = identify_hash(first, wordlist or "wordlist.txt")
    return candidates if candidates or first == value else identify_hash(value, wordlist or "wordlist.txt")


def _check_input(detection: DetectionResult, *, override: bool) -> None:
    if detection.kind in {"non_regular_file", "unreadable_file"}:
        raise ValueError("Input must be a readable regular file or a hash string.")
    if detection.kind == "binary_file" and not override:
        raise ValueError("Unsupported binary input. Use a recognized archive or specify a verified backend format.")
    if detection.kind == "private_key":
        raise ValueError("Pass a private-key file so the John SSH extractor can process it.")


def _preview_input(target: str, detection: DetectionResult) -> str:
    if detection.kind in EXTRACTOR_MAP or detection.kind == "binary_file":
        return ""
    if detection.input_path:
        return _first_hash_line(detection.input_path)
    value = next(_raw_lines(target), "")
    if not value:
        raise ValueError("Hash input is empty")
    return value


def _print_dry_run(
    target: str, detection: DetectionResult, tool: str, mode: int | None, john_format: str | None,
    wordlist: str | None, mask: str | None, rules: str | None, wordlist_error: str | None,
) -> None:
    warnings = []
    blocked = bool(wordlist_error)
    if wordlist_error:
        warnings.append(wordlist_error)
    value = _preview_input(target, detection)
    candidates = _candidates(value, target, detection, wordlist)
    extractor_names = EXTRACTOR_MAP.get(detection.kind)
    if extractor_names:
        warnings.append("Archive extraction was skipped. The format cannot be verified from the file signature.")
        if not any(which(name) for name in extractor_names):
            warnings.append("Missing extractor. Put " + " or ".join(extractor_names) + " on PATH.")
            blocked = True
    pending = bool(extractor_names and mode is None and not john_format)
    if not tool and (not pending or mask or rules):
        tool = _auto_backend(candidates, mode, john_format, mask, rules)
    binary = which(tool) if tool else None
    selector: int | str | None = None
    label = "pending extraction" if pending else "unresolved"
    if tool and binary is None:
        warnings.append(f"{tool} not found in PATH. Run smartcrack doctor.")
        blocked = True
    elif binary is not None and not pending:
        try:
            selector, label = _select_route(tool, binary, candidates, mode, john_format, prompt=False)
        except ValueError as exc:
            if john_format:
                warnings.append("The explicit John format could not be validated. Run smartcrack doctor.")
            else:
                warnings.append(str(exc))
            blocked = True
    if len(candidates) > 1 and mode is None and not john_format:
        warnings.append("The input matched multiple heuristic candidates.")
    console.print("Dry run")
    if value:
        console.print("Preview covers only the first record. Batch compatibility is not checked.")
    console.print(f"Input type: {detection.kind}")
    console.print(f"Backend: {tool or 'pending extraction'}")
    console.print(f"Candidate: {label}", markup=False)
    console.print(f"Mode or selector: {selector if selector is not None else 'unresolved'}", markup=False)
    console.print(f"Wordlist: {'not needed (mask)' if mask else path_status(wordlist)}")
    for warning in warnings:
        console.print(f"Warning: {warning}", markup=False)
    if blocked:
        raise typer.Exit(code=2)


@app.command()
def crack(
    target: str = typer.Argument(None, help="Hash string, dump line, or file path"),
    toolname: str = typer.Option(None, "--toolname", "-t", help="Cracking tool: hashcat or john"),
    hashcat_mode: int = typer.Option(None, "--hashcat-mode", "-m", help="Override auto-detected hashcat mode"),
    john_format: str = typer.Option(None, "--john-format", "-f", help="Override auto-detected john format"),
    wordlist: str = typer.Option(None, "--wordlist", "-w", help="Path to wordlist"),
    mask: str = typer.Option(None, "--mask", help="Hashcat mask for brute-force (implies -a 3)"),
    rules: str = typer.Option(None, "--rules", help="John rules section or config file containing rules"),
    dry_run: bool = typer.Option(False, "--dry-run", help="Show a redacted plan without cracking or writing files"),
) -> None:
    """Crack a hash using Hashcat or John."""
    if not target:
        if dry_run or not _interactive():
            raise typer.BadParameter("Pass a hash or input file as the target.")
        target = typer.prompt("Enter hash string or file path to crack", default="")
        if not target.strip():
            console.print("No target provided. Usage: smartcrack crack <target>")
            return
    toolname = toolname.lower() if toolname else ""
    if toolname and toolname not in {"hashcat", "john"}:
        raise typer.BadParameter("toolname must be 'hashcat' or 'john'")
    if mask and toolname and toolname != "hashcat":
        raise typer.BadParameter("--mask is supported only with hashcat")
    if mask and wordlist is not None:
        raise typer.BadParameter("--mask and --wordlist are separate attack modes. Choose one.")
    if (rules or john_format) and (mask or hashcat_mode is not None):
        raise typer.BadParameter("Choose options for one backend")
    if hashcat_mode is not None and toolname == "john":
        raise typer.BadParameter("--hashcat-mode is supported only with hashcat")
    if john_format and toolname == "hashcat":
        raise typer.BadParameter("--john-format is supported only with john")
    if rules and toolname and toolname != "john":
        raise typer.BadParameter("--rules is supported only with john")

    if hashcat_mode is not None and hashcat_mode < 0:
        raise typer.BadParameter("Hashcat mode must be a non-negative integer")
    try:
        cfg = load_config()
    except (ValueError, OSError) as exc:
        raise typer.BadParameter("Invalid SmartCrack configuration. Review config.json and .env.") from exc
    configured_wordlist = cfg.get("default_wordlist")
    selected_wordlist = wordlist or (configured_wordlist if isinstance(configured_wordlist, str) else None)
    if selected_wordlist is None and not mask:
        for candidate in (Path("wordlist_sample.txt"), Path(__file__).parent.parent / "wordlist_sample.txt",
                          Path("/usr/share/wordlists/rockyou.txt"), Path("/usr/share/john/password.lst")):
            if candidate.is_file():
                selected_wordlist = str(candidate)
                if not dry_run:
                    console.print("Using detected wordlist:", _terminal_text(selected_wordlist), markup=False)
                break
        if selected_wordlist is None and not dry_run and _interactive():
            selected_wordlist = typer.prompt("Enter path to wordlist (or press Enter to cancel)", default="").strip() or None
    error = _wordlist_error(selected_wordlist) if not mask else None
    if error and not dry_run:
        raise typer.BadParameter(error)
    detection = detect_input(target)
    temp_hash_file: str | None = None
    override = hashcat_mode is not None or bool(john_format)
    try:
        _check_input(detection, override=override)
        if dry_run:
            _print_dry_run(target, detection, toolname, hashcat_mode, john_format, selected_wordlist,
                           mask, rules, error)
            return

        following: list[str] = []
        hash_input, hash_value, temp_hash_file = _prepare_hash_input(target, detection, following)
        candidates = _candidates(hash_value, target, detection, selected_wordlist)
        if not toolname:
            toolname = _auto_backend(candidates, hashcat_mode, john_format, mask, rules)
            console.print(f"Auto-detected cracking tool: {toolname}")
        binary = which(toolname)
        if not binary:
            raise ValueError(f"{toolname} not found in PATH. Install it or run smartcrack doctor.")
        if len(candidates) > 1 and not override:
            console.print("Multiple possible formats matched. Candidate scores are heuristic.")
        selector, candidate_name = _select_route(
            toolname, binary, candidates, hashcat_mode, john_format, prompt=_interactive()
        )
        if not override:
            _check_batch_route(toolname, selector, following)
            console.print(f"Selected candidate: {candidate_name} ({selector}). Verify the input format.", markup=False)
        elif following:
            console.print("Explicit override applies to every record. Batch compatibility is not checked.")
        if toolname == "hashcat":
            command = [binary, "-m", str(selector), "-a", "3" if mask else "0", "--", hash_input]
            if mask:
                command.append(mask)
            elif selected_wordlist:
                command.append(str(Path(selected_wordlist).expanduser().resolve()))
        else:
            assert selected_wordlist is not None
            command = [binary, f"--format={selector}", f"--wordlist={Path(selected_wordlist).expanduser()}", hash_input]
            if rules:
                rules_path = Path(rules)
                if rules_path.is_file():
                    command[1:1] = [f"--config={rules_path}", "--rules"]
                else:
                    command.insert(1, f"--rules={rules}")

        console.print(f"Running {toolname}.")
        timeout = cfg.get("timeout_seconds", 3600)
        result = execute_backend(
            toolname, command, timeout=timeout if isinstance(timeout, int) else 3600,
            report=lambda message: typer.echo(message, err=True, color=False),
        )
        typer.echo(f"{toolname}: {result.summary}.", err=True, color=False)
        if result.exit_code:
            raise typer.Exit(code=result.exit_code)

        if selected_wordlist and not mask:
            set_default_wordlist(selected_wordlist)
        configured_sessions = cfg.get("session_dir")
        session_dir = (Path(configured_sessions).expanduser() if isinstance(configured_sessions, str)
                       else Path.home() / ".smartcrack" / "sessions")
        write_session({
            "tool": toolname,
            "detected_kind": detection.kind,
            "hash_candidates": [candidate.name for candidate in candidates],
            "return_code": result.backend_code,
        }, session_dir=session_dir)
    except (OSError, ValueError) as exc:
        message = "Could not read or prepare the input file." if dry_run else str(exc)
        raise typer.BadParameter(message) from exc
    finally:
        if temp_hash_file:
            Path(temp_hash_file).unlink(missing_ok=True)


if __name__ == "__main__":
    app()
