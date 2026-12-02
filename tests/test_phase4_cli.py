import json

import pytest
from typer.testing import CliRunner

from smartcrack import cli
from smartcrack.execution import BackendResult

runner = CliRunner()


def test_doctor_human_and_json(monkeypatch):
    report = {
        "smartcrack_version": "0.1", "python_version": "3.14", "operating_system": "Ubuntu",
        "hashcat": {"available": False, "version": None, "status": "missing"},
        "john": {"available": False, "version": None, "status": "missing", "jumbo": None,
                 "format_catalog": False},
        "extractors": {"zip": []}, "opencl": "no devices found", "wordlist": "missing",
        "configuration": "defaults", "session_directory": "missing",
        "recommendations": ["Install Hashcat"]}
    monkeypatch.setattr(cli, "collect_diagnostics", lambda: report)
    human = runner.invoke(cli.app, ["doctor"])
    assert human.exit_code == 0 and "Ubuntu" in human.output and "zip helper: missing" in human.output
    structured = runner.invoke(cli.app, ["doctor", "--json"])
    assert structured.exit_code == 0 and json.loads(structured.output) == report


@pytest.mark.parametrize("missing", ["hashcat", "john"])
def test_doctor_reports_missing_backends(monkeypatch, missing):
    from smartcrack import diagnostics
    from smartcrack.config import settings
    monkeypatch.setattr(diagnostics, "which", lambda _: None)
    monkeypatch.setattr(settings, "inspect_configuration", lambda: ("defaults", {}))
    report = diagnostics.collect_diagnostics()
    assert report[missing]["available"] is False
    if missing == "john":
        assert report["john"]["format_catalog"] is False


def test_doctor_does_not_write_config_or_sessions(monkeypatch, tmp_path):
    from smartcrack import diagnostics
    from smartcrack.config import settings
    config = tmp_path / "config.json"
    monkeypatch.setattr(settings, "CONFIG_PATH", config)
    monkeypatch.setattr(diagnostics, "which", lambda _: None)
    monkeypatch.setattr(settings, "inspect_configuration", lambda: ("defaults", {}))
    result = runner.invoke(cli.app, ["doctor", "--json"])
    assert result.exit_code == 0 and not config.exists()
    assert not list(tmp_path.glob("session_*.json"))

def test_ambiguous_candidate_is_rejected_noninteractive(monkeypatch, tmp_path):
    wordlist = tmp_path / "words.txt"
    wordlist.write_text("synthetic\n")
    monkeypatch.setattr(cli, "_interactive", lambda: False)
    monkeypatch.setattr(cli, "execute_backend", lambda *a, **k: pytest.fail("backend launched"))
    monkeypatch.setattr(cli, "which", lambda name: name)
    monkeypatch.setattr(cli, "run_command", lambda command, **kwargs:
        __import__("smartcrack.utils.subprocess_safe", fromlist=["CommandResult"]).CommandResult(
            0, "0 | MD5 | Raw Hash\n1000 | NTLM | Raw Hash\n", "") if command[-1] == "--help" else pytest.fail("backend launched"))
    result = runner.invoke(cli.app, ["crack", "5f4dcc3b5aa765d61d8327deb882cf99",
                                     "-t", "hashcat", "-w", str(wordlist)])
    assert result.exit_code == 2 and "Ambiguous hash format" in result.output


def test_interactive_route_returns_selected_candidate(monkeypatch):
    monkeypatch.setattr(cli, "_compatible_routes", lambda *_: {0: "MD5", 1000: "NTLM"})
    monkeypatch.setattr(cli.typer, "prompt", lambda *args, **kwargs: 2)
    selector, name = cli._select_route("hashcat", "hashcat", [object()], None, None, prompt=True)
    assert (selector, name) == (1000, "NTLM")


def test_explicit_override_is_validated(monkeypatch, tmp_path):
    wordlist = tmp_path / "words.txt"
    wordlist.write_text("synthetic\n")
    calls = []
    def invoke(command, **kwargs):
        assert command[-1] == "--help"
        return __import__("smartcrack.utils.subprocess_safe", fromlist=["CommandResult"]).CommandResult(
            0, "0 | MD5 | Raw Hash\n1000 | NTLM | Raw Hash\n", "")

    def execute(tool, command, **kwargs):
        assert tool == "hashcat"
        calls.append(command)
        return BackendResult("targets recovered or already known", 0, 0)

    monkeypatch.setattr(cli, "which", lambda name: name)
    monkeypatch.setattr(cli, "run_command", invoke)
    monkeypatch.setattr(cli, "execute_backend", execute)
    monkeypatch.setattr(cli, "load_config", lambda: {"session_dir": str(tmp_path / "sessions")})
    monkeypatch.setattr(cli, "set_default_wordlist", lambda *_: None)
    monkeypatch.setattr(cli, "write_session", lambda *_args, **_kwargs: None)
    result = runner.invoke(cli.app, ["crack", "5f4dcc3b5aa765d61d8327deb882cf99",
                                     "-t", "hashcat", "-m", "0", "-w", str(wordlist)])
    assert result.exit_code == 0 and calls and "0" in calls[0]

def test_dry_run_is_redacted_and_does_not_execute_or_write(monkeypatch, tmp_path):
    secret = "a" * 32
    words = tmp_path / "words.txt"
    words.write_text("synthetic\n")
    monkeypatch.setattr(cli, "which", lambda name: name)
    from smartcrack.utils.subprocess_safe import CommandResult
    workload_commands = []

    def run_read_only_discovery(command, **kwargs):
        if command == ["hashcat", "--help"]:
            return CommandResult(0, "0 | MD5 | Raw Hash\n1000 | NTLM | Raw Hash\n", "")
        workload_commands.append(command)
        pytest.fail("dry run launched a cracking workload")

    monkeypatch.setattr(cli, "run_command", run_read_only_discovery)
    monkeypatch.setattr(cli, "execute_backend", lambda *a, **k: pytest.fail("backend launched"))
    monkeypatch.setattr(cli, "load_config", lambda: {"default_wordlist": None})
    monkeypatch.setattr(cli, "write_session", lambda *_a, **_k: pytest.fail("session write"))
    monkeypatch.setattr(cli, "set_default_wordlist", lambda *_a: pytest.fail("config write"))
    result = runner.invoke(cli.app, ["crack", secret, "-t", "hashcat", "-m", "0",
                                     "-w", str(words), "--dry-run"])
    assert result.exit_code == 0 and "Mode or selector: 0" in result.output
    assert "Preview covers only the first record" in result.output
    assert secret not in result.output and not list(tmp_path.glob("*.hash"))
    assert workload_commands == []
    assert not (tmp_path / "sessions").exists()


def test_missing_wordlist_has_actionable_error():
    result = runner.invoke(cli.app, ["crack", "5f4dcc3b5aa765d61d8327deb882cf99",
                                     "-t", "hashcat", "-m", "0", "-w", "/missing/words"])
    assert result.exit_code == 2 and "Wordlist does not exist" in result.output


def test_identify_limit_and_json_contract(tmp_path):
    hashes = tmp_path / "hashes.txt"
    hashes.write_text("5f4dcc3b5aa765d61d8327deb882cf99\n" * 2)
    result = runner.invoke(cli.app, ["identify", str(hashes), "--limit", "1", "--json"])
    assert result.exit_code == 0 and "truncated to 1 records" in result.output
    json_start = result.output.index("[\n")
    data = json.loads(result.output[json_start:])
    assert len(data) == 1 and set(data[0]) == {"input", "candidates"}


def test_identify_rejects_limit_above_cap(tmp_path):
    hashes = tmp_path / "hashes.txt"
    hashes.write_text("5f4dcc3b5aa765d61d8327deb882cf99\n")
    result = runner.invoke(cli.app, ["identify", str(hashes), "--limit", "201"])
    assert result.exit_code != 0 and "200" in result.output
