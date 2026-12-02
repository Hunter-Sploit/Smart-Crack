from __future__ import annotations

import io
import json
import subprocess
from pathlib import Path

from typer.testing import CliRunner

from smartcrack import cli
from smartcrack.detectors.input_detector import detect_input
from smartcrack.extractors import john_extractors
from smartcrack.sessions.store import read_sessions, write_session
from smartcrack.utils.subprocess_safe import MAX_CAPTURE_BYTES, CommandResult, run_command


def test_direct_hash_uses_closed_temporary_file():
    value = "5f4dcc3b5aa765d61d8327deb882cf99"
    path, hash_value, cleanup = cli._prepare_hash_input(value, detect_input(value))
    try:
        assert cleanup == path
        assert hash_value == value
        assert Path(path).read_text(encoding="utf-8") == value + "\n"
    finally:
        Path(cleanup or path).unlink(missing_ok=True)


def test_hash_file_is_used_as_backend_input_and_first_hash_identified(tmp_path: Path):
    hash_file = tmp_path / "hashes.txt"
    hash_file.write_text("# sample\n5f4dcc3b5aa765d61d8327deb882cf99\n", encoding="utf-8")
    detection = detect_input(str(hash_file))
    path, hash_value, cleanup = cli._prepare_hash_input(str(hash_file), detection)
    assert path == str(hash_file)
    assert hash_value == "5f4dcc3b5aa765d61d8327deb882cf99"
    assert cleanup is None


def test_hash_file_with_option_like_name_is_passed_as_absolute_path(monkeypatch, tmp_path: Path):
    monkeypatch.chdir(tmp_path)
    hash_file = tmp_path / "-hashes.txt"
    hash_file.write_text("5f4dcc3b5aa765d61d8327deb882cf99\n", encoding="utf-8")
    detection = detect_input("-hashes.txt")
    path, _, _ = cli._prepare_hash_input("-hashes.txt", detection)
    assert Path(path).is_absolute()


def test_mask_uses_detected_mode_without_wordlist_and_cleans_temp(monkeypatch, tmp_path: Path):
    executed: dict[str, object] = {}
    monkeypatch.setattr(cli, "load_config", lambda: {"default_wordlist": None, "timeout_seconds": 60,
                                                       "session_dir": str(tmp_path / "sessions")})
    monkeypatch.setattr(cli, "which", lambda name: f"C:/tools/{name}.exe")

    def fake_run(command: list[str], timeout: int | None = None) -> CommandResult:
        executed["command"] = command
        executed["hash_path"] = command[command.index("-a") + 2]
        return CommandResult(code=0, stdout="done\n", stderr="")

    monkeypatch.setattr(cli, "run_command", fake_run)
    monkeypatch.setattr(cli, "write_session", lambda payload, session_dir=None: tmp_path / "session.json")
    result = CliRunner().invoke(cli.app, [
        "crack", "5f4dcc3b5aa765d61d8327deb882cf99", "--toolname", "hashcat", "--mask", "?a?a"
    ])
    assert result.exit_code == 0, result.output
    command = executed["command"]
    assert isinstance(command, list)
    assert command[command.index("-m") + 1] == "0"
    assert command[command.index("-a") + 1] == "3"
    assert command[-1] == "?a?a"
    assert not Path(str(executed["hash_path"])).exists()


def test_crack_rejects_missing_wordlist_before_running(monkeypatch):
    monkeypatch.setattr(Path, "is_file", lambda self: False)
    monkeypatch.setattr(cli, "load_config", lambda: {"default_wordlist": None})
    result = CliRunner().invoke(cli.app, [
        "crack", "5f4dcc3b5aa765d61d8327deb882cf99", "--toolname", "john"
    ], input="\n")
    assert result.exit_code == 2
    assert "No wordlist configured" in result.output


def test_crack_reports_missing_tool(monkeypatch, tmp_path: Path):
    wordlist = tmp_path / "words.txt"
    wordlist.write_text("password\n", encoding="utf-8")
    monkeypatch.setattr(cli, "load_config", lambda: {"default_wordlist": str(wordlist)})
    monkeypatch.setattr(cli, "which", lambda _name: None)
    result = CliRunner().invoke(cli.app, [
        "crack", "5f4dcc3b5aa765d61d8327deb882cf99", "--toolname", "hashcat"
    ])
    assert result.exit_code == 2
    assert "hashcat not found in PATH" in result.output


def test_crack_rejects_john_format_missing_from_installed_build(monkeypatch, tmp_path: Path):
    wordlist = tmp_path / "words.txt"
    wordlist.write_text("password\n", encoding="utf-8")
    monkeypatch.setattr(cli, "load_config", lambda: {"default_wordlist": str(wordlist)})
    monkeypatch.setattr(cli, "which", lambda _name: "C:/tools/john.exe")
    monkeypatch.setattr(cli, "run_command", lambda *_args, **_kwargs: CommandResult(
        0, "descrypt raw-md5 raw-sha256", ""
    ))
    result = CliRunner().invoke(cli.app, [
        "crack", "not-a-hash", "--toolname", "john", "--john-format", "not-a-real-format",
        "--wordlist", str(wordlist)
    ])
    assert result.exit_code == 2
    assert "not-a-real-format" in result.output


def test_unknown_hash_requires_explicit_hashcat_mode_and_cleans_temp(monkeypatch, tmp_path: Path):
    monkeypatch.setattr(cli, "load_config", lambda: {"default_wordlist": None, "timeout_seconds": 60})
    monkeypatch.setattr(cli, "which", lambda name: "C:/tools/hashcat.exe")
    created: list[str] = []
    real_writer = cli._write_temporary_hash

    def record_temp(value: str) -> str:
        path = real_writer(value)
        created.append(path)
        return path

    monkeypatch.setattr(cli, "_write_temporary_hash", record_temp)
    result = CliRunner().invoke(cli.app, [
        "crack", "not-a-recognized-hash", "--toolname", "hashcat", "--mask", "?a"
    ])
    assert result.exit_code == 2
    assert "No unambiguous hashcat mode" in result.output
    assert created and all(not Path(path).exists() for path in created)


def test_run_command_keeps_untrusted_arguments_out_of_shell(monkeypatch):
    observed: dict[str, object] = {}

    class FakeProcess:
        stdout = io.BytesIO(b"ok")
        stderr = io.BytesIO(b"")

        def wait(self, timeout=None):
            return 0

    def fake_popen(command, **kwargs):
        observed["command"] = command
        observed.update(kwargs)
        return FakeProcess()

    monkeypatch.setattr(subprocess, "Popen", fake_popen)
    result = run_command(["tool", "file; echo unsafe", "$(whoami)"], timeout=3)
    assert result.code == 0
    assert observed["command"] == ["tool", "file; echo unsafe", "$(whoami)"]
    assert observed["shell"] is False


def test_run_command_reports_permission_error(monkeypatch):
    def fake_popen(command, **kwargs):
        raise PermissionError("denied")

    monkeypatch.setattr(subprocess, "Popen", fake_popen)
    result = run_command(["tool"])
    assert result.code == -1
    assert "Could not run command" in result.stderr


def test_run_command_bounds_untrusted_output(monkeypatch):
    class FakeProcess:
        stdout = io.BytesIO(b"x" * (MAX_CAPTURE_BYTES + 1024))
        stderr = io.BytesIO(b"")

        def wait(self, timeout=None):
            return 0

    monkeypatch.setattr(subprocess, "Popen", lambda *_args, **_kwargs: FakeProcess())
    result = run_command(["tool"])
    assert result.code == 0
    assert result.stdout.startswith("[output truncated")
    assert len(result.stdout.encode("utf-8")) < MAX_CAPTURE_BYTES + 100


def test_run_command_returns_partial_output_on_timeout(monkeypatch):
    class FakeProcess:
        stdout = io.BytesIO(b"started")
        stderr = io.BytesIO(b"working")

        def __init__(self):
            self.wait_count = 0

        def wait(self, timeout=None):
            self.wait_count += 1
            if self.wait_count == 1:
                raise subprocess.TimeoutExpired("tool", timeout)
            return -9

        def kill(self):
            return None

    monkeypatch.setattr(subprocess, "Popen", lambda *_args, **_kwargs: FakeProcess())
    result = run_command(["tool"], timeout=1)
    assert result.code == -1
    assert result.stdout == "started"
    assert "working" in result.stderr
    assert "timed out after 1 seconds" in result.stderr


def test_office_zip_is_detected_before_generic_zip(tmp_path: Path):
    office = tmp_path / "sample.docx"
    office.write_bytes(b"PK\x03\x04[Content_Types].xml word/document.xml")
    assert detect_input(str(office)).kind == "office"


def test_john_extractor_preserves_colon_delimited_payload(monkeypatch, tmp_path: Path):
    monkeypatch.setattr(john_extractors, "which", lambda _: "C:/john/pdf2john.exe")
    monkeypatch.setattr(john_extractors, "run_command", lambda *_args, **_kwargs: CommandResult(
        0, f"{tmp_path / 'file.pdf'}:$pdf$5*4*128:-1:-1:-1:-1*1*0*0*0*1*0*0*0*0*0*0*0*0", ""
    ))
    extracted = john_extractors.extract_hash(tmp_path / "file.pdf", "pdf")
    assert len(extracted) == 1
    assert extracted[0].raw_hash.startswith("$pdf$5*4*128:")


def test_john_extractor_passes_absolute_input_path(monkeypatch, tmp_path: Path):
    observed: list[str] = []
    monkeypatch.setattr(john_extractors, "which", lambda _: "C:/john/pdf2john.exe")

    def fake_run(command: list[str], **_kwargs) -> CommandResult:
        observed.extend(command)
        return CommandResult(0, "", "")

    monkeypatch.setattr(john_extractors, "run_command", fake_run)
    john_extractors.extract_hash(Path("-input.pdf"), "pdf")
    assert Path(observed[1]).is_absolute()


def test_config_save_is_atomic_and_bad_shape_falls_back(monkeypatch, tmp_path: Path):
    from smartcrack.config import settings

    monkeypatch.setattr(settings, "CONFIG_DIR", tmp_path / ".smartcrack")
    monkeypatch.setattr(settings, "CONFIG_PATH", tmp_path / ".smartcrack" / "config.json")
    monkeypatch.setattr(settings, "_settings", None)
    settings.CONFIG_DIR.mkdir()
    settings.CONFIG_PATH.write_text("[]", encoding="utf-8")
    assert settings.load_config()["timeout_seconds"] == 3600
    settings.set_default_wordlist("words.txt")
    data = json.loads(settings.CONFIG_PATH.read_text(encoding="utf-8"))
    assert data["default_wordlist"] == "words.txt"
    assert not list(settings.CONFIG_DIR.glob("*.tmp"))


def test_sessions_use_unique_atomic_files_and_custom_directory(tmp_path: Path):
    first = write_session({"run": 1}, session_dir=tmp_path)
    second = write_session({"run": 2}, session_dir=tmp_path)
    assert first != second
    assert read_sessions(session_dir=tmp_path) == [{"run": 2}, {"run": 1}]
    assert not list(tmp_path.glob("*.tmp"))


def test_credential_input_is_normalized_before_execution():
    value = "admin:5f4dcc3b5aa765d61d8327deb882cf99"
    path, hash_value, cleanup = cli._prepare_hash_input(value, detect_input(value))
    try:
        assert hash_value == value.split(":")[1]
        assert Path(path).read_text().strip() == hash_value
    finally:
        Path(cleanup or path).unlink(missing_ok=True)


def test_netntlmv2_payload_is_not_truncated_as_pwdump():
    value = "user::domain:" + "a" * 16 + ":" + "b" * 32 + ":" + "c" * 64
    path, hash_value, cleanup = cli._prepare_hash_input(value, detect_input(value))
    try:
        assert hash_value == value
        assert Path(path).read_text().strip() == value
    finally:
        Path(cleanup or path).unlink(missing_ok=True)


def test_auto_tool_and_fallback_wordlist_are_preserved(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "wordlist_sample.txt").write_text("password\n")
    monkeypatch.setattr(cli, "load_config", lambda: {"default_wordlist": None})
    monkeypatch.setattr(cli, "which", lambda name: "C:/tools/hashcat.exe" if name == "hashcat" else None)
    executed = []
    monkeypatch.setattr(cli, "run_command", lambda command, **kwargs: (
        executed.append(command) or CommandResult(0, "", "")))
    monkeypatch.setattr(cli, "set_default_wordlist", lambda path: None)
    monkeypatch.setattr(cli, "write_session", lambda *args, **kwargs: None)
    result = CliRunner().invoke(cli.app, ["crack", "5f4dcc3b5aa765d61d8327deb882cf99"])
    assert result.exit_code == 0, result.output
    assert executed[0][0] == "C:/tools/hashcat.exe"
    assert Path(executed[0][-1]).name == "wordlist_sample.txt"


def test_identify_retains_all_comment_prefixes(tmp_path):
    path = tmp_path / "hashes.txt"
    path.write_text("// note\n; note\n# note\n5f4dcc3b5aa765d61d8327deb882cf99\n")
    assert cli._identification_lines(str(path), path) == ["5f4dcc3b5aa765d61d8327deb882cf99"]
