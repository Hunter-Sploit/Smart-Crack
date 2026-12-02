from __future__ import annotations

import io
import json
import re
import struct
import subprocess
from pathlib import Path

import pytest
from typer.testing import CliRunner

from smartcrack import cli
from smartcrack.detectors.input_detector import detect_input
from smartcrack.execution import BackendStatus
from smartcrack.extractors import john_extractors
from smartcrack.sessions.store import read_sessions, write_session
from smartcrack.utils.live_process import ProcessExit
from smartcrack.utils.subprocess_safe import MAX_CAPTURE_BYTES, CommandResult, run_command


def _mock_backend(monkeypatch, run):
    monkeypatch.setattr(cli, "run_command", run)

    def execute(tool, command, *, timeout, report):
        result = run(command, timeout=timeout)
        status = BackendStatus(tool, report)
        for stream in ("stdout", "stderr"):
            for line in getattr(result, stream).splitlines():
                status.read_line(stream, line)
        status.flush()
        return status.result(ProcessExit(result.code))

    monkeypatch.setattr(cli, "execute_backend", execute)


def test_direct_hash_uses_closed_temporary_file():
    value = "5f4dcc3b5aa765d61d8327deb882cf99"
    path, hash_value, cleanup = cli._prepare_hash_input(value, detect_input(value))
    try:
        assert cleanup == path
        assert hash_value == value
        assert Path(path).read_text(encoding="utf-8") == value + "\n"
    finally:
        Path(cleanup or path).unlink(missing_ok=True)


def test_hash_file_is_snapshotted_and_first_hash_identified(tmp_path: Path):
    hash_file = tmp_path / "hashes.txt"
    hash_file.write_text("# sample\n5f4dcc3b5aa765d61d8327deb882cf99\n", encoding="utf-8")
    detection = detect_input(str(hash_file))
    path, hash_value, cleanup = cli._prepare_hash_input(str(hash_file), detection)
    try:
        assert cleanup == path and path != str(hash_file)
        assert hash_value == "5f4dcc3b5aa765d61d8327deb882cf99"
        assert Path(path).read_text(encoding="utf-8") == hash_value + "\n"
    finally:
        Path(path).unlink(missing_ok=True)


def test_hash_file_with_option_like_name_is_passed_as_absolute_path(monkeypatch, tmp_path: Path):
    monkeypatch.chdir(tmp_path)
    hash_file = tmp_path / "-hashes.txt"
    hash_file.write_text("5f4dcc3b5aa765d61d8327deb882cf99\n", encoding="utf-8")
    detection = detect_input("-hashes.txt")
    path, _, _ = cli._prepare_hash_input("-hashes.txt", detection)
    try:
        assert Path(path).is_absolute()
    finally:
        Path(path).unlink(missing_ok=True)


def test_mask_uses_detected_mode_without_wordlist_and_cleans_temp(monkeypatch, tmp_path: Path):
    executed: dict[str, object] = {}
    monkeypatch.setattr(cli, "load_config", lambda: {"default_wordlist": None, "timeout_seconds": 60,
                                                       "session_dir": str(tmp_path / "sessions")})
    monkeypatch.setattr(cli, "which", lambda name: f"C:/tools/{name}.exe")

    def fake_run(command: list[str], timeout: int | None = None) -> CommandResult:
        if command[1:] == ["--help"]:
            return CommandResult(0, "0 | MD5 | Raw Hash\n", "")
        executed["command"] = command
        executed["hash_path"] = command[command.index("--") + 1]
        return CommandResult(code=0, stdout="done\n", stderr="")

    _mock_backend(monkeypatch, fake_run)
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


def test_john_extractor_removes_metadata_without_damaging_payload(monkeypatch, tmp_path: Path):
    digest = "$zip2$*0*1*0*0675369741458183*5dc5*0**36b85538918416712640*$/zip2$"
    monkeypatch.setattr(john_extractors, "which", lambda _: "C:/john/zip2john.exe")
    monkeypatch.setattr(john_extractors, "run_command", lambda *_args, **_kwargs: CommandResult(
        0, f"{tmp_path / 'file.zip'}:{digest}:entry:archive:full/path.zip", ""
    ))
    (tmp_path / "file.zip").touch()
    extracted = john_extractors.extract_hash(tmp_path / "file.zip", "zip")
    assert [item.raw_hash for item in extracted] == [digest]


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
    def fake_run(command, **kwargs):
        if command[1:] == ["--help"]:
            return CommandResult(0, "0 | MD5 | Raw Hash\n", "")
        executed.append(command)
        return CommandResult(0, "", "")

    _mock_backend(monkeypatch, fake_run)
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


def test_cli_hashcat_requires_installed_mode_and_cleans_up(monkeypatch, tmp_path):
    wordlist = tmp_path / "words.txt"
    wordlist.write_text("synthetic\n", encoding="utf-8")
    created = []
    real_writer = cli._write_temporary_hash

    def record_temp(value):
        path = real_writer(value)
        created.append(Path(path))
        return path

    def fake_run(command, timeout=None):
        assert command == ["hashcat", "--help"]
        return CommandResult(0, "0 | MD5 | Raw Hash\n", "")

    monkeypatch.setattr(cli, "which", lambda name: name)
    monkeypatch.setattr(cli, "load_config", dict)
    monkeypatch.setattr(cli, "_write_temporary_hash", record_temp)
    monkeypatch.setattr(cli, "run_command", fake_run)
    result = CliRunner().invoke(cli.app, [
        "crack", "0" * 32, "-t", "hashcat", "-m", "34000", "-w", str(wordlist)
    ])
    assert result.exit_code == 2
    assert "34000 is not available" in result.output
    assert len(created) == 1 and not created[0].exists()


def test_hashcat_option_boundary_and_session_redaction(monkeypatch, tmp_path):
    digest = "c" * 32
    captured = {}

    def fake_run(command, timeout=None):
        if command[1:] == ["--help"]:
            return CommandResult(0, "0 | MD5 | Raw Hash\n", "")
        assert command[-3] == "--"
        assert command[-1] == "--backend-info"
        assert Path(command[-2]).read_text(encoding="utf-8") == digest + "\n"
        return CommandResult(0, "\x1b]0;fake\x07[output]\n", "")

    monkeypatch.setattr(cli, "which", lambda name: name)
    monkeypatch.setattr(cli, "load_config", lambda: {"session_dir": str(tmp_path)})
    _mock_backend(monkeypatch, fake_run)
    monkeypatch.setattr(cli, "write_session", lambda payload, **_: captured.update(payload))
    result = CliRunner().invoke(cli.app, [
        "crack", digest, "-t", "hashcat", "-m", "0", "--mask=--backend-info"
    ])
    assert result.exit_code == 0
    assert "\x1b" not in result.output
    assert digest not in json.dumps(captured)
    assert "target" not in captured and "command" not in captured
    assert "--backend-info" not in result.output
    assert captured["hash_candidates"]


def test_catalog_uses_stdout_only_and_reports_invalid_output(monkeypatch):
    monkeypatch.setattr(cli, "run_command", lambda *_, **__: CommandResult(
        0, "raw-md5, SHA512crypt\n", "fake-format is unsupported"
    ))
    cli._validate_john_format("john", "RAW-MD5,sha512*")
    with pytest.raises(ValueError, match="fake-format.*not available"):
        cli._validate_john_format("john", "fake-format")
    monkeypatch.setattr(cli, "run_command", lambda *_, **__: CommandResult(0, "invalid @", ""))
    with pytest.raises(ValueError, match="unreadable format catalog"):
        cli._validate_john_format("john", "raw-md5")
    with pytest.raises(ValueError, match="no readable mode catalog"):
        cli._validate_hashcat_mode("hashcat", 0)


def test_catalog_reports_process_timeout(monkeypatch):
    monkeypatch.setattr(cli, "run_command", lambda *_, **__: CommandResult(
        -1, "", "Command timed out after 30 seconds"
    ))
    with pytest.raises(ValueError, match="Could not check Hashcat modes.*timed out"):
        cli._validate_hashcat_mode("hashcat", 0)


def test_input_file_with_account_fields_is_normalized(tmp_path):
    path = tmp_path / "accounts.txt"
    one, two = "a" * 32, "b" * 32
    path.write_text(f"# synthetic accounts\nalice:{one}\nbob:{two}\n", encoding="utf-8")
    result, first, cleanup = cli._prepare_hash_input(str(path), detect_input(str(path)))
    try:
        assert result == cleanup and result != str(path)
        assert first == f"alice:{one}"
        assert Path(result).read_text(encoding="utf-8") == f"{one}\n{two}\n"
        assert path.read_text(encoding="utf-8").startswith("# synthetic accounts")
    finally:
        if cleanup:
            Path(cleanup).unlink(missing_ok=True)


def test_extractor_finds_upstream_script_alias_and_rejects_bare_prefix(monkeypatch, tmp_path):
    monkeypatch.setattr(john_extractors, "which", lambda name: name if name.endswith(".py") else None)
    payload = "$sshng$0$8$1234567890abcdef$16$" + "a" * 32

    def fake_run(command, timeout=None, *, stop_on_stdout_overflow=False):
        assert command == ["ssh2john.py", str(tmp_path / "key")]
        assert stop_on_stdout_overflow
        return CommandResult(0, f"unrelated$sshng$0\nkey:$sshng$0\nkey:{payload}\n", "")

    monkeypatch.setattr(john_extractors, "run_command", fake_run)
    assert [x.raw_hash for x in john_extractors.extract_hash(tmp_path / "key", "ssh")] == [payload]


def test_extractor_reports_missing_tool_failure_and_truncated_output(monkeypatch, tmp_path):
    monkeypatch.setattr(john_extractors, "which", lambda _: None)
    with pytest.raises(ValueError, match="Missing John pdf extractor.*pdf2john.pl"):
        john_extractors.extract_hash(tmp_path / "file.pdf", "pdf")
    monkeypatch.setattr(john_extractors, "which", lambda name: name)
    monkeypatch.setattr(john_extractors, "run_command", lambda *_, **__: CommandResult(
        -1, "", "Command timed out after 300 seconds"
    ))
    with pytest.raises(ValueError, match="extractor timed out"):
        john_extractors.extract_hash(tmp_path / "file.pdf", "pdf")
    monkeypatch.setattr(john_extractors, "run_command", lambda *_, **__: CommandResult(1, "", "failure"))
    with pytest.raises(ValueError, match="extractor failed"):
        john_extractors.extract_hash(tmp_path / "file.pdf", "pdf")
    monkeypatch.setattr(john_extractors, "run_command", lambda *_, **__: CommandResult(
        0, "[output truncated; showing last 1024 bytes]\npayload", ""
    ))
    with pytest.raises(ValueError, match="capture limit"):
        john_extractors.extract_hash(tmp_path / "file.pdf", "pdf")


def test_corrupt_sessions_are_skipped_before_applying_limit(tmp_path):
    from smartcrack.sessions.store import get_latest_session

    (tmp_path / "session_9999.json").write_bytes(b"\xff")
    (tmp_path / "session_9998.json").write_text("[]", encoding="utf-8")
    write_session({"tool": "john"}, tmp_path)
    assert get_latest_session(tmp_path) == {"tool": "john"}
    assert read_sessions(0, tmp_path) == []


def test_config_invalid_utf8_can_be_recovered(monkeypatch, tmp_path):
    from smartcrack.config import settings

    path = tmp_path / "config.json"
    path.write_bytes(b"\xff")
    monkeypatch.setattr(settings, "CONFIG_PATH", path)
    monkeypatch.setattr(settings, "_settings", None)
    assert settings.load_config()["default_wordlist"] is None


def test_hashcat_uses_verified_renumbered_id_when_auto_selecting(monkeypatch):
    monkeypatch.setattr(cli, "run_command", lambda *_, **__: CommandResult(
        0, "40021 | Cisco-IOS type 8 | Network Protocol\n", ""
    ))
    assert cli._validate_hashcat_mode("hashcat", 9200, 40021) == 40021
    with pytest.raises(ValueError, match="9200 is not available"):
        cli._validate_hashcat_mode("hashcat", 9200)


def test_john_dynamic_catalog_requires_the_filtered_label(monkeypatch):
    def fake_run(command, timeout=None):
        if command == ["john", "--list=formats"]:
            return CommandResult(0, "Raw-MD5, dynamic_n\n", "")
        assert command == ["john", "--list=formats", "--format=dynamic_370"]
        return CommandResult(0, "dynamic_370\n", "1 formats")

    monkeypatch.setattr(cli, "run_command", fake_run)
    cli._validate_john_format("john", "dynamic_370")
    with pytest.raises(ValueError, match="dynamic_n.*is not available"):
        cli._validate_john_format("john", "dynamic_n")


def test_output_reader_does_not_wait_indefinitely_for_inherited_pipes(monkeypatch):
    from threading import Event

    release = Event()

    class UnclosedOutput:
        def read(self, size):
            release.wait(timeout=4)
            return b""

        def close(self):
            pass

    class FakeProcess:
        stdout = UnclosedOutput()
        stderr = io.BytesIO(b"")

        def wait(self, timeout=None):
            return 0

    monkeypatch.setattr(subprocess, "Popen", lambda *_, **__: FakeProcess())
    try:
        result = run_command(["tool"], timeout=1)
        assert result.code == -1
        assert "output pipes closed" in result.stderr
    finally:
        release.set()


@pytest.mark.parametrize(
    ("kind", "payload"),
    [
        ("pdf", "$pdf$1*2*40*-1*0*16*" + "a" * 32 + "*32*" + "b" * 64 + "*32*" + "c" * 64),
        ("rar", "$RAR3$*0*12345678abcdef00*" + "a" * 32),
        ("7z", "$7z$0$14$0$$11$" + "a" * 32 + "$1$16$12$" + "b" * 32),
        ("office", "$office$*2010*100000*128*16*" + "a" * 32 + "*" + "b" * 32 + "*" + "c" * 64),
    ],
)
def test_extractors_keep_only_complete_payload(kind, payload):
    assert john_extractors._extract_payload("fixture:" + payload + ":metadata", kind) == payload
    assert john_extractors._extract_payload("warning $" + kind + "$", kind) is None


def test_explicit_hashcat_mode_keeps_opaque_input_file(monkeypatch, tmp_path):
    target = tmp_path / "opaque-fixture.bin"
    data = b"HCPX\x00\xffsynthetic"
    target.write_bytes(data)
    wordlist = tmp_path / "wordlist.txt"
    wordlist.write_text("synthetic\n", encoding="utf-8")

    def fake_run(command, timeout=None):
        if command[1:] == ["--help"]:
            return CommandResult(0, "2500 | WPA-EAPOL-PBKDF2 | Network Protocol\n", "")
        assert command[command.index("--") + 1] == str(target)
        assert target.read_bytes() == data
        return CommandResult(0, "", "")

    monkeypatch.setattr(cli, "load_config", lambda: {"session_dir": str(tmp_path / "sessions")})
    monkeypatch.setattr(cli, "set_default_wordlist", lambda *_: None)
    monkeypatch.setattr(cli, "which", lambda name: name)
    _mock_backend(monkeypatch, fake_run)
    result = CliRunner().invoke(cli.app, [
        "crack", str(target), "-t", "hashcat", "-m", "2500", "-w", str(wordlist)
    ])
    assert result.exit_code == 0, result.output


@pytest.fixture
def aes_zip_reference(tmp_path):
    """Small synthetic local-header record with ciphertext and an authentication field."""
    archive = tmp_path / "encrypted archive.zip"
    salt, verifier = bytes(range(8)), b"\x12\x34"
    data, auth = b"\xab\xcd\xef", b"\xa1" * 10
    header = struct.pack("<4s5H3I2H", b"PK\x03\x04", 51, 1, 99, 0, 0, 0,
                         len(salt + verifier + data + auth), len(data), 1, 0)
    prefix = header + b"x" + salt + verifier
    archive.write_bytes(prefix + data + auth)
    common = f"$zip2$*0*1*0*{salt.hex()}*{verifier.hex()}*{len(data):x}*"
    tail = f"*{auth.hex()}*$/zip2$"
    reference = f"{common}ZFILE*{archive}*0*{len(prefix):x}{tail}"
    inline = f"{common}{data.hex()}{tail}"
    return archive, reference, inline


@pytest.mark.parametrize("file_backed", [False, True])
def test_aes_zip_extractors_preserve_inline_and_materialize_references(monkeypatch, aes_zip_reference, file_backed):
    archive, reference, inline = aes_zip_reference
    payload = reference if file_backed else inline
    monkeypatch.setattr(john_extractors, "which", lambda _: "zip2john")
    monkeypatch.setattr(john_extractors, "run_command", lambda *_args, **_kwargs: CommandResult(
        0, f"fixture.zip/member:{payload}:member:fixture.zip:{archive}\n", ""
    ))
    extracted = john_extractors.extract_hash(archive, "zip")
    assert [item.raw_hash for item in extracted] == [inline]
    assert archive.exists()


@pytest.mark.parametrize("fault", ["other archive", "out of bounds", "oversize", "invalid header", "tag mismatch", "aggregate limit"])
def test_aes_zip_references_fail_closed(monkeypatch, aes_zip_reference, fault):
    archive, reference, inline = aes_zip_reference
    fields = reference.split("*")
    if fault == "other archive":
        fields[8] = str(archive.with_name("different archive.zip"))
    elif fault == "out of bounds":
        fields[10] = "ffffffff"
    elif fault == "oversize":
        fields[6] = "200000"
    elif fault == "invalid header":
        fields[9] = "1"
    elif fault == "tag mismatch":
        fields[11] = "00" * 10
    payload = "*".join(fields)
    output = f"fixture:{payload}:member\n"
    if fault == "aggregate limit":
        monkeypatch.setattr(john_extractors, "MAX_CAPTURE_BYTES", len(inline) + 1)
        output *= 2

    monkeypatch.setattr(john_extractors, "which", lambda _: "zip2john")
    monkeypatch.setattr(john_extractors, "run_command", lambda *_args, **_kwargs: CommandResult(
        0, output, ""
    ))
    with pytest.raises(ValueError, match="AES ZIP"):
        john_extractors.extract_hash(archive, "zip")


@pytest.mark.parametrize("status", [0, 1])
def test_file_backed_zip_cli_only_removes_temporary_hash(monkeypatch, aes_zip_reference, status):
    archive, reference, inline = aes_zip_reference
    wordlist = archive.with_name("synthetic words.txt")
    wordlist.write_text("synthetic\n", encoding="utf-8")
    input_paths = []

    monkeypatch.setattr(john_extractors, "which", lambda _: "zip2john")
    monkeypatch.setattr(john_extractors, "run_command", lambda *_args, **_kwargs: CommandResult(
        0, f"fixture:{reference}:member\n", ""
    ))
    monkeypatch.setattr(cli, "which", lambda name: name)
    monkeypatch.setattr(cli, "load_config", lambda: {"session_dir": str(archive.parent / "sessions")})
    monkeypatch.setattr(cli, "set_default_wordlist", lambda _: None)

    def backend(command, timeout=None):
        if "--list=formats" in command:
            return CommandResult(0, "ZIP", "")
        input_path = Path(command[-1])
        input_paths.append(input_path)
        assert input_path.read_text(encoding="utf-8") == inline + "\n"
        assert archive.exists()
        return CommandResult(status, "", "")

    _mock_backend(monkeypatch, backend)
    result = CliRunner().invoke(cli.app, ["crack", str(archive), "-t", "john", "-w", str(wordlist)])
    assert result.exit_code == status, result.output
    assert len(input_paths) == 1 and not input_paths[0].exists()
    assert archive.exists()


@pytest.mark.parametrize("replacement", ["regular", "symlink", "parent symlink"])
def test_zip_rejects_archive_replacement_during_extraction(monkeypatch, aes_zip_reference, replacement):
    archive, reference, _ = aes_zip_reference
    data = archive.read_bytes()
    monkeypatch.setattr(john_extractors, "which", lambda _: "zip2john")

    def replace_archive(command, **kwargs):
        if replacement == "parent symlink":
            original = archive.parent
            moved = original.with_name(original.name + "-moved")
            original.rename(moved)
            alternate = original.with_name(original.name + "-alternate")
            alternate.mkdir()
            (alternate / archive.name).write_bytes(data)
            original.symlink_to(alternate, target_is_directory=True)
        else:
            other = archive.with_suffix(".other")
            other.write_bytes(data)
            if replacement == "regular":
                other.replace(archive)
            else:
                archive.unlink()
                archive.symlink_to(other)
        assert Path(command[1]).read_bytes() == data
        assert not Path(command[1]).samefile(archive)
        return CommandResult(0, reference + "\n", "")

    monkeypatch.setattr(john_extractors, "run_command", replace_archive)
    with pytest.raises(ValueError, match="archive changed"):
        john_extractors.extract_hash(archive, "zip")


def test_zip_never_invokes_helper_for_fifo(monkeypatch, tmp_path):
    import os

    archive = tmp_path / "input.zip"
    os.mkfifo(archive)
    monkeypatch.setattr(john_extractors, "which", lambda _: "zip2john")
    monkeypatch.setattr(john_extractors, "run_command", lambda *_args, **_kwargs: pytest.fail("ran on a FIFO"))
    with pytest.raises(ValueError, match="regular archive file"):
        john_extractors.extract_hash(archive, "zip")


def test_stdout_overflow_stops_extractor_before_timeout():
    import sys

    result = run_command([
        sys.executable, "-c", ("import sys,time; sys.stdout.buffer.write(b'x' * (2**20 + 1)); "
                               "sys.stdout.flush(); time.sleep(7)")
    ], timeout=3, stop_on_stdout_overflow=True)
    assert result.code != 0
    assert result.stdout.startswith("[output truncated;")
    assert "timed out" not in result.stderr


@pytest.mark.parametrize(("size", "message"), [
    ("ffffffffffffffff", "too large for bounded inline conversion"),
    ("10000000000000000", "Malformed file-backed AES ZIP reference"),
])
def test_zip_cli_rejects_unusable_reference_without_partial_success(monkeypatch, aes_zip_reference, size, message):
    archive, reference, inline = aes_zip_reference
    fields = reference.split("*")
    fields[6] = size
    output = inline + "\n" + "*".join(fields) + "\n"
    wordlist = archive.with_name("words.txt")
    wordlist.write_text("synthetic\n")
    monkeypatch.setattr(john_extractors, "which", lambda _: "zip2john")
    monkeypatch.setattr(john_extractors, "run_command", lambda *_, **__: CommandResult(0, output, ""))
    monkeypatch.setattr(cli, "load_config", dict)
    monkeypatch.setattr(cli, "run_command", lambda *_, **__: pytest.fail("backend was invoked"))
    monkeypatch.setattr(cli, "execute_backend", lambda *_, **__: pytest.fail("backend was invoked"))
    monkeypatch.setattr(cli, "_write_temporary_hash", lambda *_, **__: pytest.fail("temporary hash was written"))

    result = CliRunner().invoke(cli.app, ["crack", str(archive), "-t", "john", "-w", str(wordlist)])
    assert result.exit_code == 2
    plain = re.sub(r"\x1b\[[0-9;]*m", "", result.output)
    assert message in " ".join(plain.replace("│", " ").split())


def test_cli_leaves_legacy_session_unread_and_unchanged(monkeypatch, tmp_path):
    from smartcrack.sessions import store

    marker = "synthetic legacy session secret"
    legacy = tmp_path / "session_20210101T000000Z.json"
    payload = json.dumps({"target": marker, "command": [marker]})
    legacy.write_text(payload, encoding="utf-8")
    monkeypatch.setattr(cli, "load_config", lambda: {"session_dir": str(tmp_path)})
    monkeypatch.setattr(cli, "which", lambda name: name)
    monkeypatch.setattr(store, "read_sessions", lambda *_, **__: pytest.fail("legacy session was read"))

    def backend(command, **kwargs):
        if command[1:] == ["--help"]:
            return CommandResult(0, "0 | MD5 | Raw Hash\n", "")
        return CommandResult(0, "", "")

    _mock_backend(monkeypatch, backend)
    result = CliRunner().invoke(cli.app, ["crack", "1" * 32, "-m", "0", "--mask", "?d"])
    assert result.exit_code == 0, result.output
    assert marker not in result.output
    assert legacy.read_text(encoding="utf-8") == payload
    [new] = set(tmp_path.glob("session_*.json")) - {legacy}
    saved = new.read_text(encoding="utf-8")
    assert marker not in saved and "target" not in saved and "command" not in saved


def test_zip_rejects_a_second_reference_on_the_same_line(monkeypatch, aes_zip_reference):
    archive, reference, _ = aes_zip_reference
    fields = reference.split("*")
    fields[6] = "10000000000000000"
    output = reference + ":" + "*".join(fields) + "\n"
    monkeypatch.setattr(john_extractors, "which", lambda _: "zip2john")
    monkeypatch.setattr(john_extractors, "run_command", lambda *_, **__: CommandResult(0, output, ""))
    with pytest.raises(ValueError, match="Ambiguous AES ZIP"):
        john_extractors.extract_hash(archive, "zip")
