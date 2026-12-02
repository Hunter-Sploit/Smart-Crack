import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from smartcrack import cli
from smartcrack.detectors.input_detector import detect_input
from smartcrack.extractors import john_extractors
from smartcrack.identifiers.hash_identifier import identify_hash
from smartcrack.utils.subprocess_safe import CommandResult

MD5 = "a" * 32
SHA512 = "b" * 128


def test_normalizes_each_record_and_deduplicates(tmp_path):
    source = tmp_path / "records.txt"
    source.write_text(f"\ufeff# fixture\r\n{MD5}\r\naudit-user:{SHA512}\r\nother:{MD5}\r\n", encoding="utf-8")
    following = []
    supplied, first, cleanup = cli._prepare_hash_input(str(source), detect_input(str(source)), following)
    try:
        assert first == MD5
        assert following == [f"audit-user:{SHA512}"]
        assert supplied == cleanup
        assert Path(supplied).read_text() == f"{MD5}\n{SHA512}\n"
        assert "audit-user" in source.read_text(encoding="utf-8")
    finally:
        Path(supplied).unlink()


def test_automatic_route_rejects_later_incompatible_record():
    with pytest.raises(ValueError, match="Unique record 2"):
        cli._check_batch_route("hashcat", 0, [SHA512])
    cli._check_batch_route("hashcat", 0, [f"audit-user:{MD5}"])


def test_mixed_batch_never_starts_backend(monkeypatch):
    monkeypatch.setattr(cli, "load_config", dict)
    monkeypatch.setattr(cli, "which", lambda name: name)

    def discovery(command, **_kwargs):
        assert command == ["hashcat", "--help"]
        return CommandResult(0, "0 | MD5 | Raw Hash\n", "")

    monkeypatch.setattr(cli, "run_command", discovery)
    monkeypatch.setattr(cli, "execute_backend", lambda *a, **k: pytest.fail("backend launched"))
    result = CliRunner().invoke(cli.app, ["crack", f"{MD5}\n{SHA512}", "-t", "hashcat", "--mask", "?d"])
    assert result.exit_code == 2
    assert "Unique record 2" in result.output


def test_identify_credential_preview_and_notes_hide_account():
    result = CliRunner().invoke(cli.app, ["identify", f"synthetic-account:{MD5}", "--json"])
    assert result.exit_code == 0
    assert "synthetic-account" not in result.output
    assert json.loads(result.output)[0]["input"] == "[credential record]"


def test_identify_rejects_private_key_without_echo(tmp_path):
    path = tmp_path / "test.pem"
    path.write_bytes(b"-----BEGIN ENCRYPTED PRIVATE KEY-----\nprivate-fixture\n")
    assert detect_input(str(path)).kind == "ssh"
    result = CliRunner().invoke(cli.app, ["identify", str(path), "--json"])
    assert result.exit_code == 2
    assert "private-fixture" not in result.output


@pytest.mark.parametrize("data", [b"", b"# comment\n", b"a\n\xff\n"])
def test_unusable_text_fails_before_writing(tmp_path, monkeypatch, data):
    path = tmp_path / "records.txt"
    path.write_bytes(data)
    monkeypatch.setattr(cli, "_write_temporary_hash", lambda *_: pytest.fail("wrote a temp file"))
    with pytest.raises(ValueError, match="no hash lines|valid UTF-8"):
        cli._prepare_hash_input(str(path), detect_input(str(path)))


def test_text_scan_budget_includes_comments(tmp_path, monkeypatch):
    path = tmp_path / "records.txt"
    path.write_text("# comment\n" * 5, encoding="utf-8")
    monkeypatch.setattr(cli, "MAX_HASH_INPUT_BYTES", 22)
    with pytest.raises(ValueError, match="byte budget"):
        cli._identification_lines(str(path), path)


def test_text_batch_record_cap_applies_before_deduplication(tmp_path, monkeypatch):
    path = tmp_path / "records.txt"
    path.write_text(f"{MD5}\n{MD5}\n", encoding="utf-8")
    monkeypatch.setattr(cli, "MAX_BATCH_RECORDS", 1)
    monkeypatch.setattr(cli, "_write_temporary_hash", lambda *_: pytest.fail("wrote a temp file"))
    with pytest.raises(ValueError, match="split the batch"):
        cli._prepare_hash_input(str(path), detect_input(str(path)))


def test_raw_line_byte_limit_counts_utf8(monkeypatch):
    monkeypatch.setattr(cli, "MAX_HASH_LINE_LENGTH", 10)
    with pytest.raises(ValueError, match="line exceeds"):
        list(cli._raw_lines("é" * 6))


@pytest.mark.parametrize(
    "payload",
    [
        "$RAR3$*1*" + "a" * 16 + "*deadbeef*16*8*0*archive.rar*0*30",
        "$zip2$*0*1*0*ZFILE*archive.zip",
        "$pkzip$1*1*3*0*20*20*0*0*0*0*20*abcd*archive.zip*$/pkzip$",
    ],
)
def test_text_records_cannot_open_backend_file_references(payload):
    with pytest.raises(ValueError, match="File-backed"):
        cli._prepare_hash_input(payload, detect_input(payload))


def test_rar_inline_and_ssh_declared_lengths():
    rar = "$RAR3$*1*" + "a" * 16 + "*deadbeef*16*8*1*" + "b" * 32 + "*30"
    ssh = "$sshng$2$8$1234567890abcdef$16$" + "a" * 32 + "$16$0"
    assert john_extractors._extract_payload("rar:" + rar + ":1::member", "rar") == rar
    assert john_extractors._extract_payload(rar.replace("*16*", "*17*"), "rar") is None
    assert john_extractors._extract_payload("ssh:" + ssh, "ssh") == ssh
    assert john_extractors._extract_payload(ssh.replace("$8$", "$9$"), "ssh") is None


def test_openssh_aes_ctr_has_no_legacy_hashcat_route():
    payload = f"$sshng$6$16${MD5}$16${MD5}$4$130"
    candidate, = identify_hash(payload)
    assert candidate.john_format == "ssh" and candidate.hashcat_mode is None


def test_oldoffice_type_three_preserves_optional_verification_field():
    payload = "$oldoffice$3*" + "*".join(["a" * 32, "b" * 32, "c" * 40, "d" * 64])
    assert john_extractors._extract_payload(f"fixture:{payload}", "office") == payload
    candidate, = identify_hash(payload)
    assert candidate.john_format == "oldoffice" and candidate.hashcat_mode is None
    assert john_extractors._extract_payload(f"fixture:{payload[:-1]}", "office") is None


def test_7z_checks_ciphertext_and_salt_lengths():
    payload = "$7z$0$14$0$$11$" + "a" * 32 + "$1$16$12$" + "b" * 32
    assert john_extractors._extract_payload(f"fixture:{payload}", "7z") == payload
    assert john_extractors._extract_payload(payload.replace("$16$", "$17$"), "7z") is None


def test_extractor_deduplicates_and_reports_malformed_output(monkeypatch, tmp_path):
    payload = "$sshng$0$8$1234567890abcdef$16$" + "a" * 32
    monkeypatch.setattr(john_extractors, "which", lambda _: "ssh2john")
    monkeypatch.setattr(john_extractors, "run_command", lambda *_args, **_kwargs: CommandResult(
        0, f"one:{payload}\ntwo:{payload}\n", "",
    ))
    output = john_extractors.extract_hash(tmp_path / "test.key", "ssh")
    assert [item.raw_hash for item in output] == [payload]
    monkeypatch.setattr(john_extractors, "run_command", lambda *_args, **_kwargs: CommandResult(
        0, "private-filename:$sshng$0\n", "",
    ))
    with pytest.raises(ValueError, match="no recognized inline hash records") as error:
        john_extractors.extract_hash(tmp_path / "test.key", "ssh")
    assert "private-filename" not in str(error.value)
