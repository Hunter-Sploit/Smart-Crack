import json
import re
import subprocess
import sys

import pytest
from typer.testing import CliRunner

from smartcrack import cli


@pytest.mark.parametrize(
    ("record", "account"),
    [
        ("private-user::FIXTURE:" + "a" * 16 + ":" + "b" * 32 + ":" + "c" * 28, "private-user"),
        ("$krb5asrep$23$private-account@FIXTURE:" + "a" * 32 + "$" + "b" * 64, "private-account"),
    ],
)
def test_identify_redacts_network_credential_previews(record, account):
    result = CliRunner().invoke(cli.app, ["identify", record, "--json"])
    assert result.exit_code == 0
    assert account not in result.output
    row, = json.loads(result.output)
    assert row["input"] == "[credential record]"
    assert row["candidates"][0]["candidate"] != "Unknown"


@pytest.mark.parametrize("extra", [[], ["--dry-run"]])
def test_mask_cannot_silently_ignore_an_explicit_wordlist(monkeypatch, extra):
    monkeypatch.setattr(cli, "load_config", lambda: pytest.fail("read config before rejecting options"))
    result = CliRunner().invoke(
        cli.app,
        ["crack", "a" * 32, "--mask", "?d", "--wordlist", "fixture.txt", *extra],
    )
    assert result.exit_code == 2
    plain = re.sub(r"\x1b\[[0-9;]*m", "", result.output)
    assert "Choose either --mask or --wordlist." in plain


def test_cli_import_defers_config_dependency():
    subprocess.run(
        [
            sys.executable, "-c",
            "import sys; import smartcrack.cli; assert 'smartcrack.config.settings' not in sys.modules",
        ],
        check=True,
        timeout=10,
    )
