import pytest

import smartcrack.config.settings as settings_module
from smartcrack.config import get_settings, load_config, reset_config, set_default_wordlist


class TestConfig:
    @pytest.fixture(autouse=True)
    def isolate_config(self, tmp_path, monkeypatch):
        monkeypatch.setattr(settings_module, "CONFIG_DIR", tmp_path / ".smartcrack")
        monkeypatch.setattr(settings_module, "CONFIG_PATH", tmp_path / ".smartcrack" / "config.json")
        monkeypatch.setattr(settings_module, "_settings", None)
        yield
        monkeypatch.setattr(settings_module, "_settings", None)

    def test_default_config(self):
        cfg = load_config()
        assert cfg["default_wordlist"] is None
        assert cfg["timeout_seconds"] == 3600
        assert "wordlists" in cfg
        assert cfg["wordlists"] == []

    def test_set_wordlist(self):
        set_default_wordlist("test_wordlist.txt")
        cfg = load_config()
        assert cfg["default_wordlist"] == "test_wordlist.txt"
        assert "test_wordlist.txt" in cfg["wordlists"]

    def test_pydantic_settings(self):
        settings = get_settings()
        assert settings.timeout_seconds == 3600
        assert ".smartcrack" in settings.session_dir
        assert settings.wordlists == []

    def test_migration_from_json(self):
        # Create old-style JSON config
        import json
        config_dir = settings_module.CONFIG_DIR
        config_dir.mkdir(parents=True, exist_ok=True)
        config_path = settings_module.CONFIG_PATH
        old_config = {
            "default_wordlist": "/old/path/wordlist.txt",
            "wordlists": ["/old/wordlist1.txt", "/old/wordlist2.txt"],
            "preferred_backend": "hashcat",
            "timeout_seconds": 7200,
            "session_dir": "/old/sessions"
        }
        config_path.write_text(json.dumps(old_config))

        try:
            # Force re-load to test migration
            settings_module._settings = None
            cfg = load_config()
            assert cfg["default_wordlist"] == "/old/path/wordlist.txt"
            assert cfg["wordlists"] == ["/old/wordlist1.txt", "/old/wordlist2.txt"]
            assert cfg["preferred_tool"] == "hashcat"
            assert cfg["timeout_seconds"] == 7200
        finally:
            config_path.unlink(missing_ok=True)
            # Reset global
            settings_module._settings = None

    def test_reset_config(self):
        set_default_wordlist("wordlist_sample.txt")
        cfg = reset_config()
        assert cfg["default_wordlist"] is None
        assert cfg["wordlists"] == []


class TestCliCommands:
    def test_cli_identify_success(self):
        from typer.testing import CliRunner

        from smartcrack.cli import app
        runner = CliRunner()
        result = runner.invoke(app, ["identify", "5f4dcc3b5aa765d61d8327deb882cf99"])
        assert result.exit_code == 0
        assert "MD5" in result.stdout

    def test_cli_identify_json(self):
        import json

        from typer.testing import CliRunner

        from smartcrack.cli import app
        runner = CliRunner()
        result = runner.invoke(app, ["identify", "5f4dcc3b5aa765d61d8327deb882cf99", "--json"])
        assert result.exit_code == 0
        data = json.loads(result.stdout)
        assert len(data) > 0
        assert data[0]["candidates"][0]["candidate"] == "MD5"

    def test_cli_identify_prompt_empty(self):
        from typer.testing import CliRunner

        from smartcrack.cli import app
        runner = CliRunner()
        result = runner.invoke(app, ["identify"], input="\n")
        assert result.exit_code == 0
        assert "No input provided" in result.stdout

    def test_cli_identify_user_hash_line(self):
        from typer.testing import CliRunner

        from smartcrack.cli import app
        runner = CliRunner()
        result = runner.invoke(app, ["identify", "admin:5f4dcc3b5aa765d61d8327deb882cf99"])
        assert result.exit_code == 0
        assert "MD5" in result.stdout
        assert "admin" not in result.stdout


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
