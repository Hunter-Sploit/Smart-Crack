from __future__ import annotations

import json
import os
import stat
import tempfile
from io import StringIO
from pathlib import Path

from dotenv import dotenv_values
from pydantic import Field
from pydantic_settings import (
    BaseSettings,
    DotEnvSettingsSource,
    PydanticBaseSettingsSource,
    SettingsConfigDict,
)


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="SMARTCRACK_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    default_wordlist: str | None = Field(default=None, description="Default wordlist path")
    wordlists: list[str] = Field(default_factory=list, description="List of known wordlists")
    preferred_tool: str | None = Field(default=None, description="Preferred cracking tool: hashcat or john")
    timeout_seconds: int = Field(default=3600, ge=60, description="Default timeout in seconds")
    session_dir: str = Field(default_factory=lambda: str(Path.home() / ".smartcrack" / "sessions"))


MAX_CONFIG_BYTES = 64 * 1024
CONFIG_DIR = Path.home() / ".smartcrack"
CONFIG_PATH = CONFIG_DIR / "config.json"

_settings: Settings | None = None


def _read_config_text(path: Path) -> str | None:
    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(path, flags)
    except FileNotFoundError:
        return None
    with os.fdopen(fd, "rb") as stream:
        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
            raise ValueError("Configuration must be a regular file")
        data = stream.read(MAX_CONFIG_BYTES + 1)
    if len(data) > MAX_CONFIG_BYTES:
        raise ValueError("Configuration exceeds 64 KiB")
    return data.decode("utf-8")


class _BoundedDotEnv(DotEnvSettingsSource):
    def _read_env_files(self) -> dict[str, str | None]:
        text = _read_config_text(Path(".env"))
        if text is None:
            return {}
        return {
            (key if self.case_sensitive else key.lower()): value
            for key, value in dotenv_values(stream=StringIO(text)).items()
        }


class _Defaults(Settings):
    model_config = SettingsConfigDict(env_file=None)


class _CLISettings(_Defaults):
    @classmethod
    def settings_customise_sources(
        cls,
        settings_cls: type[BaseSettings],
        init_settings: PydanticBaseSettingsSource,
        env_settings: PydanticBaseSettingsSource,
        dotenv_settings: PydanticBaseSettingsSource,
        file_secret_settings: PydanticBaseSettingsSource,
    ) -> tuple[PydanticBaseSettingsSource, ...]:
        return init_settings, env_settings, _BoundedDotEnv(settings_cls), file_secret_settings


def _load_from_disk() -> tuple[Settings, bool]:
    contents = _read_config_text(CONFIG_PATH)
    if contents is None:
        return _CLISettings(), False
    old = json.loads(contents)
    if not isinstance(old, dict):
        raise TypeError("Configuration must contain a JSON object")
    return _CLISettings(
        default_wordlist=old.get("default_wordlist"),
        wordlists=old.get("wordlists", []),
        preferred_tool=old.get("preferred_tool", old.get("preferred_backend")),
        timeout_seconds=old.get("timeout_seconds", 3600),
        session_dir=old.get("session_dir", str(CONFIG_DIR / "sessions")),
    ), True


def inspect_configuration() -> tuple[str, dict[str, object]]:
    try:
        settings, saved = _load_from_disk()
    except (ValueError, OSError, TypeError, RecursionError):
        return "invalid", {}
    return ("present" if saved else "defaults"), settings.model_dump()


def load_cli_config() -> dict[str, object]:
    status, config = inspect_configuration()
    if status == "invalid":
        raise ValueError("Invalid SmartCrack configuration. Review config.json and .env, or run smartcrack config --reset.")
    return config


def get_settings() -> Settings:
    global _settings
    if _settings is None:
        try:
            _settings, _ = _load_from_disk()
        except (ValueError, OSError, TypeError, RecursionError):
            _settings = _CLISettings()
    return _settings


def save_settings(settings: Settings) -> None:
    global _settings
    CONFIG_DIR.mkdir(mode=0o700, parents=True, exist_ok=True)
    fd, temp_name = tempfile.mkstemp(prefix="config-", suffix=".tmp", dir=CONFIG_DIR)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as stream:
            json.dump(settings.model_dump(), stream, indent=2)
            stream.write("\n")
        os.replace(temp_name, CONFIG_PATH)
        _settings = settings
    except BaseException:
        Path(temp_name).unlink(missing_ok=True)
        raise


def reset_settings() -> Settings:
    global _settings
    _settings = _Defaults()
    save_settings(_settings)
    return _settings


def load_config() -> dict:
    return get_settings().model_dump()


def set_default_wordlist(path: str) -> None:
    settings = get_settings()
    settings.default_wordlist = path
    if path not in settings.wordlists:
        settings.wordlists.append(path)
    save_settings(settings)


def reset_config() -> dict:
    return reset_settings().model_dump()
