"""Unit tests for ``specter.config`` (M0-4; spec §12, P-12)."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from specter.config import KEYFILE_NAME, ConfigError, load_settings, resolve_jwt_secret

MISSING_ENV_FILE = Path("does-not-exist.env")


def test_defaults_in_development(tmp_path: Path) -> None:
    settings = load_settings(environ={}, env_file=tmp_path / MISSING_ENV_FILE)
    assert settings.env == "development"
    assert settings.chunk_size == 4 * 1024 * 1024
    assert settings.scan_window == 128 * 1024 * 1024
    assert settings.safety_cap == 50 * 1024 * 1024
    assert settings.alignment == 512
    assert settings.jwt_secret is None


def test_env_file_is_read_when_environment_is_silent(tmp_path: Path) -> None:
    env_file = tmp_path / ".env"
    env_file.write_text("SPECTER_CHUNK_SIZE=1024\n", encoding="utf-8")
    settings = load_settings(environ={}, env_file=env_file)
    assert settings.chunk_size == 1024


def test_environment_overrides_env_file(tmp_path: Path) -> None:
    env_file = tmp_path / ".env"
    env_file.write_text("SPECTER_CHUNK_SIZE=1024\n", encoding="utf-8")
    settings = load_settings(environ={"SPECTER_CHUNK_SIZE": "2048"}, env_file=env_file)
    assert settings.chunk_size == 2048


def test_invalid_integer_is_rejected(tmp_path: Path) -> None:
    with pytest.raises(ConfigError):
        load_settings(
            environ={"SPECTER_CHUNK_SIZE": "not-a-number"},
            env_file=tmp_path / MISSING_ENV_FILE,
        )


def test_invalid_env_value_is_rejected(tmp_path: Path) -> None:
    with pytest.raises(ConfigError):
        load_settings(
            environ={"SPECTER_ENV": "staging"}, env_file=tmp_path / MISSING_ENV_FILE
        )


def test_malformed_env_file_line_is_rejected(tmp_path: Path) -> None:
    env_file = tmp_path / ".env"
    env_file.write_text("SPECTER_CHUNK_SIZE line without equals\n", encoding="utf-8")
    with pytest.raises(ConfigError):
        load_settings(environ={}, env_file=env_file)


def test_production_requires_a_jwt_secret(tmp_path: Path) -> None:
    with pytest.raises(ConfigError):
        load_settings(
            environ={"SPECTER_ENV": "production", "SPECTER_DATA_DIR": str(tmp_path)},
            env_file=tmp_path / MISSING_ENV_FILE,
        )


def test_production_rejects_placeholder_secret(tmp_path: Path) -> None:
    with pytest.raises(ConfigError):
        load_settings(
            environ={"SPECTER_ENV": "production", "SPECTER_JWT_SECRET": "change-me"},
            env_file=tmp_path / MISSING_ENV_FILE,
        )


def test_production_accepts_keyfile(tmp_path: Path) -> None:
    (tmp_path / KEYFILE_NAME).write_text("s3cret\n", encoding="utf-8")
    settings = load_settings(
        environ={"SPECTER_ENV": "production", "SPECTER_DATA_DIR": str(tmp_path)},
        env_file=tmp_path / MISSING_ENV_FILE,
    )
    assert resolve_jwt_secret(settings) == "s3cret"


def test_production_accepts_env_secret() -> None:
    settings = load_settings(
        environ={"SPECTER_ENV": "production", "SPECTER_JWT_SECRET": "s3cret"},
        env_file=MISSING_ENV_FILE,
    )
    assert settings.jwt_secret == "s3cret"


def test_env_file_inline_comments_and_quotes_are_tolerated(tmp_path: Path) -> None:
    env_file = tmp_path / ".env"
    env_file.write_text(
        "SPECTER_CHUNK_SIZE=4194304      # 4 MiB hash chunks\n"
        "SPECTER_SCAN_WINDOW=134217728   # 128 MiB scan windows\n"
        "SPECTER_SAFETY_CAP=52428800     # 50 MiB per-artifact recovery cap\n"
        "SPECTER_ALIGNMENT=512           # sector alignment filter (0 = off)\n"
        'export SPECTER_TOKEN_TTL_HOURS="12"\n'
        "# a full comment line\n"
        "not_a_config_line\n",
        encoding="utf-8",
    )
    settings = load_settings(environ={}, env_file=env_file)
    assert settings.chunk_size == 4194304
    assert settings.scan_window == 134217728
    assert settings.safety_cap == 52428800
    assert settings.alignment == 512
    assert settings.token_ttl_hours == 12


def test_env_file_zero_window_is_rejected(tmp_path: Path) -> None:
    env_file = tmp_path / ".env"
    env_file.write_text("SPECTER_SCAN_WINDOW=0\n", encoding="utf-8")
    with pytest.raises(ConfigError):
        load_settings(environ={}, env_file=env_file)


def test_non_specter_lines_are_ignored(tmp_path: Path) -> None:
    env_file = tmp_path / ".env"
    env_file.write_text("random junk with no equals\nFOO=bar\n", encoding="utf-8")
    settings = load_settings(environ={}, env_file=env_file)
    assert settings.env == "development"


def test_quoted_placeholder_is_still_a_placeholder(tmp_path: Path) -> None:
    with pytest.raises(ConfigError):
        load_settings(
            environ={"SPECTER_ENV": "production", "SPECTER_JWT_SECRET": '"change-me"'},
            env_file=tmp_path / MISSING_ENV_FILE,
        )


def test_jwt_keyfile_roundtrip(tmp_path: Path) -> None:
    from specter.security import write_jwt_keyfile

    keyfile = write_jwt_keyfile(tmp_path / KEYFILE_NAME)
    if os.name != "nt":
        mode = keyfile.stat().st_mode & 0o777
        assert mode == 0o600
    # Windows has no POSIX permission bits; creation+0600 is POSIX-only.
    text = keyfile.read_text(encoding="utf-8")
    assert text and all(c in "0123456789abcdef" for c in text)
    settings = load_settings(
        environ={"SPECTER_ENV": "production", "SPECTER_DATA_DIR": str(tmp_path)},
        env_file=tmp_path / MISSING_ENV_FILE,
    )
    assert resolve_jwt_secret(settings) == text


def test_legacy_binary_keyfile_migrates(tmp_path: Path) -> None:
    import secrets as _secrets

    keyfile = tmp_path / KEYFILE_NAME
    keyfile.write_bytes(_secrets.token_bytes(32))
    settings = load_settings(
        environ={"SPECTER_ENV": "production", "SPECTER_DATA_DIR": str(tmp_path)},
        env_file=tmp_path / MISSING_ENV_FILE,
    )
    secret = resolve_jwt_secret(settings)
    assert len(secret) == 64
    assert keyfile.read_text(encoding="utf-8") == secret
