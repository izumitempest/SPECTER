"""Configuration: settings loaded from the environment and ``.env``.

Spec: §12 (secrets come from the environment; production fails fast on
placeholder values) and P-12 (the JWT secret is generated at bootstrap by
``specter init`` into a keyfile, or supplied via the environment).

All keys are prefixed ``SPECTER_`` and documented in ``.env.example``.

Resolution order for every key: the process environment wins, then the
``.env`` file, then the built-in default.
"""

from __future__ import annotations

import os
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path

__all__ = [
    "KEYFILE_NAME",
    "ConfigError",
    "Settings",
    "load_settings",
    "resolve_jwt_secret",
]

#: Name of the JWT keyfile that ``specter init`` writes into the data dir.
KEYFILE_NAME = "specter.jwt.key"

_PRODUCTION = "production"
_DEVELOPMENT = "development"

#: Values that never count as a real secret (§12: fail fast on placeholders).
_PLACEHOLDERS: frozenset[str] = frozenset(
    {"", "change-me", "changeme", "placeholder", "todo", "default"}
)


class ConfigError(RuntimeError):
    """Configuration is missing or invalid."""


@dataclass(frozen=True)
class Settings:
    """Runtime settings resolved from the environment (§12, §13)."""

    env: str
    data_dir: Path
    db_path: Path
    token_ttl_hours: int
    jwt_secret: str | None
    chunk_size: int
    scan_window: int
    safety_cap: int
    alignment: int
    disk_preflight_multiple: float


def _read_env_file(path: Path) -> dict[str, str]:
    """Parse ``KEY=VALUE`` lines, ignoring blanks/comments/non-SPECTER keys."""
    values: dict[str, str] = {}
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except FileNotFoundError:
        return values
    for lineno, raw in enumerate(lines, start=1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export "):
            line = line[len("export "):].strip()
        if "=" not in line:
            if line.upper().startswith("SPECTER_"):
                raise ConfigError(f"{path}:{lineno}: expected KEY=VALUE, got {raw!r}")
            continue  # non-SPECTER lines are ignored by design
        key, _, value = line.partition("=")
        key = key.strip()
        if key.startswith("SPECTER_"):
            values[key] = _strip_inline_comment(value).strip().strip('"').strip("'")
    return values


def _strip_inline_comment(value: str) -> str:
    """Drop an unquoted ``#`` comment tail; quoted values keep theirs."""
    in_quote: str | None = None
    for i, ch in enumerate(value):
        if in_quote:
            if ch == in_quote:
                in_quote = None
            continue
        if ch in ('"', "'"):
            in_quote = ch
        elif ch == "#":
            return value[:i]
    return value


def load_settings(
    *,
    environ: Mapping[str, str] | None = None,
    env_file: str | Path | None = None,
) -> Settings:
    """Resolve all settings.

    Parameters let tests supply a fake environment and ``.env`` path;
    defaults read the real process environment and ``./.env``.
    In production mode the JWT secret (env or keyfile) must resolve, or
    loading fails fast (§12).
    """
    source = os.environ if environ is None else environ
    file_values = _read_env_file(Path(".env") if env_file is None else Path(env_file))

    def get(key: str, default: str) -> str:
        if key in source:
            return source[key]
        return file_values.get(key, default)

    def get_int(key: str, default: int) -> int:
        raw = get(key, str(default))
        try:
            return int(raw)
        except ValueError:
            raise ConfigError(f"{key} must be an integer, got {raw!r}") from None

    def get_float(key: str, default: float) -> float:
        raw = get(key, str(default))
        try:
            value = float(raw)
        except ValueError:
            raise ConfigError(f"{key} must be a number, got {raw!r}") from None
        if value < 0 or value != value or value == float("inf"):
            raise ConfigError(f"{key} must be a finite, non-negative number, got {raw!r}")
        return value

    env = get("SPECTER_ENV", _DEVELOPMENT)
    if env not in (_DEVELOPMENT, _PRODUCTION):
        raise ConfigError(
            f"SPECTER_ENV must be {_DEVELOPMENT!r} or {_PRODUCTION!r}, got {env!r}"
        )

    data_dir = Path(get("SPECTER_DATA_DIR", "./specter_data"))
    db_path = Path(get("SPECTER_DB_PATH", str(data_dir / "specter.db")))

    token_ttl_hours = get_int("SPECTER_TOKEN_TTL_HOURS", 8)
    if token_ttl_hours <= 0:
        raise ConfigError("SPECTER_TOKEN_TTL_HOURS must be a positive integer")

    chunk_size = get_int("SPECTER_CHUNK_SIZE", 4 * 1024 * 1024)
    scan_window = get_int("SPECTER_SCAN_WINDOW", 128 * 1024 * 1024)
    safety_cap = get_int("SPECTER_SAFETY_CAP", 50 * 1024 * 1024)
    alignment = get_int("SPECTER_ALIGNMENT", 512)
    disk_preflight_multiple = get_float("SPECTER_DISK_PREFLIGHT", 1.0)
    for name, value in (("SPECTER_CHUNK_SIZE", chunk_size),
                        ("SPECTER_SCAN_WINDOW", scan_window),
                        ("SPECTER_SAFETY_CAP", safety_cap)):
        if value < 1:
            raise ConfigError(f"{name} must be a positive integer, got {value}")
    if alignment < 0:
        raise ConfigError(f"SPECTER_ALIGNMENT must be >= 0 (0 disables), got {alignment}")

    raw_secret = get("SPECTER_JWT_SECRET", "").strip().strip('"').strip("'")
    jwt_secret = raw_secret if raw_secret.lower() not in _PLACEHOLDERS else None

    settings = Settings(
        env=env,
        data_dir=data_dir,
        db_path=db_path,
        token_ttl_hours=token_ttl_hours,
        jwt_secret=jwt_secret,
        chunk_size=chunk_size,
        scan_window=scan_window,
        safety_cap=safety_cap,
        alignment=alignment,
        disk_preflight_multiple=disk_preflight_multiple,
    )
    if env == _PRODUCTION:
        resolve_jwt_secret(settings)
    return settings


def resolve_jwt_secret(settings: Settings) -> str:
    """Return the JWT secret from the environment or the keyfile (P-12).

    Raises ConfigError when neither exists or the value is a placeholder.
    """
    if settings.jwt_secret is not None:
        return settings.jwt_secret
    keyfile = settings.data_dir / KEYFILE_NAME
    try:
        secret = keyfile.read_text(encoding="utf-8").strip()
    except FileNotFoundError as exc:
        raise ConfigError(
            "No JWT secret: set SPECTER_JWT_SECRET or run `specter init` "
            f"to create {keyfile}"
        ) from exc
    except UnicodeDecodeError as exc:
        # Legacy keyfiles (M0–M4 era) held 32 raw random bytes, unreadable as
        # text. Migrate in place: hex-encode, keep 0600.
        raw = keyfile.read_bytes()
        if len(raw) != 32:
            raise ConfigError(
                f"JWT keyfile {keyfile} is unreadable; re-run `specter init`"
            ) from exc
        secret = raw.hex()
        try:
            keyfile.write_text(secret, encoding="utf-8")
            keyfile.chmod(0o600)
        except OSError:
            pass  # read-only mount: the migrated value still works for this run
    if secret.lower() in _PLACEHOLDERS:
        raise ConfigError(f"JWT secret in {keyfile} is empty or a placeholder")
    return secret