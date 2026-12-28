"""Settings saved in the UI. They override the environment until cleared."""
import os
from pathlib import Path
from urllib.parse import urlsplit

from sqlalchemy.orm import Session

from app.bloodhound.client import check_transport
from app.findings.store import Setting, open_database
from app.log import event

KEYS = {"authelia_dir": "AUTHELIA_CONFIG_DIR", "bloodhound_url": "BLOODHOUND_URL",
        "bloodhound_public_url": "BLOODHOUND_PUBLIC_URL", "log_level": "LOG_LEVEL"}
PATHS = {"AUTHELIA_CONFIGURATION_PATH": "configuration.yml",
         "AUTHELIA_USERS_PATH": "users_database.yml"}
LEVELS = ["DEBUG", "INFO", "WARNING", "ERROR"]
_original: dict[str, str | None] = {}  # deployment values, before any override


def _deployed(env: str) -> str | None:
    return _original.setdefault(env, os.environ.get(env))


def _set(env: str, value: str | None) -> None:
    if value is None:
        os.environ.pop(env, None)
    else:
        os.environ[env] = value


def validate(key: str, value: str) -> str:
    value = value.strip()
    if len(value) > 200:
        raise ValueError("Value is longer than 200 characters")
    if key == "authelia_dir":
        root = Path(_deployed("AUTHELIA_CONFIG_DIR") or "lab/authelia/config").resolve()
        if not Path(value).resolve().is_relative_to(root):
            raise ValueError("Authelia folder must be inside the deployed Authelia folder")
    elif key == "log_level":
        value = value.upper()
        if value not in LEVELS:
            raise ValueError("Unknown log level")
    else:
        url = urlsplit(value)
        if (url.scheme not in ("http", "https") or not url.hostname or url.username
                or url.password or url.query or url.fragment or url.path not in ("", "/")):
            raise ValueError("Enter a URL such as https://bloodhound.example.com")
        if key == "bloodhound_url":
            try:
                check_transport(value)
            except RuntimeError:
                raise ValueError("A remote BloodHound must use https://") from None
    return value


def stored(session: Session) -> dict[str, str]:
    rows = {key: session.get(Setting, f"config:{key}") for key in KEYS}
    return {key: row.value if row else "" for key, row in rows.items()}


def save(session: Session, values: dict[str, str]) -> None:
    """All or nothing. An empty value returns to the deployment setting."""
    clean = {k: validate(k, v) if v.strip() else "" for k, v in values.items() if k in KEYS}
    for key, value in clean.items():
        row = session.get(Setting, f"config:{key}")
        if value:
            session.merge(Setting(key=f"config:{key}", value=value))
        elif row:
            session.delete(row)
    session.commit()


def apply(session: Session) -> None:
    for env in [*KEYS.values(), *PATHS]:
        _deployed(env)
    for key, value in stored(session).items():
        env = KEYS[key]
        if value:
            try:
                value = validate(key, value)
            except ValueError:
                event("setting_ignored", 30, setting=key)
                value = ""
        _set(env, value or _original[env])
        if key == "authelia_dir":
            for path_env, name in PATHS.items():
                _set(path_env, str(Path(value) / name) if value else _original[path_env])


def refresh() -> None:
    """For the worker and CLI: a database problem must not stop them."""
    try:
        with Session(open_database()) as s:
            apply(s)
    except Exception as exc:
        event("settings_refresh_failed", 30, error=type(exc).__name__)
