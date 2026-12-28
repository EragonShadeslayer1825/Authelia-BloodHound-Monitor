"""Optional YAML config (CONFIG_FILE). Environment variables always win."""
import os
from pathlib import Path

import yaml

from app.log import event

KEYS = {
    ("app", "base_url"): "APP_BASE_URL",
    ("app", "log_level"): "LOG_LEVEL",
    ("authelia", "mode"): "AUTHELIA_MODE",
    ("authelia", "instance_id"): "AUTHELIA_INSTANCE_ID",
    ("authelia", "base_url"): "AUTHELIA_BASE_URL",
    ("authelia", "configuration_path"): "AUTHELIA_CONFIGURATION_PATH",
    ("authelia", "users_database_path"): "AUTHELIA_USERS_PATH",
    ("authelia", "sensitive_apps"): "SENSITIVE_APPS",
    ("bloodhound", "base_url"): "BLOODHOUND_URL",
    ("bloodhound", "public_url"): "BLOODHOUND_PUBLIC_URL",
    ("bloodhound", "query_timeout_seconds"): "BLOODHOUND_TIMEOUT",
    ("bloodhound", "replace_on_upload"): "BLOODHOUND_REPLACE",
    ("scheduler", "ingestion_interval_minutes"): "SYNC_INTERVAL_MINUTES",
    ("scheduler", "query_interval_minutes"): "QUERY_INTERVAL_MINUTES",
}
# "*_env" keys name the variable that holds a secret
SECRET_KEYS = {("bloodhound", "token_id_env"): "BLOODHOUND_TOKEN_ID",
               ("bloodhound", "token_key_env"): "BLOODHOUND_TOKEN_KEY",
               ("slack", "webhook_url_env"): "SLACK_WEBHOOK_URL"}


def load_config(path: str | Path | None = None) -> None:
    path = path or os.environ.get("CONFIG_FILE")
    if not path:
        return
    data = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}
    for (section, key), env in KEYS.items():
        value = (data.get(section) or {}).get(key)
        if value is None:
            continue
        if isinstance(value, list):
            value = ",".join(map(str, value))
        os.environ.setdefault(env, str(value))
    for (section, key), env in SECRET_KEYS.items():
        source = (data.get(section) or {}).get(key)
        if source and os.environ.get(source):
            os.environ.setdefault(env, os.environ[source])
    event("config_load", file=Path(path).name)
