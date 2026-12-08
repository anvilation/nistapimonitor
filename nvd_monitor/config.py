"""Load config.yaml plus secrets from the environment."""
from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

import yaml

from .matching import Rule


class ConfigError(ValueError):
    pass


@dataclass
class Config:
    rules: list[Rule]
    state_file: Path
    date_field: str = "lastMod"
    initial_lookback_hours: int = 24
    overlap_minutes: int = 15
    dedupe_days: int = 365
    max_per_message: int = 10
    nvd_api_key: str | None = None
    teams_webhook_url: str | None = None
    # Set STATE_BLOB_CONTAINER to keep state in Azure Blob Storage instead of state_file.
    state_blob_container: str | None = None
    state_blob_connection: str | None = None

    def open_state_store(self):
        from .state import BlobStore, FileStore

        if not self.state_blob_container:
            return FileStore(self.state_file)
        if not self.state_blob_connection:
            raise ConfigError("STATE_BLOB_CONTAINER is set but neither STATE_BLOB_CONNECTION "
                              "nor AzureWebJobsStorage holds a storage connection string")
        return BlobStore(self.state_blob_connection, self.state_blob_container,
                         self.state_file.name)


def load_config(path: str | Path) -> Config:
    path = Path(path)
    if not path.exists():
        raise ConfigError(f"config file not found: {path} (copy config.example.yaml)")
    raw = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    nvd = raw.get("nvd") or {}
    teams = raw.get("teams") or {}

    rules = []
    for i, r in enumerate(raw.get("rules") or []):
        try:
            rules.append(Rule(**r))
        except (TypeError, ValueError) as exc:
            raise ConfigError(f"rules[{i}]: {exc}") from exc
    if not rules:
        raise ConfigError("config defines no rules")

    date_field = nvd.get("date_field", "lastMod")
    if date_field not in ("lastMod", "pub"):
        raise ConfigError("nvd.date_field must be 'lastMod' or 'pub'")

    state_file = Path(raw.get("state_file", "state.json"))
    if not state_file.is_absolute():
        state_file = path.parent / state_file

    return Config(
        rules=rules,
        state_file=state_file,
        date_field=date_field,
        initial_lookback_hours=int(nvd.get("initial_lookback_hours", 24)),
        overlap_minutes=int(nvd.get("overlap_minutes", 15)),
        dedupe_days=int(raw.get("dedupe_days", 365)),
        max_per_message=int(teams.get("max_per_message", 10)),
        nvd_api_key=os.environ.get("NVD_API_KEY") or None,
        teams_webhook_url=os.environ.get("TEAMS_WEBHOOK_URL") or None,
        state_blob_container=os.environ.get("STATE_BLOB_CONTAINER") or None,
        state_blob_connection=(os.environ.get("STATE_BLOB_CONNECTION")
                               or os.environ.get("AzureWebJobsStorage") or None),
    )
