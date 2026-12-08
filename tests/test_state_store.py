from datetime import datetime, timezone

import pytest

from nvd_monitor.config import ConfigError, load_config
from nvd_monitor.state import BlobStore, FileStore, State


class MemoryStore:
    def __init__(self):
        self.text = None

    def read(self):
        return self.text

    def write(self, text):
        self.text = text


def test_state_with_custom_store():
    store = MemoryStore()
    now = datetime(2026, 12, 8, tzinfo=timezone.utc)
    s = State(store)
    assert s.last_run is None
    s.last_run = now
    s.mark_alerted(["CVE-1"], now)
    s.save()
    again = State(store)
    assert again.last_run == now and "CVE-1" in again.alerted


@pytest.fixture
def config_file(tmp_path):
    p = tmp_path / "config.yaml"
    p.write_text("rules:\n  - name: r\n    kev_only: true\n", encoding="utf-8")
    return p


def test_default_is_file_store(config_file, monkeypatch):
    monkeypatch.delenv("STATE_BLOB_CONTAINER", raising=False)
    store = load_config(config_file).open_state_store()
    assert isinstance(store, FileStore) and store.path == config_file.parent / "state.json"


def test_blob_store_selected_and_uses_webjobs_storage(config_file, monkeypatch):
    monkeypatch.setenv("STATE_BLOB_CONTAINER", "nvd-monitor")
    monkeypatch.delenv("STATE_BLOB_CONNECTION", raising=False)
    monkeypatch.setenv("AzureWebJobsStorage", "UseDevelopmentStorage=true")
    store = load_config(config_file).open_state_store()
    assert isinstance(store, BlobStore)
    assert store.blob.container_name == "nvd-monitor" and store.blob.blob_name == "state.json"


def test_blob_store_needs_connection(config_file, monkeypatch):
    monkeypatch.setenv("STATE_BLOB_CONTAINER", "nvd-monitor")
    monkeypatch.delenv("STATE_BLOB_CONNECTION", raising=False)
    monkeypatch.delenv("AzureWebJobsStorage", raising=False)
    with pytest.raises(ConfigError):
        load_config(config_file).open_state_store()
