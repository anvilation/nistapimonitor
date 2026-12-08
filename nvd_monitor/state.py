"""Remember when we last ran and which CVEs were already alerted.

State is a small JSON document kept in a local file, or in Azure Blob Storage when
running serverless (where the local disk does not survive between runs).
"""
from __future__ import annotations

import json
import os
from datetime import datetime, timedelta, timezone
from pathlib import Path


class FileStore:
    def __init__(self, path: Path):
        self.path = Path(path)

    def read(self) -> str | None:
        return self.path.read_text(encoding="utf-8") if self.path.exists() else None

    def write(self, text: str) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(self.path.suffix + ".tmp")
        tmp.write_text(text, encoding="utf-8")
        os.replace(tmp, self.path)


class BlobStore:
    def __init__(self, connection_string: str, container: str, name: str):
        from azure.storage.blob import BlobServiceClient  # only needed for this backend

        service = BlobServiceClient.from_connection_string(connection_string)
        self.container = service.get_container_client(container)
        self.blob = self.container.get_blob_client(name)

    def read(self) -> str | None:
        from azure.core.exceptions import ResourceNotFoundError

        try:
            return self.blob.download_blob().readall().decode("utf-8")
        except ResourceNotFoundError:
            return None

    def write(self, text: str) -> None:
        from azure.core.exceptions import ResourceExistsError

        try:
            self.container.create_container()
        except ResourceExistsError:
            pass
        self.blob.upload_blob(text.encode("utf-8"), overwrite=True)


class State:
    def __init__(self, store):
        self.store = FileStore(store) if isinstance(store, (str, Path)) else store
        self.last_run: datetime | None = None
        self.alerted: dict[str, str] = {}
        text = self.store.read()
        if text:
            data = json.loads(text)
            if data.get("last_run"):
                self.last_run = datetime.fromisoformat(data["last_run"])
            self.alerted = data.get("alerted", {})

    def mark_alerted(self, cve_ids, when: datetime) -> None:
        for cve_id in cve_ids:
            self.alerted[cve_id] = when.isoformat()

    def prune(self, now: datetime, keep_days: int) -> None:
        cutoff = now - timedelta(days=keep_days)
        self.alerted = {k: v for k, v in self.alerted.items()
                        if datetime.fromisoformat(v) >= cutoff}

    def save(self) -> None:
        self.store.write(json.dumps({
            "last_run": self.last_run.astimezone(timezone.utc).isoformat() if self.last_run else None,
            "alerted": self.alerted,
        }, indent=2))
