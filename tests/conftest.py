from __future__ import annotations

import pytest


@pytest.fixture(autouse=True)
def _isolate_storage_env(monkeypatch: pytest.MonkeyPatch) -> None:
    """Prevent shared host or CI storage/key overrides from leaking across tests."""
    monkeypatch.delenv("ADB_DEBLOAT_WIZARD_DATA_DIR", raising=False)
    monkeypatch.delenv("ADB_DEBLOAT_WIZARD_KEY_PATH", raising=False)
