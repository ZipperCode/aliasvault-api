from pathlib import Path

from vault_cli.store import SessionStore


def test_session_store_round_trip(tmp_path: Path) -> None:
    store = SessionStore(tmp_path / "session.json")

    payload = {
        "base_url": "https://example.com",
        "username": "user@example.com",
        "password": "secret",
        "access_token": "access",
        "refresh_token": "refresh",
    }

    store.save(payload)

    loaded = store.load()

    assert loaded == payload


def test_session_store_returns_empty_dict_when_missing(tmp_path: Path) -> None:
    store = SessionStore(tmp_path / "missing.json")

    assert store.load() == {}
