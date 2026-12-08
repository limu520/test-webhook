import pytest
from flask import Flask

import app as store
import notes_browse
from notes_browse import (
    DEFAULT_LIMIT,
    MAX_LIMIT,
    escape_like,
    normalize_query,
    parse_after,
    parse_limit,
)

HEADERS = {"X-Api-Key": "s3cret-key"}


@pytest.fixture()
def client(tmp_path, monkeypatch):
    monkeypatch.setenv("BROWSE_API_KEY", "s3cret-key")
    monkeypatch.setattr(store, "DB_PATH", str(tmp_path / "test.db"))
    store.init_db()
    flask_app = Flask(__name__)
    notes_browse.register(flask_app)
    return flask_app.test_client()


def seed(*titles):
    with store.connect() as conn:
        for title in titles:
            conn.execute("INSERT INTO notes (title, body) VALUES (?, ?)", (title, "body"))


def test_parse_limit_defaults_and_clamps():
    assert parse_limit(None) == DEFAULT_LIMIT
    assert parse_limit("") == DEFAULT_LIMIT
    assert parse_limit("abc") == DEFAULT_LIMIT
    assert parse_limit("0") == 1
    assert parse_limit("-5") == 1
    assert parse_limit("7") == 7
    assert parse_limit(str(MAX_LIMIT + 50)) == MAX_LIMIT


def test_parse_after_only_accepts_decimal_ids():
    assert parse_after(None) == 0
    assert parse_after(" 42 ") == 42
    assert parse_after("4a2") == 0
    assert parse_after("1 OR 1=1") == 0
    assert parse_after("9" * 19) == int("9" * 19)


def test_normalize_query_trims_and_caps():
    assert normalize_query(None) == ""
    assert normalize_query("  hi  ") == "hi"
    assert len(normalize_query("x" * 500)) == notes_browse.MAX_QUERY_LEN


def test_escape_like_neutralises_wildcards():
    assert escape_like("100%") == "%100\\%%"
    assert escape_like("a_b") == "%a\\_b%"
    assert escape_like("c\\d") == "%c\\\\d%"


def test_browse_requires_key(client):
    assert client.get("/notes/browse").status_code == 401
    assert client.get("/notes/browse", headers={"X-Api-Key": "nope"}).status_code == 401


def test_browse_fails_closed_without_server_key(client, monkeypatch):
    monkeypatch.delenv("BROWSE_API_KEY")
    assert client.get("/notes/browse", headers=HEADERS).status_code == 503


def test_browse_pages_forward(client):
    seed("alpha", "beta", "gamma")

    first = client.get("/notes/browse?limit=2", headers=HEADERS).get_json()
    assert [item["title"] for item in first["items"]] == ["alpha", "beta"]
    assert first["next"] == 2

    second = client.get(
        "/notes/browse?limit=2&after=%d" % first["next"], headers=HEADERS
    ).get_json()
    assert [item["title"] for item in second["items"]] == ["gamma"]
    assert second["next"] is None


def test_browse_matches_literal_percent(client):
    seed("100% done", "100 done")
    payload = client.get("/notes/browse?q=100%25", headers=HEADERS).get_json()
    assert [item["title"] for item in payload["items"]] == ["100% done"]


def test_count_uses_same_filter(client):
    seed("alpha", "beta")
    assert client.get("/notes/browse/count", headers=HEADERS).get_json() == {"total": 2}
    assert (
        client.get("/notes/browse/count?q=al", headers=HEADERS).get_json()["total"] == 1
    )
