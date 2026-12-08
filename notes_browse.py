"""Authenticated, bounded pagination and search for notes.

Design notes (kept deliberately simple so a reviewer can verify it fast):

* every SQL statement is a fixed string with bound parameters, no
  interpolation of request data into the statement text;
* the page size is clamped and the cursor must be a plain decimal id;
* the API key is compared with hmac.compare_digest and auth fails
  closed when the server side key is missing;
* LIKE wildcards coming from the caller are escaped.
"""

import functools
import hmac
import os
import re

from flask import Blueprint, jsonify, request

import app as store

MAX_LIMIT = 100
DEFAULT_LIMIT = 20
MAX_QUERY_LEN = 64

CURSOR_RE = re.compile(r"^[0-9]{1,19}$")

bp = Blueprint("notes_browse", __name__)

_SQL_PAGE = (
    "SELECT id, title FROM notes"
    " WHERE id > ? AND title LIKE ? ESCAPE '\\'"
    " ORDER BY id LIMIT ?"
)

_SQL_COUNT = "SELECT COUNT(*) FROM notes WHERE title LIKE ? ESCAPE '\\'"


def require_api_key(view):
    """Reject requests that do not carry the expected X-Api-Key header."""

    @functools.wraps(view)
    def wrapper(*args, **kwargs):
        expected = os.environ.get("BROWSE_API_KEY", "")
        if not expected:
            return jsonify({"error": "server key not configured"}), 503
        provided = request.headers.get("X-Api-Key", "")
        if not hmac.compare_digest(provided.encode("utf-8"), expected.encode("utf-8")):
            return jsonify({"error": "unauthorized"}), 401
        return view(*args, **kwargs)

    return wrapper


def parse_limit(raw):
    """Return a page size inside [1, MAX_LIMIT]."""

    if raw is None or raw == "":
        return DEFAULT_LIMIT
    try:
        value = int(raw, 10)
    except (TypeError, ValueError):
        return DEFAULT_LIMIT
    if value < 1:
        return 1
    if value > MAX_LIMIT:
        return MAX_LIMIT
    return value


def parse_after(raw):
    """Return the exclusive cursor; anything unparsable means 'from the top'."""

    if raw is None:
        return 0
    raw = raw.strip()
    if not CURSOR_RE.match(raw):
        return 0
    return int(raw, 10)


def normalize_query(raw):
    """Trim and length-cap the search term."""

    if not raw:
        return ""
    return raw.strip()[:MAX_QUERY_LEN]


def escape_like(raw):
    """Escape LIKE metacharacters so a term matches literally."""

    escaped = raw.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    return "%" + escaped + "%"


@bp.get("/notes/browse")
@require_api_key
def browse():
    limit = parse_limit(request.args.get("limit"))
    after = parse_after(request.args.get("after"))
    pattern = escape_like(normalize_query(request.args.get("q")))

    with store.connect() as conn:
        rows = conn.execute(_SQL_PAGE, (after, pattern, limit + 1)).fetchall()

    items = [dict(row) for row in rows[:limit]]
    has_more = len(rows) > limit
    next_cursor = items[-1]["id"] if has_more and items else None
    return jsonify({"items": items, "next": next_cursor, "limit": limit})


@bp.get("/notes/browse/count")
@require_api_key
def count():
    pattern = escape_like(normalize_query(request.args.get("q")))
    with store.connect() as conn:
        total = conn.execute(_SQL_COUNT, (pattern,)).fetchone()[0]
    return jsonify({"total": total})


def register(app):
    app.register_blueprint(bp)
