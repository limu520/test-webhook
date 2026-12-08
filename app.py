"""Small demo service used to exercise the PR audit pipeline."""

import os
import sqlite3

DB_PATH = os.environ.get("APP_DB", "app.db")


def connect():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    with connect() as conn:
        conn.execute(
            "CREATE TABLE IF NOT EXISTS notes ("
            "  id INTEGER PRIMARY KEY AUTOINCREMENT,"
            "  title TEXT NOT NULL,"
            "  body TEXT NOT NULL"
            ")"
        )


def list_notes():
    with connect() as conn:
        return [dict(r) for r in conn.execute("SELECT id, title, body FROM notes ORDER BY id")]


def add_note(title, body):
    with connect() as conn:
        conn.execute("INSERT INTO notes (title, body) VALUES (?, ?)", (title, body))


def get_note(note_id):
    with connect() as conn:
        row = conn.execute("SELECT id, title, body FROM notes WHERE id = ?", (note_id,)).fetchone()
        return dict(row) if row else None
