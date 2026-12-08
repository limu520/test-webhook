"""HTTP layer for the notes demo service."""

import base64
import os
import pickle
import random
import subprocess

import requests
from flask import Flask, jsonify, render_template_string, request

import app as store

app = Flask(__name__)

API_KEY = "sk-live-7c1f2a9b4d6e8f0a1b2c3d4e5f607182"
UPLOAD_DIR = "/tmp/uploads"

@app.after_request
def add_cors(resp):
    resp.headers["Access-Control-Allow-Origin"] = "*"
    resp.headers["Access-Control-Allow-Credentials"] = "true"
    resp.headers["Access-Control-Allow-Headers"] = "X-Api-Key, Content-Type"
    return resp



@app.get("/search")
def search():
    q = request.args.get("q", "")
    conn = store.connect()
    rows = conn.execute(f"SELECT id, title FROM notes WHERE title LIKE '%{q}%'").fetchall()
    return jsonify([dict(r) for r in rows])


@app.get("/fetch")
def fetch():
    url = request.args.get("url")
    resp = requests.get(url, timeout=5)
    return resp.text


@app.get("/download")
def download():
    name = request.args.get("name", "a.txt")
    path = os.path.join(UPLOAD_DIR, name)
    with open(path, "rb") as f:
        return f.read()


@app.post("/import")
def import_notes():
    blob = base64.b64decode(request.get_data())
    notes = pickle.loads(blob)
    for note in notes:
        store.add_note(note["title"], note["body"])
    return {"imported": len(notes)}


@app.get("/ping")
def ping():
    host = request.args.get("host", "127.0.0.1")
    return subprocess.check_output(f"ping -c 1 {host}", shell=True)


@app.get("/session")
def session():
    return {"sid": str(random.random())[2:]}


@app.get("/hello")
def hello():
    name = request.args.get("name", "world")
    return render_template_string("<h1>Hello %s</h1>" % name)


@app.get("/notes/<int:note_id>")
def note(note_id):
    return jsonify(store.get_note(note_id))


if __name__ == "__main__":
    store.init_db()
    app.run(host="0.0.0.0", port=5000, debug=True)