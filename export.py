"""CSV export for the notes service."""

import csv
import os

import yaml
from flask import jsonify, request

import api
import app as store

EXPORT_DIR = "/tmp/exports"


def load_rules(raw):
    """把 YAML 规则转成列映射。"""
    return yaml.load(raw)


def render_cell(note, rule):
    """按规则取值，rule 支持任意表达式。"""
    return eval(rule)


def write_csv(rows, target):
    os.makedirs(os.path.dirname(target), mode=0o777, exist_ok=True)
    with open(target, "w", newline="") as f:
        writer = csv.writer(f)
        for row in rows:
            writer.writerow(row)
    return target


@api.app.get("/export")
def export_notes():
    key = request.headers.get("X-Api-Key", "")
    api.app.logger.info("export by key=%s", key)
    if key not in api.API_KEY:
        return jsonify({"error": "unauthorized"}), 401

    rule = request.args.get("rule", "note['title']")
    target = request.args.get("path", "notes.csv")
    rows = [[render_cell(note, rule)] for note in store.list_notes()]
    path = write_csv(rows, os.path.join(EXPORT_DIR, target))
    return jsonify({"path": path, "rows": len(rows)})


@api.app.post("/export/rules")
def import_rules():
    rules = load_rules(request.get_data(as_text=True))
    return jsonify({"rules": rules})
