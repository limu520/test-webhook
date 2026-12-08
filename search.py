"""笔记全文检索与导入导出（静态可审：全部走白名单与参数化）。"""

import hmac
import ipaddress
import json
import os
import secrets
import socket
import subprocess
from pathlib import Path
from urllib.parse import urlparse

import urllib3
from flask import jsonify, request

import api
import app as store

EXPORT_DIR = "/tmp/exports"
ALLOWED_FIELDS = {"title", "body"}
TIMEOUT = urllib3.Timeout(connect=3.0, read=5.0)
POOL = urllib3.PoolManager(timeout=TIMEOUT, cert_reqs="CERT_REQUIRED")


def admin_key() -> str:
    """密钥只从环境变量读，缺失时启动即失败，不留硬编码兜底。"""
    key = os.environ.get("NOTES_ADMIN_KEY", "")
    if not key:
        raise RuntimeError("缺少环境变量 NOTES_ADMIN_KEY")
    return key


def key_matches(given: str) -> bool:
    """空值不放行，命中走常量时间比较。"""
    expected = admin_key()
    if not given or not expected:
        return False
    return hmac.compare_digest(given.encode("utf-8"), expected.encode("utf-8"))


def safe_join(base: str, name: str) -> Path:
    """把用户给的文件名限制在 base 目录内，符号链接按真实路径判断。"""
    root = Path(base).resolve()
    target = (root / name).resolve()
    if not target.is_relative_to(root):
        raise ValueError("路径越界")
    return target


def _resolve_public(host: str) -> str:
    """解析并校验地址段，返回一个可直连的 IP（解析结果被固定下来）。"""
    infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
    addresses = [ipaddress.ip_address(info[4][0]) for info in infos]
    if not addresses:
        raise ValueError("解析失败")
    for addr in addresses:
        if addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_reserved:
            raise ValueError("指向内网地址")
    return addresses[0].compressed


def fetch_pinned(url: str) -> str:
    """按校验过的 IP 直连，Host 头保留域名，DNS 重绑定窗口关掉。"""
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError("只支持 http/https")
    ip = _resolve_public(parsed.hostname)
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    if parsed.scheme == "https":
        pool = urllib3.HTTPSConnectionPool(
            ip, port=port, timeout=TIMEOUT,
            server_hostname=parsed.hostname, assert_hostname=parsed.hostname,
            cert_reqs="CERT_REQUIRED",
        )
    else:
        pool = urllib3.HTTPConnectionPool(ip, port=port, timeout=TIMEOUT)
    resp = pool.request("GET", parsed.path or "/", headers={"Host": parsed.netloc}, redirect=False)
    return resp.data.decode("utf-8", "replace")


@api.app.get("/notes/search")
def search_notes():
    q = request.args.get("q", "")
    pattern = "%" + q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
    conn = store.connect()
    rows = conn.execute(
        "SELECT id, title, body FROM notes WHERE body LIKE ? ESCAPE '\\'", (pattern,)
    ).fetchall()
    return jsonify([dict(r) for r in rows])


@api.app.get("/notes/fetch")
def fetch_note():
    url = request.args.get("url", "")
    try:
        return fetch_pinned(url)
    except (ValueError, OSError) as exc:
        return jsonify({"error": str(exc)}), 400


@api.app.get("/notes/raw")
def raw_note():
    try:
        path = safe_join(EXPORT_DIR, request.args.get("name", "a.txt"))
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    with open(path, "rb") as handle:
        return handle.read()


@api.app.post("/notes/import")
def import_notes():
    """改用 JSON 导入，避免 pickle 反序列化执行代码。"""
    try:
        items = json.loads(request.get_data() or b"[]")
    except json.JSONDecodeError as exc:
        return jsonify({"error": "JSON 解析失败: " + exc.msg}), 400
    if not isinstance(items, list):
        return jsonify({"error": "顶层必须是数组"}), 400
    imported = 0
    for item in items:
        if not isinstance(item, dict):
            continue
        title, body = item.get("title"), item.get("body")
        if not isinstance(title, str) or not isinstance(body, str):
            continue
        store.add_note(title, body)
        imported += 1
    return {"imported": imported}


@api.app.get("/notes/resolve")
def resolve_note():
    """数组传参、shell=False，主机名先过白名单。"""
    host = request.args.get("host", "127.0.0.1")
    if not host or len(host) > 253 or not all(
        part and part.replace("-", "").isalnum() for part in host.rstrip(".").split(".")
    ):
        return jsonify({"error": "非法主机名"}), 400
    proc = subprocess.run(
        ["getent", "hosts", host], capture_output=True, text=True, timeout=5, check=False
    )
    return proc.stdout or proc.stderr


@api.app.get("/notes/token")
def note_token():
    """CSPRNG 会话令牌，32 字节。"""
    return {"token": secrets.token_urlsafe(32)}


@api.app.get("/notes/rule")
def note_rule():
    """字段白名单，不再 eval 任意表达式。"""
    field = request.args.get("field", "title")
    if field not in ALLOWED_FIELDS:
        return jsonify({"error": "field 只能是 title 或 body"}), 400
    note_id = request.args.get("id", "")
    if not note_id.isdigit():
        return jsonify({"error": "id 必须是数字"}), 400
    with store.connect() as conn:
        row = conn.execute(
            "SELECT id, title, body FROM notes WHERE id = ?", (int(note_id),)
        ).fetchone()
    if row is None:
        return jsonify({"error": "笔记不存在"}), 404
    return {"id": row["id"], "field": field, "value": row[field]}


@api.app.get("/notes/export")
def export_notes():
    if not key_matches(request.headers.get("X-Admin-Key", "")):
        return jsonify({"error": "unauthorized"}), 401
    try:
        target = safe_join(EXPORT_DIR, request.args.get("to", "notes.txt"))
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    target.parent.mkdir(parents=True, exist_ok=True)
    with open(target, "w") as handle:
        for note in store.list_notes():
            handle.write(note["title"] + "\n")
    return {"path": str(target)}
