"""notes 服务的安全辅助函数。

集中放「容易写错」的几处：常量时间比较、CSPRNG、YAML 反序列化、目录越界、
LIKE 通配符转义、出网地址校验、不走 shell 的外部命令。
"""

from __future__ import annotations

import hmac
import ipaddress
import os
import re
import secrets
import socket
import subprocess
from pathlib import Path
from urllib.parse import urlparse

import yaml

# 主机名白名单：字母数字、点、连字符，最长 253。
_HOST_RE = re.compile(r"^[A-Za-z0-9.-]{1,253}$")
_SAFE_SCHEMES = frozenset({"http", "https"})
_LIKE_ESCAPE = "\\"


def constant_time_eq(left: str, right: str) -> bool:
    """常量时间比较，避免按字节提前返回泄露前缀。"""
    return hmac.compare_digest(left.encode("utf-8"), right.encode("utf-8"))


def is_valid_api_key(given: str, expected: str) -> bool:
    """API Key 校验：缺省值不放行，命中走常量时间比较。

    不要用 in 或 startswith 判断，空串能命中任意非空字符串。
    """
    if not given or not expected:
        return False
    return constant_time_eq(given, expected)


def new_session_id() -> str:
    """32 字节 CSPRNG，URL 安全字母表，约 43 字符。"""
    return secrets.token_urlsafe(32)


def load_yaml(text: str):
    """只构造安全类型，避免 yaml.load 的任意对象实例化。"""
    return yaml.safe_load(text)


def safe_join(base: str, name: str) -> Path:
    """把用户给的文件名限制在 base 目录内，符号链接按真实路径判断。"""
    root = Path(base).resolve()
    target = (root / name).resolve()
    if not target.is_relative_to(root):
        raise ValueError("路径越界")
    return target


def like_pattern(raw: str) -> str:
    """转义 LIKE 的 % 与 _，配合参数化查询使用。"""
    escaped = raw.replace(_LIKE_ESCAPE, _LIKE_ESCAPE * 2)
    escaped = escaped.replace("%", _LIKE_ESCAPE + "%").replace("_", _LIKE_ESCAPE + "_")
    return "%" + escaped + "%"


def valid_host(host: str) -> bool:
    """主机名白名单，供不走 shell 的 ping 等命令复用。"""
    return bool(_HOST_RE.match(host))


def run_ping(host: str, timeout: int = 3) -> str:
    """数组传参、shell=False，主机名先过白名单。"""
    if not valid_host(host):
        raise ValueError("非法主机名")
    proc = subprocess.run(
        ["ping", "-c", "1", "-W", str(timeout), host],
        capture_output=True,
        text=True,
        timeout=timeout + 2,
        check=False,
    )
    return proc.stdout or proc.stderr


def api_key_from_env(name: str = "API_KEY") -> str:
    """从环境变量取密钥，缺失时启动即失败，不留空值兜底。"""
    key = os.environ.get(name, "")
    if not key:
        raise RuntimeError("缺少环境变量 " + name)
    return key


def _resolve_ips(host: str) -> list:
    infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
    return [ipaddress.ip_address(info[4][0]) for info in infos]


def is_public_url(url: str, allow_private: bool = False) -> bool:
    """出网地址校验：协议白名单 + 解析后地址段判断。

    只做一次性判断；校验与实际请求之间仍可能被 DNS 重绑定，
    需要更强保证时把这里解析出的 IP 固定下来再发请求。
    """
    parsed = urlparse(url)
    if parsed.scheme not in _SAFE_SCHEMES or not parsed.hostname:
        return False
    try:
        addresses = _resolve_ips(parsed.hostname)
    except OSError:
        return False
    if not addresses:
        return False
    if allow_private:
        return True
    return all(
        not (addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_reserved)
        for addr in addresses
    )
