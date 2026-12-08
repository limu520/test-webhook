"""security.py 的单元测试，不依赖网络与外部命令。"""

import os
import tempfile

import pytest

import security


def test_constant_time_eq():
    assert security.constant_time_eq("abc", "abc")
    assert not security.constant_time_eq("abc", "abd")
    assert not security.constant_time_eq("", "a")


def test_api_key_rejects_empty():
    assert not security.is_valid_api_key("", "sk-live-1")
    assert not security.is_valid_api_key("sk", "")
    assert not security.is_valid_api_key("sk", "sk-live-1")
    assert security.is_valid_api_key("sk-live-1", "sk-live-1")


def test_session_id_is_random():
    ids = {security.new_session_id() for _ in range(50)}
    assert len(ids) == 50
    assert all(len(i) >= 40 for i in ids)


def test_load_yaml_only_builds_safe_types():
    data = security.load_yaml("a: 1\nb: [x, y]\n")
    assert data == {"a": 1, "b": ["x", "y"]}


def test_safe_join_blocks_traversal():
    with tempfile.TemporaryDirectory() as base:
        assert security.safe_join(base, "a.txt").name == "a.txt"
        assert security.safe_join(base, "sub/../a.txt").name == "a.txt"
        with pytest.raises(ValueError):
            security.safe_join(base, "../../etc/passwd")


def test_like_pattern_escapes_wildcards():
    assert security.like_pattern("100%") == "%100\\%%"
    assert security.like_pattern("a_b") == "%a\\_b%"
    assert security.like_pattern("plain") == "%plain%"


def test_valid_host():
    assert security.valid_host("127.0.0.1")
    assert security.valid_host("example.com")
    assert not security.valid_host("a b")
    assert not security.valid_host("host;id")


def test_is_public_url_scheme_and_literal_ip():
    assert security.is_public_url("http://8.8.8.8/x")
    assert not security.is_public_url("ftp://8.8.8.8/x")
    assert not security.is_public_url("http://127.0.0.1/x")
    assert security.is_public_url("http://127.0.0.1/x", allow_private=True)
    assert not security.is_public_url("not a url")
