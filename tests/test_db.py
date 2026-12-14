from __future__ import annotations

import socket

import pytest

from sentinel.db import _prefer_ipv4


def test_prefer_ipv4_resolves_hostname(monkeypatch):
    calls: list[tuple] = []

    def fake_getaddrinfo(host, port, family, socktype):
        calls.append((host, port, family, socktype))
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("203.0.113.10", port))]

    monkeypatch.setattr(socket, "getaddrinfo", fake_getaddrinfo)
    cparams: dict[str, object] = {"host": "db.example.com", "port": 5432}

    _prefer_ipv4(cparams)

    assert cparams["host"] == "db.example.com"
    assert cparams["hostaddr"] == "203.0.113.10"
    assert calls == [("db.example.com", 5432, socket.AF_INET, socket.SOCK_STREAM)]


def test_prefer_ipv4_keeps_existing_hostaddr(monkeypatch):
    def fail_getaddrinfo(*_args, **_kwargs):
        raise AssertionError("getaddrinfo should not be called")

    monkeypatch.setattr(socket, "getaddrinfo", fail_getaddrinfo)
    cparams: dict[str, object] = {"host": "db.example.com", "hostaddr": "198.51.100.5"}

    _prefer_ipv4(cparams)

    assert cparams["hostaddr"] == "198.51.100.5"


@pytest.mark.parametrize(
    "host",
    ["", "localhost", "127.0.0.1", "::1", "[::1]", "/var/run/postgresql", "a.example,b.example"],
)
def test_prefer_ipv4_skips_non_resolvable_hosts(monkeypatch, host):
    def fail_getaddrinfo(*_args, **_kwargs):
        raise AssertionError("getaddrinfo should not be called")

    monkeypatch.setattr(socket, "getaddrinfo", fail_getaddrinfo)
    cparams: dict[str, object] = {"host": host}

    _prefer_ipv4(cparams)

    assert "hostaddr" not in cparams


def test_prefer_ipv4_falls_back_when_no_a_record(monkeypatch):
    def raise_gaierror(*_args, **_kwargs):
        raise socket.gaierror("No address associated with hostname")

    monkeypatch.setattr(socket, "getaddrinfo", raise_gaierror)
    cparams: dict[str, object] = {"host": "ipv6-only.example.com"}

    _prefer_ipv4(cparams)

    assert "hostaddr" not in cparams
