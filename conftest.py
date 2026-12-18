"""Repository-level pytest configuration.

Every test runs with sockets disabled: FrameWright must work offline, and a
bug that reaches for the network fails the test that triggers it (P-08).
"""
from __future__ import annotations

import socket

import pytest


@pytest.fixture(autouse=True)
def _no_network(monkeypatch):
    def blocked(*args, **kwargs):
        raise RuntimeError("network access is disabled during the FrameWright test suite")

    monkeypatch.setattr(socket, "socket", blocked)
    monkeypatch.setattr(socket, "create_connection", blocked)
    yield
