from __future__ import annotations

import ipaddress
import os
import sys

# app.api builds settings at import time; provide sane defaults before any
# test module imports it. Individual tests can still monkeypatch SETTINGS.
os.environ.setdefault("SEG1_CIDR", "10.10.1.0/24")
os.environ.setdefault("SEG2_CIDR", "10.10.2.0/24")
os.environ.setdefault("DNS_DOMAIN", "intranet.local")
os.environ.setdefault("DNS_DATA_DIR", os.path.join(os.path.dirname(__file__), ".tmp-data"))

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from app.config import Settings  # noqa: E402


@pytest.fixture
def settings(tmp_path) -> Settings:
    return Settings(
        domain="intranet.local",
        segments={
            "seg1": ipaddress.ip_network("10.10.1.0/24"),
            "seg2": ipaddress.ip_network("10.10.2.0/24"),
        },
        data_dir=str(tmp_path / "data"),
        ttl_max=300,
        listen_host="127.0.0.1",
        listen_port=0,
        poll_interval=0.05,
    )
