from __future__ import annotations

import pytest

from app.config import ConfigError, load_settings


def base_env(**overrides) -> dict[str, str]:
    env = {
        "SEG1_CIDR": "10.10.1.0/24",
        "SEG2_CIDR": "10.10.2.0/24",
        "DNS_DOMAIN": "intranet.local",
    }
    env.update(overrides)
    return env


def test_loads_valid_settings():
    settings = load_settings(base_env())
    assert settings.domain == "intranet.local"
    assert str(settings.segments["seg1"]) == "10.10.1.0/24"
    assert settings.ttl_max == 300


def test_missing_segment_cidr_rejected():
    env = base_env()
    del env["SEG2_CIDR"]
    with pytest.raises(ConfigError, match="SEG2_CIDR"):
        load_settings(env)


def test_overlapping_segments_rejected():
    with pytest.raises(ConfigError, match="overlap"):
        load_settings(base_env(SEG1_CIDR="10.10.1.0/24", SEG2_CIDR="10.10.1.128/25"))


def test_invalid_cidr_rejected():
    with pytest.raises(ConfigError):
        load_settings(base_env(SEG1_CIDR="not-a-network"))


def test_ipv6_segment_rejected():
    with pytest.raises(ConfigError, match="IPv4"):
        load_settings(base_env(SEG1_CIDR="fd00::/64"))


def test_domain_normalization_and_validation():
    assert load_settings(base_env(DNS_DOMAIN=" Lan.Example. ")).domain == "lan.example"
    with pytest.raises(ConfigError):
        load_settings(base_env(DNS_DOMAIN="bad domain"))
    with pytest.raises(ConfigError):
        load_settings(base_env(DNS_DOMAIN="bad..domain"))


def test_bad_ttl_and_poll_rejected():
    with pytest.raises(ConfigError):
        load_settings(base_env(DNS_TTL_MAX="0"))
    with pytest.raises(ConfigError):
        load_settings(base_env(DNS_POLL_INTERVAL="0"))
