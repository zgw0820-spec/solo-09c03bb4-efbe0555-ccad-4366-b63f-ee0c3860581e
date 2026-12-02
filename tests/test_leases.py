from __future__ import annotations

import ipaddress

import pytest

from app.config import ConfigError
from app.leases import LeaseFileError, parse_lease_file


def test_parses_valid_file_with_four_and_five_fields(settings):
    content = (
        "1767225600 00:1b:3b:aa:01:01 10.10.1.21 bench-1 *\n"
        "1767225601 00:1b:3b:aa:01:02 10.10.1.22 bench-2 01:02:03:04\n"
        "\n"
        "# a comment line\n"
    )
    leases = parse_lease_file(content, settings, "seg1")
    assert len(leases) == 2
    assert leases[0].hostname == "bench-1"
    assert leases[0].client_id is None
    assert leases[1].client_id == "01:02:03:04"
    assert leases[0].ip == ipaddress.ip_address("10.10.1.21")


def test_wildcard_hostname_becomes_none(settings):
    leases = parse_lease_file(
        "1767225600 00:1b:3b:aa:01:01 10.10.1.21 * *\n", settings, "seg1"
    )
    assert leases[0].hostname is None
    assert leases[0].has_name is False


def test_static_lease_expiry_zero_is_allowed_and_never_active_false(settings):
    leases = parse_lease_file(
        "0 00:1b:3b:aa:01:01 10.10.1.10 fixed-host *\n", settings, "seg1"
    )
    assert leases[0].expiry == 0
    assert leases[0].is_active(now=4_000_000_000.0) is True
    assert leases[0].remaining(now=123.0) is None


def test_rejects_wrong_segment_address(settings):
    with pytest.raises(LeaseFileError, match="does not belong"):
        parse_lease_file(
            "1767225600 00:1b:3b:aa:01:01 10.10.2.99 rogue *\n", settings, "seg1"
        )


def test_rejects_ipv6_address(settings):
    with pytest.raises(LeaseFileError, match="only IPv4"):
        parse_lease_file(
            "1767225600 00:1b:3b:aa:01:01 fe80::1 host *\n", settings, "seg1"
        )


@pytest.mark.parametrize(
    "line",
    [
        "garbage line",
        "1767225600 00:1b:3b:aa:01:01 10.10.1.21",  # too few fields
        "notanint 00:1b:3b:aa:01:01 10.10.1.21 host *",
        "-5 00:1b:3b:aa:01:01 10.10.1.21 host *",
        "1767225600 zz:1b:3b:aa:01:01 10.10.1.21 host *",
        "1767225600 00:1b:3b:aa:01:01 10.10.1.21 bad_host! *",
        "1767225600 00:1b:3b:aa:01:01 999.1.1.21 host *",
    ],
)
def test_rejects_malformed_lines(settings, line):
    with pytest.raises(LeaseFileError):
        parse_lease_file(line + "\n", settings, "seg1")


def test_duplicate_ip_within_file_rejected(settings):
    content = (
        "1767225600 00:1b:3b:aa:01:01 10.10.1.21 host-a *\n"
        "1767225601 00:1b:3b:aa:01:02 10.10.1.21 host-b *\n"
    )
    with pytest.raises(LeaseFileError, match="duplicate"):
        parse_lease_file(content, settings, "seg1")


def test_unknown_segment_raises_config_error(settings):
    with pytest.raises(ConfigError):
        parse_lease_file("", settings, "seg9")


def test_error_mentions_line_number(settings):
    content = (
        "1767225600 00:1b:3b:aa:01:01 10.10.1.21 host-a *\n"
        "broken\n"
    )
    with pytest.raises(LeaseFileError) as exc:
        parse_lease_file(content, settings, "seg1")
    assert exc.value.line_no == 2


def test_crlf_and_cr_line_endings_accepted(settings):
    content = "1767225600 00:1b:3b:aa:01:01 10.10.1.21 host-a *\r\n"
    leases = parse_lease_file(content, settings, "seg1")
    assert len(leases) == 1
