"""
Unit tests for the RFC 6811 classifier in rov_validate.py.

These call validate() directly with hand-built ROAs, so they don't depend on
the generated CSV files. Run from the project folder with:  python -m pytest
"""

import ipaddress
import sys
from pathlib import Path

import pytest

# Let the tests import rov_validate.py from the project folder one level up.
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from rov_validate import validate  # noqa: E402


def roa(prefix, max_length, origin_as):
    return (ipaddress.ip_network(prefix), max_length, origin_as)


def check(roas, prefix, origin_as):
    return validate(ipaddress.ip_network(prefix), origin_as, roas)


ROA_22 = roa("203.0.112.0/22", 22, 64500)
ROA_DOC = roa("198.51.100.0/24", 24, 64501)


def test_exact_match_is_valid():
    state, reasons = check([ROA_22], "203.0.112.0/22", 64500)
    assert state == "Valid"
    assert reasons == []


def test_more_specific_beyond_max_length_is_invalid():
    state, reasons = check([ROA_22], "203.0.113.0/24", 64500)
    assert state == "Invalid"
    assert reasons == [
        "covered by 203.0.112.0/22 but length 24 exceeds max length 22"
    ]


def test_wrong_origin_as_is_invalid():
    state, reasons = check([ROA_DOC], "198.51.100.0/24", 64510)
    assert state == "Invalid"
    assert reasons == [
        "covered by 198.51.100.0/24 but origin AS64510 is not the authorized AS64501"
    ]


def test_no_covering_roa_is_notfound():
    state, reasons = check([ROA_22, ROA_DOC], "192.0.2.0/24", 64502)
    assert state == "NotFound"
    assert reasons == []


def test_separate_more_specific_roa_makes_it_valid():
    # The RFC 9319 fix: the /22 ROA alone rejects the /24, but a second ROA
    # for exactly the /24 matches, and one match is enough.
    roas = [ROA_22, roa("203.0.113.0/24", 24, 64500)]
    state, reasons = check(roas, "203.0.113.0/24", 64500)
    assert state == "Valid"
    assert reasons == []


def test_length_ok_but_wrong_as_is_invalid():
    state, reasons = check([roa("203.0.112.0/22", 24, 64500)], "203.0.113.0/24", 64999)
    assert state == "Invalid"
    assert reasons == [
        "covered by 203.0.112.0/22 but origin AS64999 is not the authorized AS64500"
    ]


@pytest.mark.parametrize("order", ["matching_first", "matching_last"])
def test_roa_order_does_not_matter(order):
    # Valid must win no matter which covering ROA is checked first.
    roas = [ROA_22, roa("203.0.113.0/24", 24, 64500)]
    if order == "matching_first":
        roas.reverse()
    state, _ = check(roas, "203.0.113.0/24", 64500)
    assert state == "Valid"
