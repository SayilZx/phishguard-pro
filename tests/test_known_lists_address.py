"""What leaves Tabbas of a link.  All links are invented, and nothing is opened or looked up."""

import json
from pathlib import Path

import pytest

from backend.known_lists.address import is_public_address, readings

CASES = json.loads((Path(__file__).parent / "google_links.json").read_text(encoding="utf-8"))


@pytest.mark.parametrize("case", CASES["links"], ids=lambda case: case["link"][:60])
def test_what_is_sent(case):
    found = readings(case["link"])
    assert [reading.address or reading.reason for reading in found] == case["sent"]


def test_the_table_is_long_enough_and_covers_both_directions():
    links = [case["link"] for case in CASES["links"]]
    assert len(links) == len(set(links)) >= 40
    assert sum(len(case["sent"]) == 2 for case in CASES["links"]) >= 8


PRIVATE_PARTS = ["ada", "schmidt", "geheim", "9f3kQ7vT2mXw8LpZ", "100482", "447700900123", "%40", "@", "?", "#", "x82k", "token"]


@pytest.mark.parametrize("path", [f"/login/{part}/verify" for part in ("9f3kQ7vT2mXw8LpZ", "ada", "a", "1", "ünder", "a.b", "login=1",
                                  "login;id=2", "%00", "lo gin", "xn--a", "BLUE-HORSE-7", "login%253Ftoken")])
def test_the_first_part_that_is_not_ordinary_ends_it(path):
    [reading] = readings(f"https://shop.example{path}")
    assert reading.address == "https://shop.example/login/" and reading.is_cut


def test_nothing_private_is_ever_in_it():
    for case in CASES["links"]:
        for reading in readings(case["link"]):
            if reading.address:
                path = "/" + reading.address.split("/", 3)[3]
                assert not [part for part in PRIVATE_PARTS if part in path], case["link"]
            assert reading.address is None or reading.address not in repr(reading)


def test_at_most_two_and_the_browser_first():
    for case in CASES["links"]:
        assert 1 <= len(readings(case["link"])) <= 2
    first, second = readings("https://evil.example\\@paypal.com/login")
    assert (first.site, second.site) == ("evil.example", "paypal.com")
    first, second = readings("https://paypal.com\\@evil.example/login")
    assert (first.site, second.site) == ("paypal.com", "evil.example")


@pytest.mark.parametrize("address, is_public", [
    ("8.8.8.8", True), ("2606:4700:4700::1111", True), ("10.0.0.1", False), ("127.0.0.1", False), ("169.254.169.254", False),
    ("100.64.0.1", False), ("192.0.2.1", False), ("198.51.100.1", False), ("203.0.113.7", False), ("224.0.0.1", False),
    ("240.0.0.1", False), ("0.0.0.0", False), ("::1", False), ("fe80::1", False), ("fd00::1", False), ("ff02::1", False),
    ("2001:db8::1", False), ("::ffff:10.0.0.1", False), ("::ffff:8.8.8.8", True), ("64:ff9b::a00:1", False),
    ("2002:a00:1::", False), ("2001:0:a00:1::", False)])
def test_public_addresses(address, is_public):
    assert is_public_address(address) is is_public
