"""R9 (host parsing), R5 (country lookup) and unit tests of the URL features."""

import math
import socket
from types import SimpleNamespace

import pytest

from tests.conftest import tracked_files

# ---------------------------------------------------------------------------
# R9: the host a browser connects to (WHATWG URL rules)
# ---------------------------------------------------------------------------
BROWSER_HOSTS = [
    ("http://evil.com/", "evil.com"),
    ("HTTP://EVIL.COM/Login", "evil.com"),
    ("evil.com/login", "evil.com"),
    ("https://evil.com:8443/login", "evil.com"),
    # everything before the last @ is a user name and password
    ("http://google.com:80@evil.com", "evil.com"),
    ("http://google.com@evil.com/", "evil.com"),
    ("https://user:pass@evil.com:8443/", "evil.com"),
    ("http://a@b@evil.com/", "evil.com"),
    ("http://google.com;x=1@evil.com/", "evil.com"),
    ("http://google.com%2Flogin@evil.com/", "evil.com"),
    ("google.com@evil.com/login", "evil.com"),
    # an @ after the host means nothing
    ("http://evil.com/@google.com", "evil.com"),
    ("http://evil.com?@google.com", "evil.com"),
    ("http://evil.com#@google.com", "evil.com"),
    # a backslash works like a slash
    ("http://evil.com\\@google.com", "evil.com"),
    ("http:\\\\evil.com\\path", "evil.com"),
    # any number of slashes
    ("http:evil.com", "evil.com"),
    ("http:/evil.com", "evil.com"),
    ("http:///evil.com/", "evil.com"),
    ("https:////evil.com/", "evil.com"),
    ("http:///google.com@evil.com/", "evil.com"),
    # tabs and newlines are removed
    ("http://ev\til.com/", "evil.com"),
    ("http://google.com\n@evil.com/", "evil.com"),
    # look-alikes are their own hosts
    ("https://google.com.evil.com/", "google.com.evil.com"),
    ("http://evil.com./", "evil.com"),
    # encoded and international names
    ("http://%65vil.com/", "evil.com"),
    ("http://\uff45\uff56\uff49\uff4c.com/", "evil.com"),
    ("http://evil\u3002com/", "evil.com"),
    ("http://b\u00fccher.example/", "xn--bcher-kva.example"),
    ("http://fa\u00df.example/", "xn--fa-hia.example"),
    ("http://\u03b2\u03cc\u03bb\u03bf\u03c2.example/", "xn--nxasmm1c.example"),
    # IP addresses, also in the spellings that browsers accept
    ("http://google.com@192.0.2.235/", "192.0.2.235"),
    ("http://3221226219/", "192.0.2.235"),
    ("http://0xC0.0x00.0x02.0xEB/", "192.0.2.235"),
    # emoji names: IDNA 2008 forbids them, browsers open them.  The first two
    # are the published names of real sites; none come from the application.
    ("http://\U0001f4a9.la/", "xn--ls8h.la"),
    ("http://i\u2764.ws/", "xn--i-7iq.ws"),
    ("http://google.com@\U0001f4a9.la:8080/", "xn--ls8h.la"),
    # an invisible soft hyphen is dropped
    ("http://ex\u00adample.com/", "example.com"),
    ("http://a.com./", "a.com"),
    ("http://0300.0.02.0353/", "192.0.2.235"),
    ("http://192.0.747/", "192.0.2.235"),
    ("http://google.com@[2001:db8::1]:8080/", "2001:db8::1"),
]


@pytest.mark.parametrize("url, host", BROWSER_HOSTS, ids=[ascii(url) for url, _ in BROWSER_HOSTS])
def test_r9_whois_and_dns_are_asked_about_the_real_host(user, lookups, url, host):
    response = user.scan(url=url)
    assert response.status_code == 200
    assert {asked.rstrip(".") for asked in lookups.whois_hosts} == {host}
    assert {asked.rstrip(".") for asked in lookups.dns_hosts} == {host}


@pytest.mark.parametrize("url", ["http://256.1.1.1/", "http://1.2.3.4.5/", "http://4294967296/",
                                 "http://example.0x1/"])
def test_r9_impossible_ipv4_address_is_refused(user, lookups, url):
    """Browsers refuse to open these."""
    assert user.scan(url=url).status_code == 422
    assert lookups.whois_hosts == lookups.dns_hosts == []


@pytest.mark.parametrize("url", [
    "http://\u00ad.com/", "http://a.\u00ad.com/", "http://.com", "http://a..com",
    "http://\u00ad/", "http://google.com@a..com/",
], ids=ascii)
def test_r9_host_with_an_empty_label_is_refused(user, lookups, url):
    assert user.scan(url=url).status_code == 422
    assert lookups.whois_hosts == lookups.dns_hosts == []


def test_r9_results_of_one_host_are_not_reused_for_another(user, lookups):
    user.scan(url="http://google.com/")
    user.scan(url="http://google.com:80@evil.com/")
    assert lookups.whois_hosts == ["google.com", "evil.com"]


# ---------------------------------------------------------------------------
# R5: country lookup
# ---------------------------------------------------------------------------
IP = "203.0.113.7"


@pytest.fixture
def geo_path(monkeypatch):
    from config.settings import settings

    return lambda path: monkeypatch.setattr(settings, "GEOLITE2_DB_PATH", str(path))


@pytest.fixture
def geo_reader(monkeypatch):
    """Replaces the geoip2 reader; returns the paths it was opened with."""
    import geoip2.database
    import geoip2.errors

    opened = []

    class Reader:
        def __init__(self, path, *args, **kwargs):
            opened.append(str(path))

        def country(self, address):
            if address != IP:
                raise geoip2.errors.AddressNotFoundError("not in the file")
            return SimpleNamespace(country=SimpleNamespace(iso_code="NL"))

    monkeypatch.setattr(geoip2.database, "Reader", Reader)
    return opened


def country_of_scan(user):
    body = user.scan(url="http://example.com/").get_json()
    return body["url_result"]["dns"]["ip_address"], body["url_result"]["dns"]["ip_country_code"]


# The no_outside_network fixture fails these tests if anything is contacted.

def test_r5_country_is_blank_by_default(user, lookups, geo_reader):
    lookups.records["A"] = [IP]
    assert country_of_scan(user) == (IP, "")
    assert geo_reader == []


def test_r5_country_is_blank_when_the_file_is_missing(user, lookups, geo_path, tmp_path):
    lookups.records["A"] = [IP]
    geo_path(tmp_path / "missing.mmdb")
    assert country_of_scan(user) == (IP, "")


def test_r5_country_is_blank_when_the_file_is_damaged(user, lookups, geo_path, tmp_path):
    lookups.records["A"] = [IP]
    damaged = tmp_path / "damaged.mmdb"
    damaged.write_bytes(b"this is not a GeoLite2 file")
    geo_path(damaged)
    assert country_of_scan(user) == (IP, "")


def test_r5_country_comes_from_the_configured_file(user, lookups, geo_path, geo_reader):
    lookups.records["A"] = [IP]
    geo_path("/some/GeoLite2-Country.mmdb")
    assert country_of_scan(user) == (IP, "NL")
    assert geo_reader == ["/some/GeoLite2-Country.mmdb"]


def test_r5_country_is_blank_for_an_address_not_in_the_file(user, lookups, geo_path, geo_reader):
    lookups.records["A"] = ["198.51.100.9"]
    geo_path("/some/GeoLite2-Country.mmdb")
    assert country_of_scan(user) == ("198.51.100.9", "")


def test_r5_ip_api_is_not_mentioned_in_the_code():
    for path in tracked_files(".py", ".js", ".html"):
        assert "ip-api" not in path.read_text(encoding="utf-8").lower(), path


# ---------------------------------------------------------------------------
# Internal names and addresses are never looked up
# ---------------------------------------------------------------------------
INTERNAL_URLS = [
    "http://localhost/", "http://LOCALHOST:5000/", "http://localhost./", "http://intranet/",
    "http://www.localhost/", "http://app.localhost/", "http://printer.local/",
    "http://db.internal/", "http://wiki.intranet/", "http://nas.lan/", "http://router.home/",
    "http://ad.corp/", "http://vault.private/", "http://tv.home.arpa/",
    "http://google.com@db.internal/", "http://nas.LAN./",
    # loopback, in every spelling that browsers accept
    "http://127.0.0.1/", "http://127.9.9.9/", "http://127.1/", "http://2130706433/",
    "http://0x7f000001/", "http://0x7f.0.0.1/", "http://0177.0.0.1/", "http://017700000001/",
    "http://%31%32%37.0.0.1/", "http://\uff11\uff12\uff17.0.0.1/", "http://google.com@127.0.0.1/",
    # private, link-local, shared and unspecified ranges
    "http://10.1.2.3/", "http://172.16.0.1/", "http://172.31.255.255/", "http://192.168.1.1/",
    "http://169.254.169.254/latest/meta-data/", "http://100.64.0.1/", "http://100.127.255.254/",
    "http://0.0.0.0/",
    "http://[::1]/", "http://[::]/", "http://[fc00::1]/", "http://[fd12:3456::1]/",
    "http://[fe80::1]/", "http://[::ffff:127.0.0.1]/", "http://[::ffff:7f00:1]/",
    "http://[::ffff:10.0.0.1]/", "http://[::ffff:169.254.169.254]/",
]


@pytest.mark.parametrize("url", INTERNAL_URLS, ids=ascii)
def test_internal_hosts_are_never_looked_up(user, lookups, monkeypatch, url):
    """
    The scan still works and gives the normal "unknown" values.  The real
    python-whois function is used here, because it calls gethostbyaddr itself.
    """
    import whois

    asked = []

    def record(host, *args):
        asked.append(host)
        raise socket.herror("unknown host")

    def real_whois(domain, *args, **kwargs):
        lookups.whois_hosts.append(domain)
        return lookups.real_whois(domain, *args, **kwargs)

    monkeypatch.setattr(socket, "gethostbyaddr", record)
    monkeypatch.setattr(whois, "whois", real_whois)

    response = user.scan(url=url)
    assert response.status_code == 200
    assert asked == lookups.whois_hosts == lookups.dns_hosts == []
    result = response.get_json()["url_result"]
    assert (result["whois"]["domain_age_days"], result["whois"]["registrar"]) == (-1, "")
    assert (result["dns"]["has_a_record"], result["dns"]["has_mx_record"],
            result["dns"]["ip_address"], result["dns"]["ip_country_code"]) == (None, None, "", "")
    assert result["whois"]["status"] == result["dns"]["status"] == "not_run"


@pytest.mark.parametrize("host", [
    "localhost.example.com", "local.example", "evil-internal.example", "lan.example",
    "172.15.0.1", "172.32.0.1", "100.63.0.1", "100.128.0.1", "11.0.0.1", "192.169.0.1",
    "192.0.2.1", "198.51.100.1", "203.0.113.1", "[2001:db8::1]", "[::ffff:192.0.2.1]",
])
def test_public_hosts_near_the_internal_ranges_are_looked_up(user, lookups, host):
    """Includes the documentation ranges, which do not count as internal."""
    assert user.scan(url=f"http://{host}/").status_code == 200
    assert lookups.whois_hosts and lookups.dns_hosts


@pytest.mark.parametrize("address", ["10.0.0.1", "127.0.0.1", "192.168.0.10", "172.20.0.1",
                                     "169.254.169.254", "100.64.0.1", "0.0.0.0"])
def test_public_name_with_an_internal_address_does_not_reveal_it(
        user, lookups, geo_path, geo_reader, address):
    lookups.records["A"] = [address]
    geo_path("/some/GeoLite2-Country.mmdb")
    response = user.scan(url="http://example.com/")
    dns = response.get_json()["url_result"]["dns"]
    assert (dns["ip_address"], dns["ip_country_code"]) == ("", "")
    assert address not in response.get_data(as_text=True)


# ---------------------------------------------------------------------------
# WHOIS and DNS results
# ---------------------------------------------------------------------------

def test_dns_result(lookups):
    from backend.url_extractor.dns_checker import check_dns

    lookups.records.update(A=["10.0.0.1"], MX=["mail.example.com"], NS=["ns1", "ns2"])
    result = check_dns("example.com")
    assert (result["has_a_record"], result["has_mx_record"], result["has_ns_record"]) == (1, 1, 1)
    assert (result["ns_count"], result["a_record_ttl"], result["is_fast_flux"]) == (2, 3600, 0)


def test_dns_result_for_a_domain_that_does_not_exist(lookups):
    import dns.resolver
    from backend.url_extractor.dns_checker import check_dns

    lookups.dns_error = dns.resolver.NXDOMAIN()
    result = check_dns("does-not-exist.example")
    assert (result["has_a_record"], result["has_mx_record"], result["has_ns_record"]) == (0, 0, 0)
    assert result["ip_address"] == "" and result["ip_country_code"] == ""


def test_whois_result(lookups):
    from backend.url_extractor.whois_lookup import lookup_whois

    result = lookup_whois("example.com")
    assert result["domain_age_days"] > 9000         # registered in 2001
    assert result["days_until_expiry"] > 0
    assert result["registrar"] == "Example Registrar"
    assert result["is_recently_registered"] == 0


def test_whois_result_when_the_lookup_fails(lookups):
    from backend.url_extractor.whois_lookup import lookup_whois

    lookups.whois_error = OSError("no answer")
    result = lookup_whois("unregistered.example")
    assert result["domain_age_days"] == -1 and result["registrar"] == ""


# ---------------------------------------------------------------------------
# Lexical features
# ---------------------------------------------------------------------------

def features(url):
    from backend.url_extractor.feature_extractor import extract_features

    return extract_features(url)


@pytest.mark.parametrize("url, expected", [
    ("http://login.secure.paypa1.com:8080/verify?id=42",
     {"url_length": 48, "domain_length": 23, "has_ip_address": 0, "has_https": 0, "has_http": 1,
      "num_dots": 3, "num_slashes": 3, "num_subdomains": 2, "has_port": 1, "path_length": 7,
      "query_length": 5, "num_digits": 7, "domain_has_digits": 1, "num_special_chars": 2,
      "has_suspicious_keywords": 1, "suspicious_keyword_count": 3}),
    ("https://example.com",
     {"has_https": 1, "has_http": 0, "num_subdomains": 0, "has_port": 0, "path_length": 0,
      "query_length": 0, "has_suspicious_keywords": 0, "suspicious_keyword_count": 0,
      "has_at_symbol": 0, "has_double_slash": 0, "domain_has_digits": 0}),
    ("http://192.0.2.1/index", {"has_ip_address": 1, "domain_length": 9}),
    ("http://999.example/", {"has_ip_address": 0}),
    ("https://bit.ly/abc", {"has_url_shortener": 1}),
    ("https://www.bit.ly/abc", {"has_url_shortener": 1}),
    ("https://notbit.ly/abc", {"has_url_shortener": 0}),
    ("https://shop.github.io/", {"has_free_hosting": 1}),
    ("https://github.io.example.com/", {"has_free_hosting": 0}),
    ("http://example.com//other.example", {"has_double_slash": 1}),
    ("http://example.com/a-b_c-d", {"num_hyphens": 2, "num_underscores": 1}),
    ("http://example.com/contact?mail=a@b.example", {"has_at_symbol": 1}),
    ("http://example.com:80/", {"has_port": 0}),
    ("https://example.com:443/", {"has_port": 0}),
])
def test_feature_values(url, expected):
    found = features(url)
    assert {name: found[name] for name in expected} == expected


def test_features_have_the_documented_names_and_are_numbers():
    from backend.url_extractor.feature_extractor import FEATURE_NAMES

    found = features("http://example.com/")
    assert list(found) == FEATURE_NAMES
    assert len(set(FEATURE_NAMES)) == 23        # as stated in the README
    assert all(isinstance(value, (int, float)) for value in found.values())


def test_url_entropy_is_shannon_entropy():
    url = "http://aab.example"
    expected = -sum(url.count(c) / len(url) * math.log2(url.count(c) / len(url)) for c in set(url))
    assert features(url)["url_entropy"] == pytest.approx(expected)


@pytest.mark.parametrize("url", ["", "   ", "http://"])
def test_features_of_something_that_is_not_a_url(url):
    with pytest.raises(ValueError):
        features(url)


@pytest.mark.parametrize("url, plain", [
    ("http://google.com:80@evil.com/x", "http://evil.com/x"),
    ("http://www.paypal.com@bit.ly/x", "http://bit.ly/x"),
    ("http://user:secret@shop.blogspot.com/x", "http://shop.blogspot.com/x"),
    ("http://user@198.51.100.7:8080/x", "http://198.51.100.7:8080/x"),
    ("http://user@a.b.evil7.com/x", "http://a.b.evil7.com/x"),
])
def test_host_features_describe_the_real_host(url, plain):
    host_features = ("domain_length", "has_ip_address", "num_subdomains", "has_url_shortener",
                     "domain_has_digits", "has_port", "has_free_hosting")
    found, expected = features(url), features(plain)
    assert {name: found[name] for name in host_features} == {
        name: expected[name] for name in host_features}
    assert found["has_at_symbol"] == 1


@pytest.mark.parametrize("url, port", [
    ("http://[2001:db8::7]/x", 0), ("http://[2001:db8::7]:8080/x", 1),
    ("http://user@[2001:db8::7]:8080/x", 1),
])
def test_ipv6_host_is_one_ip_address(url, port):
    found = features(url)
    assert found["domain_length"] == len("2001:db8::7")
    assert (found["has_ip_address"], found["num_subdomains"], found["has_port"]) == (1, 0, port)


def test_url_without_a_valid_host_has_no_features():
    with pytest.raises(ValueError):
        features("http://user@/x")


def test_feature_extraction_logs_no_url_details(logs, monkeypatch):
    from backend.url_extractor import feature_extractor

    def fail(*args):
        raise RuntimeError(f"cannot read {args}")

    url = "http://name:Pa55word@shop.example/reset/SecretPath?token=SecretToken"
    monkeypatch.setattr(feature_extractor, "_FEATURE_EXTRACTORS", [("broken", fail)])
    assert features(url) == {"broken": 0}
    monkeypatch.undo()
    features(url)
    with pytest.raises(ValueError):
        features("http://name:Pa55word@[SecretHost/SecretPath")
    assert "broken" in logs.text
    for private in ("shop.example", "Pa55word", "name:", "SecretPath", "SecretToken", "SecretHost"):
        assert private not in logs.text


def test_feature_count_in_the_module_text():
    from backend.url_extractor import feature_extractor

    text = feature_extractor.__doc__ + feature_extractor.extract_features.__doc__
    assert "23 numeric features" in text and "22" not in text.replace("22  has_free_hosting", "")


def test_model_does_not_see_the_query():
    """Almost no legitimate training URL has a query, so "?" must not count."""
    from backend.url_extractor.feature_extractor import FEATURE_NAMES, extract_model_features

    plain = "https://example.com/search"
    for url in (plain, f"{plain}?q=login&id=12345", f"{plain}/?next=http://a.example/", f"{plain}?"):
        assert extract_model_features(url) == features(plain)
    assert list(extract_model_features(plain)) == FEATURE_NAMES


def test_scan_scores_the_url_without_its_query(app, user):
    rows = []

    class Model:
        def predict(self, data):
            rows.append(data.iloc[0].to_dict())
            return [0.5]

    app.config["XGB_MODEL"] = Model()
    url = "https://example.com/search"
    shown = user.scan(url=f"{url}?q=verify+account", include_features=True).get_json()
    user.scan(url=url)
    assert rows[0] == rows[1] == features(url)
    assert shown["url_result"]["features"]["query_length"] == 16


@pytest.mark.parametrize("typed, scored_as", [
    ("example.com/help", "https://example.com/help"),
    ("www.example.com", "https://example.com"),
    ("https://www.example.com/help", "https://example.com/help"),
    ("HTTP://www.example.com/help", "http://example.com/help"),     # typed http counts
    ("https://user@www.example.com/", "https://user@example.com"),
    ("https://www.com/", "https://www.com"),
    ("https://www2.example.com/", "https://www2.example.com"),
    ("https://example.com/www.a.b", "https://example.com/www.a.b"),
])
def test_model_ignores_www_and_a_missing_scheme(typed, scored_as):
    from backend.url_extractor.feature_extractor import extract_model_features

    assert extract_model_features(typed) == features(scored_as)


def test_scan_does_not_count_a_missing_scheme_as_http(app, user):
    rows = []

    class Model:
        def predict(self, data):
            rows.append(data.iloc[0].to_dict())
            return [0.5]

    app.config["XGB_MODEL"] = Model()
    for typed in ("www.example.com/help", "https://example.com/help"):
        user.scan(url=typed)
    assert rows[0] == rows[1]
    assert rows[0]["has_https"] == 1


@pytest.mark.parametrize("host, subdomains, digits, free", [
    ("futminna.edu.ng", 0, 0, 0),
    ("cbn.gov.ng", 0, 0, 0),
    ("jumia.com.ng", 0, 0, 0),
    ("portal.futminna.edu.ng", 1, 0, 0),
    ("9mobile.com.ng", 0, 1, 0),
    ("4you.shop.com.ng", 1, 0, 0),              # the digit is not in the registered domain
    ("bbc.co.uk", 0, 0, 0),
    ("a.b.bbc.co.uk", 2, 0, 0),
    ("someone.github.io", 1, 0, 1),
    ("a.b.someone.github.io", 3, 0, 1),
    ("someone.wordpress.com", 1, 0, 1),
    ("github.io.example.co.uk", 2, 0, 0),
    ("com.ng", 0, 0, 0),                        # a suffix without a name
    ("localhost", 0, 0, 0),
    ("a.shop7.internal", 1, 1, 0),              # unknown ending: its last part is the suffix
    ("a.xn--p1b6ci4b4b3a.xn--p1ai", 1, 1, 0),   # international name
])
def test_domain_features_use_the_registered_domain(host, subdomains, digits, free):
    found = features(f"https://{host}/x")
    assert (found["num_subdomains"], found["domain_has_digits"], found["has_free_hosting"]) == (
        subdomains, digits, free)


@pytest.mark.parametrize("host", ["192.0.2.1", "198.51.100.77", "[2001:db8::7]", "[::ffff:192.0.2.1]"])
def test_an_ip_address_has_no_subdomains(host):
    found = features(f"http://{host}/x")
    assert (found["has_ip_address"], found["num_subdomains"], found["domain_has_digits"],
            found["has_free_hosting"]) == (1, 0, 1, 0)


def test_the_suffix_list_needs_no_network(monkeypatch):
    import socket

    from backend.url_extractor import feature_extractor

    monkeypatch.setattr(socket.socket, "connect", lambda *a: pytest.fail("network used"))
    monkeypatch.setattr(socket, "getaddrinfo", lambda *a, **k: pytest.fail("network used"))
    fresh = feature_extractor.new_suffix_list()
    assert fresh.extract_str("portal.futminna.edu.ng").suffix == "edu.ng"
    assert fresh.suffix_list_urls == ()
