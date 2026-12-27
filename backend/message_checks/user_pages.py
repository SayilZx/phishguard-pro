"""
backend/message_checks/user_pages.py
====================================
Tells whether an address is in a place where anyone can put up a page.

"sites.google.com" belongs to Google, but its pages do not.  Such an address
must never count as proof that a message comes from the company.

Two lists are used: the private part of the Public Suffix List (hosting services
whose customers pick a name, such as github.io), and user_pages.json:

  hosts            everything under this host
  user_paths       only addresses whose path starts like this
  official_paths   everything except the start page and these path parts
  request_paths    the page is the company's own, but anyone can write what it asks
  official_names   every name in front of the domain except these and "www"
"""

from __future__ import annotations

import json
import posixpath
import re
from pathlib import Path
from urllib.parse import unquote

from backend.url_extractor.feature_extractor import (
    _FREE_HOSTING_PLATFORMS, _SUFFIXES, _is_ip_address,
)

USER_PAGES_PATH = Path(__file__).with_name("user_pages.json")
_LISTS = json.loads(USER_PAGES_PATH.read_text(encoding="utf-8"))
_HOSTS = frozenset(_LISTS["hosts"]) | _FREE_HOSTING_PLATFORMS
# Other names of a site that show the same pages
_SAME_PAGES = {"www", "m", "mobile", "web", "touch"}
# /us/invoice and /en-gb/invoice show the same page as /invoice
_COUNTRY_RE = re.compile(r"^(?:[a-z]{2}(?:[-_][a-z]{2})?/){1,2}")


def _path(url: str) -> str:
    rest = re.sub(r"^[a-z]+:[/\\]*", "", url, flags=re.I)
    path = unquote(re.split(r"[?#]", rest, maxsplit=1)[0]).replace("\\", "/").partition("/")[2]
    return posixpath.normpath("/" + path).lstrip("/").lower()


def _starts_with(path: str, starts: list[str]) -> bool:
    return any((path + "/").startswith(start + "/") for start in starts)


def _is_site(host: str, domain: str) -> bool:
    """True for a site and for other names that show the same pages."""
    return host == domain or (
        host.endswith("." + domain) and host[:-len(domain) - 1] in _SAME_PAGES)


def is_request_page(url: str, host: str) -> bool:
    """
    True for a genuine page of a company that shows a request written by anyone, such
    as an invoice on paypal.com.
    """
    path = _COUNTRY_RE.sub("", _path(url), count=1)
    return any(_is_site(host, domain) and _starts_with(path, starts)
               for domain, starts in _LISTS["request_paths"].items())


def is_user_page(url: str, host: str) -> bool:
    """
    Args:
        url:  The address.
        host: Its host, as extract_hostname() gives it.
    """
    if not host or _is_ip_address(host):
        return False
    if _SUFFIXES.extract_str(host, include_psl_private_domains=True).is_private:
        return True
    labels = host.split(".")
    for start in range(len(labels) - 1):
        domain, names = ".".join(labels[start:]), labels[:start]
        if domain in _HOSTS:
            return True
        if domain in _LISTS["official_names"]:
            return bool(names) and names[-1] not in ("www", *_LISTS["official_names"][domain])
        if _is_site(host, domain):
            if domain in _LISTS["user_paths"]:
                return _starts_with(_path(url), _LISTS["user_paths"][domain])
            if domain in _LISTS["official_paths"]:
                path = _path(url)
                return bool(path) and not _starts_with(path, _LISTS["official_paths"][domain])
    return False
