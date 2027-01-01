"""
backend/known_lists/public.py
=============================
Is a site on the public internet?  Only then may its name leave Tabbas.

The lookup for the scan (url_extractor/dns_checker.py) leaves out "www" and looks at the first
address only.  Here the exact name is asked, and every address of it has to be public: a name
that leads into a private network says something about that network.
"""

from __future__ import annotations

import time

import dns.resolver

from backend.known_lists.address import PRIVATE, is_ip_address, is_public_address

NO_ADDRESS = "no-address"       # the name has no address, or the DNS did not say


def why_not_public(host: str, seconds: float) -> str | None:
    """None if every address of ``host`` is public, otherwise the reason.  Never raises."""
    if is_ip_address(host):
        return None if is_public_address(host) else PRIVATE
    end = time.monotonic() + seconds
    found: list[str] = []
    for kind in ("A", "AAAA"):
        try:
            resolver = dns.resolver.Resolver()
            resolver.lifetime = max(0.1, end - time.monotonic())
            # With the dot at the end no name of our own network is ever put behind it
            found += [str(address) for address in resolver.resolve(f"{host}.", kind)]
        except dns.resolver.NoAnswer:
            continue
        except Exception:  # noqa: BLE001 - one open question is enough to send nothing
            return NO_ADDRESS
    if not found:
        return NO_ADDRESS
    try:
        return None if all(map(is_public_address, found)) else PRIVATE
    except ValueError:
        return NO_ADDRESS
