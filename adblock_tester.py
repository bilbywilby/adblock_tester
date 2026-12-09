#!/usr/bin/env python3
"""AdBlock, IPv4/IPv6 DNS resolver, and HTTP reachability probe helpers."""

from __future__ import annotations

import socket
import urllib.error
import urllib.request
from typing import Iterable

DEFAULT_DOMAINS: tuple[str, ...] = (
    "pagead2.googlesyndication.com",
    "ads.yahoo.com",
    "telemetry.microsoft.com",
)


def resolve_family(domain: str, family: int, timeout: float = 2.0) -> dict[str, object]:
    family_name = "ipv4" if family == socket.AF_INET else "ipv6" if family == socket.AF_INET6 else str(family)
    prev_timeout = socket.getdefaulttimeout()
    socket.setdefaulttimeout(timeout)
    try:
        addr_info = socket.getaddrinfo(domain, 443, family=family, type=socket.SOCK_STREAM)
        addresses = sorted({str(entry[4][0]) for entry in addr_info if entry[4]})
        return {
            "domain": domain,
            "family": family_name,
            "resolved": len(addresses) > 0,
            "addresses": addresses,
            "error": None,
        }
    except OSError as exc:
        return {
            "domain": domain,
            "family": family_name,
            "resolved": False,
            "addresses": [],
            "error": type(exc).__name__,
        }
    finally:
        socket.setdefaulttimeout(prev_timeout)


def check_ip_families(domain: str, timeout: float = 2.0) -> dict[str, dict[str, object]]:
    return {
        "ipv4": resolve_family(domain, socket.AF_INET, timeout=timeout),
        "ipv6": resolve_family(domain, socket.AF_INET6, timeout=timeout),
    }


def check_http_reachability(url: str, timeout: float = 3.0, method: str = "HEAD") -> dict[str, object]:
    req = urllib.request.Request(url=url, method=method, headers={"User-Agent": "adblock_tester/1.0"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            status = int(getattr(resp, "status", resp.getcode()))
            return {
                "url": url,
                "reachable": 200 <= status < 500,
                "status": status,
                "error": None,
            }
    except urllib.error.HTTPError as exc:
        try:
            status = int(exc.code)
            return {
                "url": url,
                "reachable": True,
                "status": status,
                "error": f"HTTPError:{status}",
            }
        finally:
            exc.close()
    except OSError as exc:
        return {
            "url": url,
            "reachable": False,
            "status": None,
            "error": type(exc).__name__,
        }


def check_domain_resolution(
    domains: Iterable[str] = DEFAULT_DOMAINS,
    timeout: float = 2.0,
    probe_http: bool = False,
) -> list[dict[str, object]]:
    results: list[dict[str, object]] = []
    for domain in domains:
        families = check_ip_families(domain, timeout=timeout)
        all_addrs = sorted(
            set(families["ipv4"]["addresses"]) | set(families["ipv6"]["addresses"])  # type: ignore[arg-type]
        )
        blocked = len(all_addrs) == 0
        entry: dict[str, object] = {
            "domain": domain,
            "blocked": blocked,
            "addresses": all_addrs,
            "ipv4": families["ipv4"],
            "ipv6": families["ipv6"],
        }
        if probe_http:
            entry["http"] = check_http_reachability(f"https://{domain}", timeout=timeout)
        results.append(entry)
    return results


if __name__ == "__main__":
    for item in check_domain_resolution():
        status = "BLOCKED" if item["blocked"] else "ALLOWED"
        v4_ok = item["ipv4"]["resolved"]  # type: ignore[index]
        v6_ok = item["ipv6"]["resolved"]  # type: ignore[index]
        print(f"{status}: {item['domain']} (ipv4={v4_ok}, ipv6={v6_ok})")
