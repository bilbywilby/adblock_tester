#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
NETPROBE - single-file, zero-dependency privacy & leak probe with a TUI.

Pure Python standard library. Designed for a bare Termux install:
no jq, no pip, no pkg install, no HTML scraping of third-party dashboards.

Commands:  menu | ip | dns | ads | full | history | about
"""

from __future__ import annotations

import argparse
import concurrent.futures as cf
import json
import os
import platform
import random
import re
import shutil
import socket
import ssl
import struct
import sys
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from urllib import request as urlrequest

VERSION = "1.0"
APP_DIR = Path(os.environ.get("NETPROBE_HOME", str(Path.home() / ".netprobe")))
HIST_DIR = APP_DIR / "history"
LATEST = APP_DIR / "latest.json"

# --------------------------------------------------------------------------
#  Terminal plumbing
# --------------------------------------------------------------------------

STATE = {"color": True}

PALETTE = {
    "bold": "1", "dim": "2",
    "red": "38;5;203", "green": "38;5;114", "yellow": "38;5;221",
    "blue": "38;5;111", "magenta": "38;5;176", "cyan": "38;5;117",
    "grey": "38;5;245", "white": "38;5;255", "orange": "38;5;215",
    "purple": "38;5;141",
}
ANSI_RE = re.compile(r"\033\[[0-9;]*m")


def P(name, text):
    if not STATE["color"]:
        return str(text)
    return "\033[%sm%s\033[0m" % (PALETTE[name], text)


def vlen(s):
    return len(ANSI_RE.sub("", str(s)))


def tw():
    return shutil.get_terminal_size((80, 24)).columns


def cls():
    if sys.stdout.isatty():
        sys.stdout.write("\033[2J\033[3J\033[H")
        sys.stdout.flush()


def pad_right(s, n):
    return str(s) + " " * max(0, n - vlen(s))


def pad_left(s, n):
    return " " * max(0, n - vlen(s)) + str(s)


def box(title, lines):
    body = [str(x) for x in lines]
    need = max([vlen(x) for x in body] + [vlen(title) + 6, 36]) + 4
    w = max(24, min(need, tw()))
    head = "╭─ " + P("bold", title) + " "
    fill = "─" * max(0, w - vlen(head) - 1)
    out = [head + P("grey", fill + "╮")]
    for line in body:
        out.append(P("grey", "│ ") + line + " " * max(0, w - 4 - vlen(line)) + P("grey", " │"))
    out.append(P("grey", "╰" + "─" * (w - 2) + "╯"))
    return "\n".join(out)


def table(headers, rows, aligns=None):
    cols = len(headers)
    widths = [vlen(h) for h in headers]
    for r in rows:
        for i in range(cols):
            widths[i] = max(widths[i], vlen(r[i]))
    aligns = aligns or ["left"] * cols
    def cell(s, w, a):
        s = str(s)
        return pad_right(s, w) if a == "left" else pad_left(s, w)
    head = "  ".join(cell(P("bold", headers[i]), widths[i], aligns[i]) for i in range(cols))
    out = [head, P("grey", "  ".join("─" * widths[i] for i in range(cols)))]
    for r in rows:
        out.append("  ".join(cell(r[i], widths[i], aligns[i]) for i in range(cols)))
    return "\n".join(out)


def bar(pct, width=22):
    width = max(6, min(width, max(6, tw() - 42)))
    filled = int(round(width * max(0.0, min(100.0, pct)) / 100.0))
    tone = "green" if pct >= 85 else "yellow" if pct >= 60 else "red"
    return P(tone, "█" * filled) + P("grey", "░" * (width - filled))


SPARK = "▁▂▃▄▅▆▇█"


def sparkline(values, lo=0.0, hi=100.0):
    if not values:
        return ""
    out = []
    for v in values:
        span = (hi - lo) or 1.0
        idx = int(round((float(v) - lo) / span * (len(SPARK) - 1)))
        out.append(SPARK[max(0, min(len(SPARK) - 1, idx))])
    return "".join(out)


def with_spinner(label, fn, *args, **kwargs):
    box_out = {}
    done = threading.Event()

    def work():
        try:
            box_out["v"] = fn(*args, **kwargs)
        except BaseException as exc:  # noqa: BLE001 - surfaced to caller
            box_out["e"] = exc
        finally:
            done.set()

    th = threading.Thread(target=work, daemon=True)
    th.start()
    frames = "⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏"
import sys
import json
import urllib.request
import socket
from pathlib import Path

# ----------------------------------------------------------------------
# Helper utilities
# ----------------------------------------------------------------------
def fetch(url: str, timeout=5) -> dict | None:
    try:
        with urllib.request.urlopen(url, timeout=timeout) as resp:
            data = resp.read().decode()
            return json.loads(data)
    except Exception:
        return None

def pretty_print(d: dict) -> None:
    print(json.dumps(d, indent=2, sort_keys=True))

def pause() -> None:
    input("\nPress <Enter> to continue…")

def clear() -> None:
    print("\033c", end="")

# ----------------------------------------------------------------------
# AdBlock / DNS Testing Logic
# ----------------------------------------------------------------------
# A list of common ad/tracking domains used by testers
TEST_DOMAINS = {
    "Google Ads": "googleadservices.com",
    "DoubleClick": "doubleclick.net",
    "Facebook Pixel": "connect.facebook.net",
    "Google Analytics": "google-analytics.com",
    "Amazon Ad": "amazon-adsystem.com",
    "Criteo": "theadserver.com",
    "AppNexus": "adnxs.com",
    "Yandex Metrics": "mc.yandex.ru",
    "Scorecard Research": "scorecardresearch.com",
    "Quantcast": "quantserve.com"
}

def test_adblock():
    clear()
    print("🛡️  Running AdBlock/DNS Block Test...")
    print("Checking if common ad/tracking domains are blocked by your network/DNS\n")
    
    passed = 0
    failed = 0
    results = []

    for name, domain in TEST_DOMAINS.items():
        try:
            # Attempt to resolve the domain to an IP
            socket.gethostbyname(domain)
            # If we reach here, the domain RESOLVED (not blocked by DNS)
            results.append(f"❌ {name: <20} [{domain}] -> ALLOWED")
            failed += 1
        except socket.gaierror:
            # This is the desired result for an adblocker (DNS failure)
            results.append(f"✅ {name: <20} [{domain}] -> BLOCKED")
            passed += 1
        except Exception as e:
            results.append(f"🏳️ {name: <20} [{domain}] -> ERROR ({e})")

    for res in results:
        print(res)

    total = len(TEST_DOMAINS)
    score = int((passed / total) * 100)
    
    print("\n" + "="*40)
    print(f"FINAL SCORE: {score}/100")
    print(f"Blocked: {passed} | Allowed: {failed}")
    
    if score == 100:
        print("Result: Perfect Blocking! 🏆")
    elif score >= 70:
        print("Result: Strong Blocking. 👍")
    elif score >= 30:
        print("Result: Weak Blocking. ⚠️")
    else:
        print("Result: No Blocking Detected. 🚩")
    print("="*40)
    
    pause()

# ----------------------------------------------------------------------
# IP Leak Actions
# ----------------------------------------------------------------------
BASE = "https://ipleak.net/json"

def show_my_ip():
    clear()
    print("🔎 Fetching public-IP info …\n")
    data = fetch(f"{BASE}/")
    if data: pretty_print(data)
    else: print("❌ Failed to retrieve data.")
    pause()

def lookup_ip():
    clear()
    ip = input("Enter IP to query: ").strip()
    if not ip: return
    data = fetch(f"{BASE}/{ip}")
    if data: pretty_print(data)
    else: print("❌ Invalid IP or request failed.")
    pause()

def lookup_domain():
    clear()
    domain = input("Enter domain (e.g. example.com): ").strip()
    if not domain: return
    data = fetch(f"{BASE}/{domain}")
    if data: pretty_print(data)
    else: print("❌ Invalid domain or request failed.")
    pause()

def dns_detection():
    clear()
    pair = input("Enter {session}-{label} pair: ").strip()
    if not pair: return
    url = f"https://{pair}.ipleak.net/dnsdetection/"
    try:
        with urllib.request.urlopen(url, timeout=5) as resp:
            print(f"\n🌐 Response from {url}:\n")
            print(resp.read().decode()[:1500])
    except Exception as e:
        print(f"\n❌ Request failed: {e}")
    pause()

# ----------------------------------------------------------------------
# Main Menu
# ----------------------------------------------------------------------
def main_menu() -> None:
    actions = [
        ("1", "Show my own IP info", show_my_ip),
        ("2", "Lookup an IP address", lookup_ip),
        ("3", "Lookup a domain name", lookup_domain),
        ("4", "Run DNS-detection (session-label)", dns_detection),
        ("5", "🛡️  Test AdBlock/DNS Effectiveness", test_adblock),
        ("6", "Exit", None),
    ]

    while True:
        clear()
        print("=== Network & Privacy TUI ===\n")
        for key, desc, _ in actions:
            print(f" {key}) {desc}")
        
        choice = input("\nSelect an option: ").strip()

        for key, _, func in actions:
            if choice == key:
                if func: func()
                else: sys.exit(0)
                break
        else:
            print("\n❌ Invalid choice.")
            pause()

if __name__ == "__main__":
    try:
        main_menu()
    except KeyboardInterrupt:
        sys.exit(0)
