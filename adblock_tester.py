#!/usr/bin/env python3
"""
AdBlock‑Tester CLI helper
-------------------------

* Downloads the public “AdBlock Tester” page (v 3.1.1, 11/23/2023)
* Extracts the overall score, the list of ad‑blockers that were
  detected, and the result of each individual check.
* Prints a colour‑coded terminal summary.
* Saves a JSON snapshot to ~/.adblock_tester/adblock_report.json
  (appended so you keep a history).

This script uses only the Python standard library – no extra
packages are required, making it perfect for a fresh Termux install.
"""

import sys
import json
import urllib.request
from pathlib import Path
from html.parser import HTMLParser

# -------------------------------------------------
#  HTML‑parsing helper
# -------------------------------------------------
class _AdBlockHTMLParser(HTMLParser):
    """
    Very small state‑machine parser that looks for:
      • the overall score line (e.g. “95 points out of 100”)
      • the service headings (AdBlock, uBlock Origin, …)
      • each check result (✅ / ⚠️ / 🏳️)
    """
    def __init__(self):
        super().__init__()
        self.in_score = False
        self.in_service = False
        self.score = None
        self.services = []          # list of service names
        self.current_service = None
        self.checks = {}            # {service: [{label, status}]}
        self._buffer = ""

    def handle_starttag(self, tag, attrs):
        # Score line is inside a <strong> that contains “points”
        if tag == "strong":
            self.in_score = True
        # Service names appear in <h2> or <h3> that contain “AdBlock”
        if tag in ("h2", "h3"):
            self.in_service = True
        # Individual result symbols are inside <span> elements
        if tag == "span":
            self._buffer = ""

    def handle_endtag(self, tag):
        if tag == "strong" and self.in_score:
            self.in_score = False
        if tag in ("h2", "h3") and self.in_service:
            self.in_service = False
        if tag == "span" and self._buffer:
            # Store the symbol (✅, ⚠️, 🏳️) together with the preceding text
            symbol = self._buffer.strip()
            if symbol:
                # The preceding text (the check description) is already in
                # self._last_desc from handle_data()
                if hasattr(self, "_last_desc"):
                    desc = self._last_desc.strip()
                    entry = {"label": desc, "status": symbol}
                    self.checks.setdefault(self.current_service, []).append(entry)
            self._buffer = ""

    def handle_data(self, data):
        # Capture the numeric score
        if self.in_score and "points" in data.lower():
            # Typical format: “95 points out of 100”
            parts = data.strip().split()
            try:
                self.score = int(parts[0])
            except Exception:
                pass
        # Capture service name
        if self.in_service and ("adblock" in data.lower() or
                               "uBlock" in data or
                               "Ghostery" in data or
                               "AdGuard" in data or
                               "Total" in data):
            name = data.strip()
            self.services.append(name)
            self.current_service = name
        # Store the description that appears just before a result symbol.
        # The parser sees the description first, then the <span> with the
        # symbol, so we keep it temporarily.
        self._last_desc = data

# -------------------------------------------------
#  Core functions
# -------------------------------------------------
def fetch_page(url: str) -> str | None:
    """Return the raw HTML of *url* or None on error."""
    try:
        with urllib.request.urlopen(url) as resp:
            return resp.read().decode(errors="ignore")
    except Exception as e:
        print(f"❌  Could not download page: {e}")
        return None


def parse_html(html: str) -> dict:
    parser = _AdBlockHTMLParser()
    parser.feed(html)
    return {
        "score": parser.score,
        "services": parser.services,
        "checks": parser.checks,
    }


def colour(text: str, code: int) -> str:
    """Wrap *text* in an ANSI colour code."""
    return f"\033[{code}m{text}\033[0m"


def print_summary(data: dict) -> None:
    print(colour("\n=== AdBlock‑Tester Summary ===\n", 1))

    # Overall score
    sc = data.get("score")
    if sc is not None:
        colour_code = 32 if sc >= 90 else 33 if sc >= 70 else 31
        print(f"Overall score: {colour(str(sc), colour_code)}/100")
    else:
        print("Overall score: " + colour("unknown", 33))

    # Services detected
    svcs = data.get("services", [])
    if svcs:
        print("\nDetected ad‑blockers / services:")
        for s in svcs:
            print("  • " + colour(s, 36))
    else:
        print("\nNo services detected.")

    # Individual checks
    print("\nIndividual check results:")
    checks = data.get("checks", {})
    for svc, items in checks.items():
        print(colour(f"\n{svc}:", 35))
        for it in items:
            label = it["label"]
            status = it["status"]
            # Map symbols to colours
            if "✅" in status:
                col = 32
            elif "⚠️" in status:
                col = 33
            else:
                col = 31
            print(f"  {label.ljust(30)} {colour(status, col)}")
    print()


def save_report(data: dict, path: Path) -> None:
    """Append a JSON entry with a timestamp to the log file."""
    entry = {
        "timestamp": int(Path().stat().st_mtime),  # current epoch
        "score": data.get("score"),
        "services": data.get("services"),
        "checks": data.get("checks"),
    }
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists():
        with path.open("r+", encoding="utf-8") as f:
            try:
                logs = json.load(f)
            except json.JSONDecodeError:
                logs = []
            logs.append(entry)
            f.seek(0)
            json.dump(logs, f, indent=2)
    else:
        with path.open("w", encoding="utf-8") as f:
            json.dump([entry], f, indent=2)


def main() -> int:
    # URL of the public tester – change if the site moves
    url = "https://adblocktester.com/"   # <-- replace with the exact page if needed

    html = fetch_page(url)
    if not html:
        return 1

    data = parse_html(html)

    print_summary(data)

    # Store a permanent JSON log under ~/.adblock_tester/
    log_path = Path.home() / ".adblock_tester" / "adblock_report.json"
    save_report(data, log_path)

    print(colour(f"Report saved to {log_path}\n", 36))
    return 0


if __name__ == "__main__":
    sys.exit(main())
