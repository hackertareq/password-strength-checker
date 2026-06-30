#!/usr/bin/env python3
"""
cli.py — command-line interface for the password-strength engine.

Usage:
    python cli.py                 # prompts you (input hidden)
    python cli.py "mypassword"    # checks an argument directly
    echo "pw" | python cli.py     # reads from a pipe

The engine lives in src/strength.py — this file only handles
input and display.
"""

import sys
import getpass

sys.path.insert(0, "src")
from strength import evaluate   # noqa: E402


# ANSI color codes for terminal output.
COLORS = {
    "Weak":   "\033[91m",   # red
    "Fair":   "\033[93m",   # yellow
    "Good":   "\033[94m",   # blue
    "Strong": "\033[92m",   # green
}
RESET = "\033[0m"
BOLD = "\033[1m"


def get_password():
    """Get the password from an argument, a pipe, or a hidden prompt."""
    if len(sys.argv) > 1:
        return sys.argv[1]
    if not sys.stdin.isatty():        # input is being piped in
        return sys.stdin.readline().rstrip("\n")
    return getpass.getpass("Enter password to test (input hidden): ")


def bar(score, maximum):
    """A simple text strength bar, e.g. [#####---]."""
    filled = round(score / maximum * 8)
    return "[" + "#" * filled + "-" * (8 - filled) + "]"


def main():
    pw = get_password()
    if not pw:
        print("No password provided.")
        return

    r = evaluate(pw)
    color = COLORS.get(r["verdict"], "")

    print()
    print(f"  {BOLD}Password Strength Report{RESET}")
    print(f"  {'-' * 32}")
    print(f"  Length        : {r['length']} characters")
    print(f"  Strength      : {color}{bar(r['score'], r['max'])} "
          f"{r['verdict']} ({r['score']}/{r['max']}){RESET}")
    print(f"  Crack time    : {r['crack_time']}")
    print(f"  Character set :")
    for name, present in r["types"].items():
        mark = "+" if present else "-"
        print(f"      [{mark}] {name}")
    if r["weaknesses"]:
        print(f"  {COLORS['Weak']}Weaknesses:{RESET}")
        for w in r["weaknesses"]:
            print(f"      ! {w}")
    print()


if __name__ == "__main__":
    main()
