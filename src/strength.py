"""
strength.py — the password-strength engine.

Pure logic: no printing, no input. Everything returns data.
This separation means the same engine can power a CLI, a web API,
or a test suite without changes.

Threat model assumed for crack-time estimates:
    Offline attack against a FAST, unsalted hash (e.g. SHA-1),
    at 10 billion guesses/second. This is a deliberately pessimistic
    worst case. A password stored with bcrypt/argon2 would be far
    slower to crack, so real-world safety is usually better than shown.
"""

import re

# Small embedded sample. A production tool would load a real wordlist
# (e.g. rockyou.txt, ~14 million entries) into this set.
COMMON_PASSWORDS = {
    "password", "123456", "123456789", "qwerty", "abc123", "111111",
    "iloveyou", "admin", "welcome", "monkey", "dragon", "letmein",
    "000000", "qwerty123", "password1", "12345678", "sunshine",
    "princess", "football", "1q2w3e4r", "passw0rd",
}

COMMON_PATTERNS = ["1234", "2345", "3456", "abcd", "qwer", "asdf", "0000", "1111"]

GUESSES_PER_SECOND = 10_000_000_000


def check_character_types(password):
    """Return a dict of which character classes are present."""
    return {
        "lowercase": re.search(r"[a-z]", password) is not None,
        "uppercase": re.search(r"[A-Z]", password) is not None,
        "digit":     re.search(r"[0-9]", password) is not None,
        "symbol":    re.search(r"[^A-Za-z0-9]", password) is not None,
    }


def find_weaknesses(password):
    """Return a list of predictability problems (empty list = none found)."""
    problems = []
    lower = password.lower()

    if lower in COMMON_PASSWORDS:
        problems.append("This is one of the most common passwords in the world.")

    for pat in COMMON_PATTERNS:
        if pat in lower:
            problems.append(f"Contains a predictable sequence: '{pat}'.")
            break  # one sequence warning is enough

    if len(set(password)) == 1 and len(password) > 1:
        problems.append("It's a single character repeated.")

    return problems


def pool_size(types):
    """Size of the character pool the password draws from."""
    size = 0
    if types["lowercase"]: size += 26
    if types["uppercase"]: size += 26
    if types["digit"]:     size += 10
    if types["symbol"]:    size += 33
    return size


def humanize_seconds(seconds):
    """Turn raw seconds into a readable phrase."""
    if seconds < 1:
        return "instantly"
    units = [
        ("years", 31_536_000),
        ("days", 86_400),
        ("hours", 3_600),
        ("minutes", 60),
        ("seconds", 1),
    ]
    for name, size in units:
        if seconds >= size:
            value = seconds / size
            if value > 1e9:
                return f"{value:.1e} {name}"
            return f"{value:.0f} {name}"
    return "instantly"


def estimate_crack_time(password, types):
    """Estimate offline crack time under the documented threat model."""
    pool = pool_size(types)
    if pool == 0 or len(password) == 0:
        return "instantly"
    combinations = pool ** len(password)
    seconds = combinations / 2 / GUESSES_PER_SECOND
    return humanize_seconds(seconds)


def evaluate(password):
    """Top-level entry point. Returns a full result dict for one password."""
    length = len(password)
    types = check_character_types(password)

    if length >= 16:   length_points = 4
    elif length >= 12: length_points = 3
    elif length >= 8:  length_points = 2
    elif length >= 4:  length_points = 1
    else:              length_points = 0

    variety_points = sum(types.values())
    total = length_points + variety_points

    weaknesses = find_weaknesses(password)
    if weaknesses:
        total = min(total, 1)  # one fatal flaw overrides everything

    if total <= 2:   verdict = "Weak"
    elif total <= 4: verdict = "Fair"
    elif total <= 6: verdict = "Good"
    else:            verdict = "Strong"

    return {
        "length": length,
        "score": total,
        "max": 8,
        "verdict": verdict,
        "types": types,
        "weaknesses": weaknesses,
        "crack_time": estimate_crack_time(password, types),
    }
