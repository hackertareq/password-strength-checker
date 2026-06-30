"""
test_strength.py — tests for the engine.

Run with:  python tests/test_strength.py
Each test is a function that asserts an expected outcome.
If nothing prints an error, everything passed.
"""

import sys
sys.path.insert(0, "src")
from strength import evaluate, check_character_types, find_weaknesses


def test_common_password_is_weak():
    r = evaluate("password")
    assert r["verdict"] == "Weak", r
    assert r["weaknesses"], "should flag a common password"


def test_short_complex_is_not_strong():
    # All four types but only 5 chars — must not be Strong.
    r = evaluate("P@ss1")
    assert r["verdict"] != "Strong", r


def test_long_passphrase_is_strong_ish():
    r = evaluate("correcthorsebatterystaple")
    assert r["score"] >= 5, r


def test_character_types_detected():
    t = check_character_types("aB3$")
    assert all(t.values()), t


def test_repeated_char_flagged():
    assert find_weaknesses("aaaaaa"), "repeated char should be a weakness"


def test_empty_password():
    r = evaluate("")
    assert r["verdict"] == "Weak", r
    assert r["crack_time"] == "instantly", r


def run_all():
    tests = [v for k, v in globals().items() if k.startswith("test_")]
    passed = 0
    for t in tests:
        try:
            t()
            print(f"  PASS  {t.__name__}")
            passed += 1
        except AssertionError as e:
            print(f"  FAIL  {t.__name__}: {e}")
    print(f"\n{passed}/{len(tests)} tests passed.")


if __name__ == "__main__":
    run_all()
