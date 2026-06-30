# Password Strength Checker

A command-line tool that evaluates password strength using **length analysis,
character-class detection (via regex), dictionary-attack modeling, and
crack-time estimation**.

Unlike basic "does it have a symbol?" checkers, this tool reflects how
passwords are actually attacked — with wordlists first, brute force second —
and reports a realistic time-to-crack rather than a vanity score.

```
  Password Strength Report
  --------------------------------
  Length        : 17 characters
  Strength      : [########] Strong (8/8)
  Crack time    : 6.6e+15 years
  Character set :
      [+] lowercase
      [+] uppercase
      [+] digit
      [+] symbol
```

## Why this design

| Decision | Reasoning |
|---|---|
| **Length weighted highest** | Each added character expands the search space exponentially — far more than adding one symbol. Reflects current NIST guidance. |
| **Dictionary check first** | Real attackers try common-password wordlists before brute force. A common password is rated Weak no matter how "complex" it looks. |
| **Crack-time estimate** | Translates an abstract score into a concrete risk figure (`instantly`, `10 seconds`, `6.6e+15 years`). |
| **Stated threat model** | Estimates assume an offline attack on a fast unsalted hash at 10 billion guesses/sec — a deliberate worst case. |

## Usage

```bash
python cli.py                  # hidden interactive prompt
python cli.py "mypassword"     # check directly
echo "mypassword" | python cli.py
```

## Run the tests

```bash
python tests/test_strength.py
```

## Project structure

```
password-checker/
├── src/strength.py      # pure engine: scoring, regex, crack-time math
├── cli.py               # terminal interface (input + display only)
├── tests/test_strength.py
└── README.md
```

The engine (`src/strength.py`) does no input/output — it only returns data.
That separation means the same logic could drive a web API or GUI unchanged.

## Known limitations

- The embedded wordlist is a small sample. Production use would load a full
  list such as `rockyou.txt` (~14M entries).
- Crack-time math assumes a fast hash; passwords stored with bcrypt/argon2
  resist cracking far longer, so real-world safety is usually better than shown.
- This tool *evaluates* passwords; it does not store or transmit them.

## What I learned

Regular expressions, separation of logic from interface, writing a test suite
from scratch, and — most importantly — that password security is about
**unpredictability and search space**, not surface-level complexity.

---
*Built as part of an ethical-hacking course. Defensive security tooling.*
