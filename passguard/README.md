# PassGuard

A beginner-friendly command-line tool, written in Python, that scores a password
out of 100, rates it **Weak / Medium / Strong**, and prints specific tips for every
rule that is missing.

## Legal and ethical note

> Scanning, testing or attacking systems, accounts or passwords that you do **not own**
> or do **not have written permission to test** is **illegal**.
> PassGuard only runs on your own machine, only checks a password you type in yourself,
> and never stores or transmits it. Use it for learning and for improving your own passwords.

## Features

- Scores passwords on length, lowercase, uppercase, digits and symbols
- Rates the result as Weak, Medium or Strong
- Gives a clear tip for each missing rule (e.g. "Add at least one symbol")
- Detects predictable patterns: repeated characters (`aaa`), sequences (`abc`, `123`, `qwe`)
  and repeated blocks (`aB3$aB3$`)
- Reads the password with `getpass`, so it is **not shown on screen** while typing
- Never prints or saves the password - only the score and tips
- Stretch goal: passwords found in `common_passwords.txt` - or easy variations of them such as
  `Password123` or `P@ssw0rd!` - are rated Weak immediately

## How scoring works

| Rule | Points |
|------|--------|
| Length (under 8 = 2 per character, 8-11 = 25, 12-15 = 32, 16+ = 40) | up to 40 |
| Lowercase letter | 15 |
| Uppercase letter | 15 |
| Digit | 15 |
| Symbol (any non-letter, non-digit character, including spaces) | 15 |
| Each predictable pattern found (repeat or sequence) | -20 |

- **Strong**: score 80 or more **and** at least 12 characters (or a 20+ character passphrase scoring 70+)
- **Medium**: score 50-79
- **Weak**: below 50, or the password is (or is based on) a common password (score capped at 20)

## Setup

```bash
git clone https://github.com/<your-username>/passguard.git
cd passguard
python -m venv venv
# Windows:        venv\Scripts\activate
# Linux / macOS:  source venv/bin/activate
python passguard.py
```

No third-party packages are needed (only the Python standard library).

## Usage

```bash
python passguard.py          # type a password (hidden)
python passguard.py --demo   # rate built-in SAMPLE passwords (good for demo videos)
python -m unittest -v        # run the automated tests
```

> `getpass` needs a real terminal (CMD, PowerShell, bash). Some editors' built-in consoles
> cannot hide typing; PassGuard shows a warning if that happens.

### Example output

```
Sample: abc123
  Length : 6 characters
  Score  : 20/100
  Rating : Weak
  Tips to make it stronger:
    - This is (or is based on) a very common password - attackers try it first. Choose something unique.
    - Use at least 8 characters (12 or more is better).
    - Add at least one uppercase letter.
    - Add at least one symbol (e.g. ! @ # $ %).
    - Avoid sequences like 'abc', '123' or 'qwe'.

Sample: Sunshine#Beach42
  Length : 16 characters
  Score  : 100/100
  Rating : Strong
  No tips - great password!
```

## Project files

- `passguard.py` - the program
- `test_passguard.py` - automated tests
- `common_passwords.txt` - small list of common passwords (stretch goal)
- `README.md` - this file

## Limitations

PassGuard is a learning project. It uses simple rules and a small wordlist, so it cannot
replace a real password manager or a large breached-password database. A "Strong" rating
means the password passes these rules, not that it is unbreakable.

## Learning resource

[OWASP](https://owasp.org/) - beginner-friendly guidance on password policies.
