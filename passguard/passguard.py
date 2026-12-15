"""
PassGuard - a command-line password strength checker.

Scores a password out of 100, rates it Weak / Medium / Strong and prints
specific tips for every rule that is missing.

The password is read with getpass (not shown on screen) and is NEVER
printed or saved. Only the score and the tips are shown.

Run:
    python passguard.py          # type a password (hidden)
    python passguard.py --demo   # rate built-in SAMPLE passwords (for demo videos)
"""

import getpass
import string
import sys
import warnings
from pathlib import Path

COMMON_FILE = Path(__file__).with_name("common_passwords.txt")

# Used if common_passwords.txt is missing.
FALLBACK_COMMON = {
    "123456", "password", "12345678", "qwerty", "abc123", "111111",
    "123456789", "letmein", "admin", "welcome", "iloveyou", "monkey",
}

# Points: length is worth up to 40, each of the 4 character types is worth 15.
MAX_LENGTH_POINTS = 40
TYPE_POINTS = 15
PATTERN_PENALTY = 20          # taken off for each predictable pattern found
COMMON_SCORE_CAP = 20         # common passwords can never score above this
MIN_LENGTH_FOR_STRONG = 12
PASSPHRASE_LENGTH = 20        # very long passwords can be Strong with a lower score

# Keyboard / alphabet / number runs that attackers try first.
SEQUENCES = [
    "abcdefghijklmnopqrstuvwxyz",
    "0123456789",
    "qwertyuiop", "asdfghjkl", "zxcvbnm",
]

# Common "leet speak" swaps (P@ssw0rd -> password).
LEET = str.maketrans({"@": "a", "4": "a", "0": "o", "3": "e",
                      "$": "s", "5": "s", "7": "t", "1": "i", "!": "i"})


# ---------- individual checks (each returns a score) ----------

def check_length(pw):
    """Score 0-40 based on how long the password is."""
    n = len(pw)
    if n < 8:
        return n * 2          # 0-14: too short
    if n < 12:
        return 25             # acceptable
    if n < 16:
        return 32             # good
    return MAX_LENGTH_POINTS  # 16+ is excellent


def check_lowercase(pw):
    return TYPE_POINTS if any(c.islower() for c in pw) else 0


def check_uppercase(pw):
    return TYPE_POINTS if any(c.isupper() for c in pw) else 0


def check_digits(pw):
    return TYPE_POINTS if any(c.isdigit() for c in pw) else 0


def check_symbols(pw):
    """Any character that is not a letter or digit (symbols, spaces...) counts."""
    return TYPE_POINTS if any(not c.isalnum() for c in pw) else 0


# ---------- predictable-pattern checks (return True if a weakness is found) ----------

def has_repeated_chars(pw):
    """3 or more of the same character in a row, e.g. 'aaa' or '111'."""
    return any(pw[i] == pw[i + 1] == pw[i + 2] for i in range(len(pw) - 2))


def has_sequence(pw):
    """3+ characters in a row from a run like abc, 123 or qwe (forwards or backwards)."""
    low = pw.lower()
    for seq in SEQUENCES:
        for run in (seq, seq[::-1]):
            for i in range(len(run) - 2):
                if run[i:i + 3] in low:
                    return True
    return False


def has_repeated_block(pw):
    """The whole password is one short block repeated, e.g. 'aB3$aB3$aB3$'."""
    n = len(pw)
    for size in range(1, n // 2 + 1):
        if n % size == 0 and pw[:size] * (n // size) == pw:
            return True
    return False


def pattern_problems(pw):
    """Return a list of tips, one per predictable pattern found."""
    problems = []
    if has_repeated_block(pw):
        problems.append("Do not repeat the same block of characters - it is easy to guess.")
    elif has_repeated_chars(pw):
        problems.append("Avoid repeating the same character 3 or more times in a row (like 'aaa').")
    if has_sequence(pw):
        problems.append("Avoid sequences like 'abc', '123' or 'qwe'.")
    return problems


# ---------- stretch goal: common password list ----------

def load_common_passwords():
    """Load the common-password list (lowercase). Falls back to a tiny built-in set."""
    try:
        with open(COMMON_FILE, encoding="utf-8") as f:
            words = {line.strip().lower() for line in f if line.strip()}
        return words or FALLBACK_COMMON
    except OSError:
        return FALLBACK_COMMON


def is_common(pw, common):
    """True if the password, or an easy variation of it, is a known common password.

    Catches 'Password', 'password123', 'P@ssw0rd!' and similar tricks.
    """
    low = pw.lower()
    stripped = low.rstrip(string.digits + string.punctuation)
    candidates = {low, stripped, low.translate(LEET), stripped.translate(LEET)}
    for item in list(candidates):
        candidates.add(item.rstrip(string.digits + string.punctuation))
    return any(len(c) >= 3 and c in common for c in candidates)


# ---------- combining everything ----------

def total_score(pw):
    """Points for length and character types, minus a penalty for each pattern."""
    points = (
        check_length(pw)
        + check_lowercase(pw)
        + check_uppercase(pw)
        + check_digits(pw)
        + check_symbols(pw)
    )
    points -= PATTERN_PENALTY * len(pattern_problems(pw))
    return max(0, min(100, points))


def rate(pw, common):
    """Return (score, label). Common passwords are always Weak."""
    score = total_score(pw)
    if is_common(pw, common):
        return min(score, COMMON_SCORE_CAP), "Weak"
    if score >= 80 and len(pw) >= MIN_LENGTH_FOR_STRONG:
        return score, "Strong"
    if len(pw) >= PASSPHRASE_LENGTH and score >= 70:
        return score, "Strong"          # long passphrase with no weak patterns
    if score >= 50:
        return score, "Medium"
    return score, "Weak"


def get_tips(pw, common):
    """Return a list of specific tips for every missing rule."""
    tips = []
    if is_common(pw, common):
        tips.append("This is (or is based on) a very common password - attackers try it first. Choose something unique.")
    if len(pw) < 8:
        tips.append("Use at least 8 characters (12 or more is better).")
    elif len(pw) < MIN_LENGTH_FOR_STRONG:
        tips.append(f"Make it at least {MIN_LENGTH_FOR_STRONG} characters long to reach Strong.")
    if not check_lowercase(pw):
        tips.append("Add at least one lowercase letter.")
    if not check_uppercase(pw):
        tips.append("Add at least one uppercase letter.")
    if not check_digits(pw):
        tips.append("Add at least one digit.")
    if not check_symbols(pw):
        tips.append("Add at least one symbol (e.g. ! @ # $ %).")
    tips.extend(pattern_problems(pw))
    return tips


def report(pw, common):
    """Print only the score, rating and tips - never the password itself."""
    score, label = rate(pw, common)
    print(f"  Length : {len(pw)} characters")
    print(f"  Score  : {score}/100")
    print(f"  Rating : {label}")
    tips = get_tips(pw, common)
    if tips:
        print("  Tips to make it stronger:")
        for tip in tips:
            print(f"    - {tip}")
    else:
        print("  No tips - great password!")


def run_demo(common):
    """Rate SAMPLE passwords only (never use your real passwords here)."""
    samples = ["abc123", "password", "Hello2024", "Qwerty123!@#",
               "Sunshine#Beach42", "Tr!ckyHorse$Battery-9"]
    print("PassGuard demo (sample passwords only)\n")
    for pw in samples:
        print(f"Sample: {pw}")
        report(pw, common)
        print()


def read_password():
    """Read a password without showing it. Warn if the terminal cannot hide input."""
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        pw = getpass.getpass("Enter a password to check: ")
    if any(issubclass(w.category, getpass.GetPassWarning) for w in caught):
        print("\nWarning: this terminal cannot hide typing. Run PassGuard in a "
              "normal terminal (CMD, PowerShell, bash) and use sample passwords only.")
    return pw


def main():
    common = load_common_passwords()

    if "--demo" in sys.argv:
        run_demo(common)
        return

    print("=== PassGuard - Password Strength Checker ===")
    print("Your password is hidden while you type and is never saved.\n")
    try:
        pw = read_password()
    except (KeyboardInterrupt, EOFError):
        print("\nCancelled.")
        return

    if not pw:
        print("No password entered.")
        return

    print()
    report(pw, common)


if __name__ == "__main__":
    main()
