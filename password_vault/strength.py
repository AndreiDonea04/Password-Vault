"""A rough idea of how strong a password is.

This is an estimate and it is worth being plain about what kind. It counts how
large the pool of characters would have to be to contain this password, and how
many guesses that pool implies. That is the right answer for a password made by
the generator in this program, and a flattering one for a password chosen by a
person: "Password123!" draws on the same pool as a random twelve-character
string and is nothing like as hard to guess, because nobody guessing would work
through the pool in order.

The obvious few patterns are knocked down for that reason. It still cannot tell
that a word is in a dictionary - doing that properly means shipping the
dictionary - so a good score here means "not obviously weak" rather than
"strong".
"""

import math
import re
import string
from dataclasses import dataclass

from .generator import SYMBOLS


@dataclass(frozen=True)
class Strength:
    """What was made of a password."""

    bits: float
    label: str
    #: 0 to 4, for a bar on the screen.
    score: int
    notes: tuple = ()

    @property
    def is_weak(self) -> bool:
        return self.score <= 1


def _pool_size(password: str) -> int:
    """How many different characters a password like this could be drawn from."""
    size = 0
    if any(c in string.ascii_lowercase for c in password):
        size += 26
    if any(c in string.ascii_uppercase for c in password):
        size += 26
    if any(c in string.digits for c in password):
        size += 10
    if any(c in SYMBOLS for c in password):
        size += len(SYMBOLS)
    # Anything else: spaces, accented letters, symbols outside the usual set.
    others = {c for c in password
              if c not in string.ascii_letters + string.digits + SYMBOLS}
    return size + len(others)


def _penalties(password: str):
    """The patterns worth knocking a password down for, and by how much."""
    found = []
    lowered = password.lower()

    if len(set(password)) <= max(2, len(password) // 4):
        found.append(("It repeats the same few characters.", 0.5))
    if re.search(r"(.)\1{2,}", password):
        found.append(("It has a character three or more times in a row.", 0.15))
    if re.search(r"(?:abc|bcd|cde|def|xyz|012|123|234|345|456|567|678|789)", lowered):
        found.append(("It holds a run like 123 or abc.", 0.2))
    if re.search(r"(?:qwerty|asdf|zxcv|password|admin|letmein|welcome)", lowered):
        found.append(("It holds something that is on every guessing list.", 0.6))
    if re.fullmatch(r"[a-z]+\d{1,4}[!?.]?", lowered):
        found.append(("Word, then digits, is the first shape anyone tries.", 0.35))
    return found


def estimate(password: str) -> Strength:
    """How strong that password looks."""
    if not password:
        return Strength(0.0, "empty", 0, ("There is no password.",))

    pool = _pool_size(password)
    bits = len(password) * math.log2(pool) if pool > 1 else 0.0

    notes = []
    for message, share in _penalties(password):
        bits *= (1 - share)
        notes.append(message)

    if bits < 28:
        label, score = "very weak", 0
    elif bits < 40:
        label, score = "weak", 1
    elif bits < 60:
        label, score = "reasonable", 2
    elif bits < 80:
        label, score = "strong", 3
    else:
        label, score = "very strong", 4

    if len(password) < 8:
        notes.append("Fewer than eight characters is short whatever else it holds.")
        score = min(score, 1)
        label = "weak" if score == 1 else "very weak"

    return Strength(round(bits, 1), label, score, tuple(notes))


def bar(strength: Strength, width: int = 20) -> str:
    """A bar for the console: [#####...............]"""
    filled = int(round(width * strength.score / 4))
    return "[" + "#" * filled + "." * (width - filled) + "]"
