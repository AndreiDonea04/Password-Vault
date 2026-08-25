"""Making up strong passwords.

Every random choice here comes from `secrets`, which draws on the operating
system's own source of randomness. The `random` module would look identical and
be useless for this: it is built to be repeatable, and a password somebody else
can reproduce is not a password.
"""

import secrets
import string
from dataclasses import dataclass

from .errors import ValidationError

#: Characters that look like one another in most fonts. They can be left out
#: for a password that has to be read off a screen and typed on a phone.
AMBIGUOUS = "Il1O0oS5B8|`'\""

#: Punctuation that sites tend to accept. The full set of printable symbols
#: includes several that break a shell command or a CSV file if the password is
#: ever pasted somewhere unforgiving.
SYMBOLS = "!@#$%^&*()-_=+[]{};:,.?/"

MIN_LENGTH = 4
MAX_LENGTH = 128
DEFAULT_LENGTH = 20


@dataclass(frozen=True)
class GeneratorSettings:
    """What kind of password is wanted."""

    length: int = DEFAULT_LENGTH
    lowercase: bool = True
    uppercase: bool = True
    digits: bool = True
    symbols: bool = True
    avoid_ambiguous: bool = False

    def __post_init__(self) -> None:
        if not isinstance(self.length, int) or isinstance(self.length, bool):
            raise ValidationError("length", "The length has to be a whole number.")
        if not MIN_LENGTH <= self.length <= MAX_LENGTH:
            raise ValidationError(
                "length",
                f"The length has to be between {MIN_LENGTH} and {MAX_LENGTH}.")
        if not any((self.lowercase, self.uppercase, self.digits, self.symbols)):
            raise ValidationError(
                "characters", "At least one kind of character has to be allowed.")

    def groups(self):
        """The character sets that were asked for, one list per kind.

        They are kept apart rather than merged, because the generator promises
        one character from each kind and cannot keep that promise from a single
        pooled string.
        """
        chosen = []
        if self.lowercase:
            chosen.append(string.ascii_lowercase)
        if self.uppercase:
            chosen.append(string.ascii_uppercase)
        if self.digits:
            chosen.append(string.digits)
        if self.symbols:
            chosen.append(SYMBOLS)

        if self.avoid_ambiguous:
            chosen = ["".join(c for c in group if c not in AMBIGUOUS) for group in chosen]
            chosen = [group for group in chosen if group]
            if not chosen:
                raise ValidationError(
                    "characters",
                    "Nothing is left once the look-alike characters are removed.")

        # There is no check here that the password is long enough to hold one
        # character of every kind, because it cannot fail to be: there are four
        # kinds at most and MIN_LENGTH is four. Anyone adding a fifth kind has
        # to raise MIN_LENGTH with it.
        return chosen


class PasswordGenerator:
    """Builds passwords to those settings."""

    def __init__(self, settings: GeneratorSettings = None) -> None:
        self.settings = settings or GeneratorSettings()

    def generate(self) -> str:
        """One password, holding at least one character of every kind asked for.

        The rule about one of each is there because sites insist on it. It does
        cost a little of the randomness, since the first characters are not
        drawn from the whole pool, but at these lengths the loss is far smaller
        than the nuisance of a password a site then refuses.
        """
        groups = self.settings.groups()
        pool = "".join(groups)

        characters = [secrets.choice(group) for group in groups]
        characters += [secrets.choice(pool)
                       for _ in range(self.settings.length - len(groups))]

        # Otherwise the first characters would always be one of each kind, in
        # the same order, every single time.
        self._shuffle(characters)
        return "".join(characters)

    def generate_many(self, count: int) -> list:
        """Several at once, so a person can pick the one they like the look of."""
        if count < 1:
            raise ValidationError("count", "Ask for at least one password.")
        return [self.generate() for _ in range(count)]

    @staticmethod
    def _shuffle(items: list) -> None:
        """Fisher-Yates, drawing each step from `secrets`.

        random.shuffle would be the obvious call and is the wrong one: it uses
        the Mersenne Twister, whose output can be worked out from enough of its
        own past output.
        """
        for index in range(len(items) - 1, 0, -1):
            swap = secrets.randbelow(index + 1)
            items[index], items[swap] = items[swap], items[index]
