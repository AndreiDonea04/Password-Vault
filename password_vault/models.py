"""What one entry of the vault is.

A Credential is the decrypted form: it holds the password as text, because the
window has to be able to show it. It exists only while the program is running.
What is written to the file is the encrypted form, and that happens in the
repository, not here.
"""

from dataclasses import dataclass, field, replace
from datetime import datetime
from typing import Optional

from . import validation


@dataclass(frozen=True)
class Credential:
    """One site, one user name, one password, and anything worth remembering.

    The class is frozen, so an entry is never quietly changed underneath the
    part of the program holding it. Editing means asking for a copy with the
    fields that changed, which is what `edited` does.
    """

    site: str
    username: str
    password: str
    notes: str = ""
    id: Optional[int] = None
    created_at: str = field(default="")
    updated_at: str = field(default="")

    def __post_init__(self) -> None:
        # Written through object.__setattr__ because the class is frozen; this
        # is the one place allowed to do it, while the entry is being built.
        object.__setattr__(self, "site", validation.check_site(self.site))
        object.__setattr__(self, "username", validation.check_username(self.username))
        object.__setattr__(self, "password", validation.check_password(self.password))
        object.__setattr__(self, "notes", validation.check_notes(self.notes))

    # --- what it looks like ------------------------------------------------

    def __repr__(self) -> str:
        """Never prints the password.

        A repr ends up in log files, in tracebacks and in the debugger, and a
        password manager that writes its passwords into a traceback has given
        the game away. The length is shown instead, which is enough to tell
        whether a value is there.
        """
        return (f"Credential(id={self.id!r}, site={self.site!r}, "
                f"username={self.username!r}, password=<{len(self.password)} characters>, "
                f"notes=<{len(self.notes)} characters>)")

    @property
    def label(self) -> str:
        """The one line the lists show: `github.com  (andrei)`."""
        return f"{self.site}  ({self.username})"

    @property
    def masked_password(self) -> str:
        """Dots, as many as the password is long, for a list that is on screen
        while somebody else is in the room."""
        return "*" * len(self.password)

    # --- changing one ------------------------------------------------------

    def edited(self, **changes) -> "Credential":
        """A copy with those fields changed and the rest as they were.

        Every field goes through the checks again on the way, because the copy
        is built through the constructor.
        """
        unknown = set(changes) - {"site", "username", "password", "notes"}
        if unknown:
            raise TypeError(f"An entry has no field called {', '.join(sorted(unknown))}.")
        return replace(self, **changes)


def now_stamp() -> str:
    """The moment, written the way the vault records it."""
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")
