"""Every error the program raises on purpose.

They all come from VaultError, so the window and the menu each catch that one
type and show the message, instead of a traceback landing in front of the user.
The subclasses exist for the places that have to tell the cases apart.
"""


class VaultError(Exception):
    """Base of every error this program raises on purpose."""


class ValidationError(VaultError):
    """A field does not hold a value that is allowed."""

    def __init__(self, field: str, message: str) -> None:
        super().__init__(message)
        self.field = field


class MasterPasswordError(VaultError):
    """The master password was refused, or there is none set yet."""


class VaultLockedError(VaultError):
    """Something asked for an entry while the vault was still locked.

    This is a mistake in the program rather than something the user did, and it
    is worth its own class so that it is never mistaken for a wrong password.
    """


class EntryNotFoundError(VaultError):
    """No entry with that id is in the vault."""

    def __init__(self, entry_id: int) -> None:
        super().__init__(f"No entry with id {entry_id} is in the vault.")
        self.entry_id = entry_id


class DuplicateEntryError(VaultError):
    """That site and user name are already in the vault together."""


class StorageError(VaultError):
    """The vault file could not be opened, read or written."""


class DecryptionError(VaultError):
    """A stored value would not decrypt.

    Either the file has been damaged or edited, or it was written under a
    different master password. Both mean the value cannot be shown.
    """


class BackupError(VaultError):
    """A backup could not be written, or could not be read back."""
