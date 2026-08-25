"""The vault as one object: the file, the master password and the entries.

Both the window and the console menu talk to this class and to nothing below
it. That is what keeps them honest: neither of them holds a cipher, neither of
them writes SQL, and neither of them can reach an entry while the vault is
locked, because every method that touches an entry goes through the same guard.

The locked state is the whole point of the class. Before `unlock` there is no
key anywhere in the program, so there is nothing to leak and nothing to be
found by looking at the running process. After `lock` the key is dropped again.
"""

import functools
import time
from pathlib import Path
from typing import List, Optional

from .crypto import VaultCipher
from .database import VaultDatabase
from .errors import BackupError, MasterPasswordError, VaultLockedError
from .exporter import BackupExporter
from .master import MasterPassword
from .models import Credential
from .paths import VAULT_FILE
from .repository import CredentialRepository
from .validation import check_master_password


def requires_unlocked(method):
    """Refuses to run the method while the vault is locked.

    Every way of reaching an entry is marked with this, so there is one list of
    the doors and it is easy to see that none of them was left off.
    """

    @functools.wraps(method)
    def guarded(self, *arguments, **keywords):
        if self.is_locked:
            raise VaultLockedError(
                f"The vault is locked. Unlock it before calling {method.__name__}().")
        return method(self, *arguments, **keywords)

    return guarded


class Vault:
    """One vault file, locked or unlocked."""

    def __init__(self, path: Path = VAULT_FILE) -> None:
        self.path = Path(path)
        self._database = VaultDatabase(self.path)
        self._master = MasterPassword(self._database)
        self._cipher: Optional[VaultCipher] = None
        self._repository: Optional[CredentialRepository] = None
        self._backups = BackupExporter()
        self._last_used = time.monotonic()

    # --- what state it is in -----------------------------------------------

    @property
    def is_locked(self) -> bool:
        return self._cipher is None

    @property
    def is_new(self) -> bool:
        """True when no master password has been set up yet."""
        return not self._master.is_set()

    def created_at(self) -> Optional[str]:
        meta = self._master.read_meta()
        return meta.created_at if meta else None

    # --- opening and closing -----------------------------------------------

    def create(self, master_password: str) -> None:
        """Sets the master password of a new vault and leaves it unlocked."""
        self._use(self._master.create(master_password))

    def unlock(self, master_password: str) -> None:
        """Opens the vault, or raises MasterPasswordError."""
        self._use(self._master.unlock(master_password))

    def lock(self) -> None:
        """Drops the key.

        Python gives no way to be certain the key is gone from memory - strings
        and bytes are immutable, and the garbage collector moves things about -
        so this is not a promise that nothing is left in the process. It is a
        promise that the program itself has no way to reach an entry again
        without the master password.
        """
        self._cipher = None
        self._repository = None

    def close(self) -> None:
        self.lock()
        self._database.close()

    def __enter__(self) -> "Vault":
        return self

    def __exit__(self, *exception) -> None:
        self.close()

    def _use(self, cipher: VaultCipher) -> None:
        self._cipher = cipher
        self._repository = CredentialRepository(self._database, cipher)
        self.touch()

    # --- locking itself after a while --------------------------------------

    def touch(self) -> None:
        """Notes that the vault has just been used."""
        self._last_used = time.monotonic()

    def idle_seconds(self) -> float:
        return time.monotonic() - self._last_used

    def lock_if_idle(self, after_seconds: float) -> bool:
        """Locks the vault if it has been sitting untouched that long.

        A vault left open on a screen is the way a password manager most often
        gives everything away, and it is the one risk the encryption does
        nothing about.
        """
        if after_seconds <= 0 or self.is_locked:
            return False
        if self.idle_seconds() >= after_seconds:
            self.lock()
            return True
        return False

    # --- the entries -------------------------------------------------------

    @requires_unlocked
    def add(self, site: str, username: str, password: str, notes: str = "") -> Credential:
        self.touch()
        return self._repository.add(
            Credential(site=site, username=username, password=password, notes=notes))

    @requires_unlocked
    def all(self) -> List[Credential]:
        self.touch()
        return self._repository.all()

    @requires_unlocked
    def get(self, entry_id: int) -> Credential:
        self.touch()
        return self._repository.get(entry_id)

    @requires_unlocked
    def find(self, entry_id: int) -> Optional[Credential]:
        self.touch()
        return self._repository.find(entry_id)

    @requires_unlocked
    def search(self, needle: str) -> List[Credential]:
        self.touch()
        return self._repository.search(needle)

    @requires_unlocked
    def update(self, credential: Credential) -> Credential:
        self.touch()
        return self._repository.update(credential)

    @requires_unlocked
    def delete(self, entry_id: int) -> None:
        self.touch()
        self._repository.delete(entry_id)

    @requires_unlocked
    def count(self) -> int:
        return self._repository.count()

    # --- the master password -----------------------------------------------

    @requires_unlocked
    def change_master_password(self, current: str, new_password: str) -> int:
        """Sets a new master password and writes every entry again under it.

        The current password is asked for again even though the vault is
        already open, because an open vault on an unattended screen should not
        be enough to lock the owner out of it.

        The new salt, the new verifier and every re-encrypted entry are written
        in one transaction. If anything fails part way, the file is left
        exactly as it was and the old password still opens it.
        """
        self._master.unlock(current)  # raises if it is not the current one
        check_master_password(new_password)  # before a single row is touched

        with self._database.transaction() as connection:
            new_cipher = self._master.replace_on(connection, new_password)
            changed = self._repository.reencrypt_all(new_cipher, connection)

        self._use(new_cipher)
        return changed

    # --- backups -----------------------------------------------------------

    @requires_unlocked
    def export_backup(self, path: Path, password: str) -> int:
        """Writes every entry to an encrypted text file."""
        self.touch()
        return self._backups.export(self.all(), path, password)

    @requires_unlocked
    def import_backup(self, path: Path, password: str, skip_existing: bool = True):
        """Reads a backup in, and hands back how many were added and skipped.

        Nothing already in the vault is overwritten. An entry whose site and
        user name are already there is skipped, so restoring a backup over a
        vault that has been used since cannot quietly replace a newer password
        with an older one.
        """
        from .errors import DuplicateEntryError

        self.touch()
        entries = self._backups.load(path, password)
        added = 0
        skipped = 0
        for entry in entries:
            try:
                self._repository.add(entry)
                added += 1
            except DuplicateEntryError:
                if not skip_existing:
                    raise BackupError(
                        f"{entry.username} on {entry.site} is already in the vault.")
                skipped += 1
        return added, skipped
