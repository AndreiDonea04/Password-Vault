"""Reading and writing entries, with the encryption at the edge.

Every password and every note is encrypted on its way into the database and
decrypted on its way out, and both happen here. Above this class an entry is a
Credential with a readable password; below it, the same entry is two opaque
Fernet tokens. There is nowhere else in the program where a plain password and
the database meet.
"""

import sqlite3
from typing import List, Optional

from .crypto import VaultCipher
from .database import VaultDatabase
from .errors import DuplicateEntryError, EntryNotFoundError
from .models import Credential, now_stamp

COLUMNS = "id, site, username, password, notes, created_at, updated_at"

#: Both LIKE clauses of the search, kept here so the escape character is
#: written once and cannot drift apart between the two halves.
SEARCH_WHERE = r"WHERE site LIKE ? ESCAPE '\' OR username LIKE ? ESCAPE '\'"

ORDER = "ORDER BY site COLLATE NOCASE, username COLLATE NOCASE"


class CredentialRepository:
    """The entries of one unlocked vault."""

    def __init__(self, database: VaultDatabase, cipher: VaultCipher) -> None:
        self._database = database
        self._cipher = cipher

    def rekey(self, cipher: VaultCipher) -> None:
        """Points the repository at a new key, after the master password has
        been changed and every row has been written again."""
        self._cipher = cipher

    # --- turning rows into entries and back --------------------------------

    def _to_credential(self, row: sqlite3.Row) -> Credential:
        return Credential(
            id=row["id"],
            site=row["site"],
            username=row["username"],
            password=self._cipher.decrypt(row["password"]),
            notes=self._cipher.decrypt(row["notes"]) if row["notes"] is not None else "",
            created_at=row["created_at"],
            updated_at=row["updated_at"],
        )

    def _encrypted_fields(self, credential: Credential):
        """The two values that are stored as tokens rather than as text.

        Empty notes are stored as NULL rather than as a token over an empty
        string, so the file does not say "this entry has notes" about an entry
        that has none.
        """
        notes = self._cipher.encrypt(credential.notes) if credential.notes else None
        return self._cipher.encrypt(credential.password), notes

    # --- adding ------------------------------------------------------------

    def add(self, credential: Credential) -> Credential:
        """Writes a new entry and hands it back with the id it was given."""
        password, notes = self._encrypted_fields(credential)
        stamp = now_stamp()
        try:
            cursor = self._database.execute(
                "INSERT INTO credentials "
                "(site, username, password, notes, created_at, updated_at) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                (credential.site, credential.username, password, notes, stamp, stamp),
            )
        except sqlite3.IntegrityError as error:
            raise DuplicateEntryError(
                f"There is already an entry for {credential.username} "
                f"on {credential.site}."
            ) from error
        return Credential(
            site=credential.site, username=credential.username,
            password=credential.password, notes=credential.notes,
            id=cursor.lastrowid, created_at=stamp, updated_at=stamp)

    # --- reading -----------------------------------------------------------

    def all(self) -> List[Credential]:
        """Every entry, by site and then by user name."""
        rows = self._database.query(f"SELECT {COLUMNS} FROM credentials {ORDER}")
        return [self._to_credential(row) for row in rows]

    def get(self, entry_id: int) -> Credential:
        row = self._database.query_one(
            f"SELECT {COLUMNS} FROM credentials WHERE id = ?", (entry_id,))
        if row is None:
            raise EntryNotFoundError(entry_id)
        return self._to_credential(row)

    def find(self, entry_id: int) -> Optional[Credential]:
        """The entry, or None, for the places where missing is a fair answer."""
        try:
            return self.get(entry_id)
        except EntryNotFoundError:
            return None

    def search(self, needle: str) -> List[Credential]:
        """Entries whose site or user name holds those characters.

        The notes are not searched, and cannot be: they are encrypted, and the
        database has no way of looking inside a Fernet token. Searching them
        would mean decrypting every entry in the vault on every keystroke.
        """
        needle = (needle or "").strip()
        if not needle:
            return []
        # % and _ mean something to LIKE, so without this a site saved as "a_b"
        # would also be found by typing "axb".
        escaped = needle.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        pattern = f"%{escaped}%"
        rows = self._database.query(
            f"SELECT {COLUMNS} FROM credentials {SEARCH_WHERE} {ORDER}",
            (pattern, pattern))
        return [self._to_credential(row) for row in rows]

    def count(self) -> int:
        row = self._database.query_one("SELECT COUNT(*) AS total FROM credentials")
        return int(row["total"]) if row else 0

    # --- changing and removing ---------------------------------------------

    def update(self, credential: Credential) -> Credential:
        """Writes an entry that already has an id over the one that is there."""
        if credential.id is None:
            raise EntryNotFoundError(-1)
        password, notes = self._encrypted_fields(credential)
        stamp = now_stamp()
        try:
            cursor = self._database.execute(
                "UPDATE credentials SET site = ?, username = ?, password = ?, "
                "notes = ?, updated_at = ? WHERE id = ?",
                (credential.site, credential.username, password, notes,
                 stamp, credential.id),
            )
        except sqlite3.IntegrityError as error:
            raise DuplicateEntryError(
                f"There is already another entry for {credential.username} "
                f"on {credential.site}."
            ) from error
        if cursor.rowcount == 0:
            raise EntryNotFoundError(credential.id)
        return self.get(credential.id)

    def delete(self, entry_id: int) -> None:
        cursor = self._database.execute("DELETE FROM credentials WHERE id = ?", (entry_id,))
        if cursor.rowcount == 0:
            raise EntryNotFoundError(entry_id)

    # --- used when the master password changes -----------------------------

    def reencrypt_all(self, new_cipher: VaultCipher, connection) -> int:
        """Reads every entry with the current key and writes it back under the
        new one, on a connection that is already inside a transaction.

        Everything is read and decrypted before anything is written, so a vault
        with one damaged entry fails before it has changed a single row rather
        than halfway through.
        """
        rows = connection.execute(f"SELECT {COLUMNS} FROM credentials").fetchall()
        entries = [(row["id"], self._to_credential(row)) for row in rows]
        for entry_id, credential in entries:
            notes = new_cipher.encrypt(credential.notes) if credential.notes else None
            connection.execute(
                "UPDATE credentials SET password = ?, notes = ? WHERE id = ?",
                (new_cipher.encrypt(credential.password), notes, entry_id))
        return len(entries)
