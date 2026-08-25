"""The master password: setting one, checking one, and changing one.

Nothing here writes the master password down. What the vault file holds is the
salt, the cost of the derivation, and one small verifier token. Checking a
password means deriving the key from it and seeing whether that key opens the
verifier; if it does not, the password was wrong. The difference matters:
there is no stored password to be read out of the file and no hash of one to be
attacked separately from the entries themselves.
"""

import sqlite3
from dataclasses import dataclass

from .crypto import KdfParameters, VaultCipher
from .database import SCHEMA_FORMAT, VaultDatabase
from .errors import MasterPasswordError, StorageError
from .models import now_stamp
from .validation import check_master_password


@dataclass(frozen=True)
class VaultMeta:
    """What the vault records about its own master password."""

    format: int
    parameters: KdfParameters
    verifier: bytes
    created_at: str


class MasterPassword:
    """Owns the one row of vault_meta."""

    def __init__(self, database: VaultDatabase) -> None:
        self._database = database

    # --- reading what is there ---------------------------------------------

    def is_set(self) -> bool:
        """True when this vault has already been set up with a password."""
        return self.read_meta() is not None

    def read_meta(self):
        row = self._database.query_one("SELECT * FROM vault_meta WHERE id = 1")
        if row is None:
            return None
        return VaultMeta(
            format=row["format"],
            parameters=KdfParameters(
                salt=bytes(row["salt"]),
                n=row["scrypt_n"],
                r=row["scrypt_r"],
                p=row["scrypt_p"],
            ),
            verifier=bytes(row["verifier"]),
            created_at=row["created_at"],
        )

    # --- setting one up ----------------------------------------------------

    def create(self, password: str) -> VaultCipher:
        """Sets the master password of a new vault and hands back its cipher.

        Refuses to run twice: changing the password of a vault that already has
        entries is a different job, because every entry has to be encrypted
        again, and that is what `Vault.change_master_password` is for.
        """
        if self.is_set():
            raise MasterPasswordError("This vault already has a master password.")
        check_master_password(password)

        parameters = KdfParameters.new()
        cipher = VaultCipher.from_password(password, parameters)
        try:
            self._database.execute(
                "INSERT INTO vault_meta "
                "(id, format, salt, scrypt_n, scrypt_r, scrypt_p, verifier, created_at) "
                "VALUES (1, ?, ?, ?, ?, ?, ?, ?)",
                (SCHEMA_FORMAT, parameters.salt, parameters.n, parameters.r,
                 parameters.p, cipher.make_verifier(), now_stamp()),
            )
        except sqlite3.IntegrityError as error:
            raise MasterPasswordError("This vault already has a master password.") from error
        return cipher

    # --- opening the vault -------------------------------------------------

    def unlock(self, password: str) -> VaultCipher:
        """The cipher for that password, or MasterPasswordError.

        The message says only that the password was wrong. Saying anything more
        precise - how close it was, how long the right one is - would help
        somebody who is guessing.
        """
        meta = self.read_meta()
        if meta is None:
            raise MasterPasswordError(
                "This vault has no master password yet. Set one up first.")
        if meta.format > SCHEMA_FORMAT:
            raise StorageError(
                f"This vault was written by a newer version of the program "
                f"(format {meta.format}). Update the program to open it.")

        cipher = VaultCipher.from_password(password, meta.parameters)
        if not cipher.verifier_matches(meta.verifier):
            raise MasterPasswordError("That is not the master password of this vault.")
        return cipher

    # --- changing it -------------------------------------------------------

    def replace_on(self, connection, new_password: str) -> VaultCipher:
        """Writes a new salt and verifier for a new password.

        The statement runs on a connection the caller already has open inside a
        transaction, rather than opening one of its own. That matters: the
        entries have to be re-encrypted in the same transaction, and a vault
        left holding a new verifier next to entries under the old key would not
        open with either password.

        Only the vault_meta row is touched here. Re-encrypting the entries is
        the caller's half of the job.
        """
        check_master_password(new_password)
        parameters = KdfParameters.new()
        cipher = VaultCipher.from_password(new_password, parameters)
        connection.execute(
            "UPDATE vault_meta SET salt = ?, scrypt_n = ?, scrypt_r = ?, "
            "scrypt_p = ?, verifier = ? WHERE id = 1",
            (parameters.salt, parameters.n, parameters.r, parameters.p,
             cipher.make_verifier()),
        )
        return cipher
