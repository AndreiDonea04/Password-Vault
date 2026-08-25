"""The pieces the test files share.

Every test that touches a file works inside a temporary folder of its own and
takes it away again afterwards, so no test can ever reach the real vault in the
home directory.
"""

import tempfile
import unittest
from pathlib import Path

from password_vault.models import Credential
from password_vault.vault import Vault

MASTER = "correct horse battery"


class TempVaultCase(unittest.TestCase):
    """A test case with a folder of its own and, usually, an open vault."""

    #: Subclasses that want to set the master password themselves turn this off.
    unlock_on_setup = True

    def setUp(self) -> None:
        self._folder = tempfile.TemporaryDirectory()
        self.folder = Path(self._folder.name)
        self.vault_path = self.folder / "vault.db"
        self.vault = Vault(self.vault_path)
        if self.unlock_on_setup:
            self.vault.create(MASTER)

    def tearDown(self) -> None:
        self.vault.close()
        self._folder.cleanup()

    # --- little helpers ----------------------------------------------------

    def add_sample_entries(self):
        """Three entries that between them cover the awkward cases."""
        return [
            self.vault.add("github.com", "andrei", "hunter2", "work account"),
            self.vault.add("gmail.com", "andrei.donea", "an0ther-!one"),
            # An underscore, because it means something to SQL's LIKE.
            self.vault.add("my_bank.example", "andrei", "third-one-here", "line one\nline two"),
        ]

    def raw_rows(self):
        """The rows exactly as they sit in the file, without decrypting."""
        return self.vault._database.query(
            "SELECT id, site, username, password, notes FROM credentials ORDER BY id")

    @staticmethod
    def sample_credential(**changes) -> Credential:
        values = dict(site="example.com", username="someone",
                      password="a-password", notes="")
        values.update(changes)
        return Credential(**values)
