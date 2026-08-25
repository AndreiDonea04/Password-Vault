"""The encrypted backup file: writing one, reading it back, and refusing a bad one."""

import unittest

from password_vault.errors import BackupError, DecryptionError, ValidationError
from password_vault.exporter import BEGIN_MARKER, END_MARKER, BackupExporter

from .support import MASTER, TempVaultCase

BACKUP_PASSWORD = "a-backup-password"


class ExportTests(TempVaultCase):

    def setUp(self):
        super().setUp()
        self.entries = self.add_sample_entries()
        self.backup = self.folder / "backup.txt"

    def test_every_entry_is_written(self):
        self.assertEqual(self.vault.export_backup(self.backup, BACKUP_PASSWORD), 3)
        self.assertTrue(self.backup.exists())

    def test_no_password_appears_in_the_backup(self):
        self.vault.export_backup(self.backup, BACKUP_PASSWORD)
        text = self.backup.read_text(encoding="utf-8")
        for secret in ("hunter2", "an0ther-!one", "third-one-here"):
            self.assertNotIn(secret, text)

    def test_not_even_the_site_names_appear(self):
        # The whole payload is encrypted, not just the passwords, so a backup
        # gives away less than the vault file itself does.
        self.vault.export_backup(self.backup, BACKUP_PASSWORD)
        text = self.backup.read_text(encoding="utf-8")
        for site in ("github.com", "gmail.com", "my_bank.example"):
            self.assertNotIn(site, text)

    def test_the_master_password_is_not_in_the_backup(self):
        self.vault.export_backup(self.backup, BACKUP_PASSWORD)
        self.assertNotIn(MASTER, self.backup.read_text(encoding="utf-8"))

    def test_the_header_says_what_the_file_is(self):
        self.vault.export_backup(self.backup, BACKUP_PASSWORD)
        text = self.backup.read_text(encoding="utf-8")
        self.assertIn("Password Vault backup", text)
        self.assertIn("entries: 3", text)
        self.assertIn("salt:", text)
        self.assertIn(BEGIN_MARKER, text)
        self.assertIn(END_MARKER, text)

    def test_two_backups_of_the_same_vault_do_not_look_alike(self):
        # A fresh salt every time, so the two files cannot be compared to see
        # whether anything changed between them.
        first = self.folder / "one.txt"
        second = self.folder / "two.txt"
        self.vault.export_backup(first, BACKUP_PASSWORD)
        self.vault.export_backup(second, BACKUP_PASSWORD)
        self.assertNotEqual(first.read_text(encoding="utf-8"),
                            second.read_text(encoding="utf-8"))

    def test_a_backup_needs_a_password(self):
        with self.assertRaises(ValidationError):
            self.vault.export_backup(self.backup, "")

    def test_an_empty_vault_can_still_be_backed_up(self):
        for entry in self.entries:
            self.vault.delete(entry.id)
        self.assertEqual(self.vault.export_backup(self.backup, BACKUP_PASSWORD), 0)

    def test_the_folder_is_made_if_it_is_not_there(self):
        deep = self.folder / "one" / "two" / "backup.txt"
        self.vault.export_backup(deep, BACKUP_PASSWORD)
        self.assertTrue(deep.exists())


class RestoreTests(TempVaultCase):

    def setUp(self):
        super().setUp()
        self.entries = self.add_sample_entries()
        self.backup = self.folder / "backup.txt"
        self.vault.export_backup(self.backup, BACKUP_PASSWORD)

    def test_everything_comes_back(self):
        loaded = BackupExporter().load(self.backup, BACKUP_PASSWORD)
        self.assertEqual(len(loaded), 3)

    def test_every_field_comes_back_unchanged(self):
        loaded = {entry.site: entry for entry in
                  BackupExporter().load(self.backup, BACKUP_PASSWORD)}
        self.assertEqual(loaded["github.com"].username, "andrei")
        self.assertEqual(loaded["github.com"].password, "hunter2")
        self.assertEqual(loaded["github.com"].notes, "work account")
        self.assertEqual(loaded["my_bank.example"].notes, "line one\nline two")

    def test_the_wrong_password_is_refused(self):
        with self.assertRaises(DecryptionError):
            BackupExporter().load(self.backup, "not the backup password")

    def test_the_master_password_does_not_open_a_backup_of_its_own_vault(self):
        # The backup has its own password on purpose, so that it can be kept
        # somewhere the master password should not go.
        with self.assertRaises(DecryptionError):
            BackupExporter().load(self.backup, MASTER)

    def test_an_edited_backup_is_refused(self):
        text = self.backup.read_text(encoding="utf-8")
        head, _, rest = text.partition(BEGIN_MARKER)
        body = rest.strip().splitlines()
        body[1] = body[1][:-2] + ("AA" if not body[1].endswith("AA") else "BB")
        self.backup.write_text(head + BEGIN_MARKER + "\n" + "\n".join(body),
                               encoding="utf-8")
        with self.assertRaises((DecryptionError, BackupError)):
            BackupExporter().load(self.backup, BACKUP_PASSWORD)

    def test_a_file_that_is_not_a_backup_is_refused(self):
        other = self.folder / "shopping-list.txt"
        other.write_text("milk\nbread\n", encoding="utf-8")
        with self.assertRaises(BackupError):
            BackupExporter().load(other, BACKUP_PASSWORD)

    def test_a_backup_with_the_salt_line_removed_is_refused(self):
        text = self.backup.read_text(encoding="utf-8")
        without = "\n".join(line for line in text.splitlines()
                            if not line.startswith("salt:"))
        self.backup.write_text(without, encoding="utf-8")
        with self.assertRaises(BackupError):
            BackupExporter().load(self.backup, BACKUP_PASSWORD)

    def test_a_backup_with_nothing_between_the_markers_is_refused(self):
        self.backup.write_text(f"salt: AAAA\n{BEGIN_MARKER}\n{END_MARKER}\n",
                               encoding="utf-8")
        with self.assertRaises(BackupError):
            BackupExporter().load(self.backup, BACKUP_PASSWORD)

    def test_a_file_that_does_not_exist_is_refused(self):
        with self.assertRaises(BackupError):
            BackupExporter().load(self.folder / "nowhere.txt", BACKUP_PASSWORD)


class ImportIntoAVaultTests(TempVaultCase):

    def setUp(self):
        super().setUp()
        self.add_sample_entries()
        self.backup = self.folder / "backup.txt"
        self.vault.export_backup(self.backup, BACKUP_PASSWORD)

    def test_restoring_into_an_empty_vault_brings_everything_back(self):
        for entry in self.vault.all():
            self.vault.delete(entry.id)
        added, skipped = self.vault.import_backup(self.backup, BACKUP_PASSWORD)
        self.assertEqual((added, skipped), (3, 0))
        self.assertEqual(self.vault.count(), 3)

    def test_restoring_over_the_same_entries_skips_them_all(self):
        added, skipped = self.vault.import_backup(self.backup, BACKUP_PASSWORD)
        self.assertEqual((added, skipped), (0, 3))
        self.assertEqual(self.vault.count(), 3)

    def test_a_newer_password_is_not_quietly_replaced_by_the_backup(self):
        """The reason restoring skips rather than overwrites.

        A backup is by definition older than the vault. Restoring one over a
        vault that has been used since would put yesterday's password back
        without saying so, and the user would find out at the login screen.
        """
        entry = self.vault.search("github")[0]
        self.vault.update(entry.edited(password="changed-since-the-backup"))
        self.vault.import_backup(self.backup, BACKUP_PASSWORD)
        self.assertEqual(self.vault.get(entry.id).password, "changed-since-the-backup")

    def test_only_the_missing_ones_are_added(self):
        entry = self.vault.search("github")[0]
        self.vault.delete(entry.id)
        added, skipped = self.vault.import_backup(self.backup, BACKUP_PASSWORD)
        self.assertEqual((added, skipped), (1, 2))

    def test_a_backup_moves_a_vault_to_a_new_master_password(self):
        # The point of a backup being its own file with its own password: it
        # can be carried into a vault that has nothing to do with this one.
        from password_vault.vault import Vault
        other = Vault(self.folder / "other.db")
        other.create("a-different-master")
        added, skipped = other.import_backup(self.backup, BACKUP_PASSWORD)
        self.assertEqual((added, skipped), (3, 0))
        self.assertEqual(
            {entry.password for entry in other.all()},
            {"hunter2", "an0ther-!one", "third-one-here"})
        other.close()


if __name__ == "__main__":
    unittest.main()
