"""The vault as a whole: locking, the master password, and what reaches the file.

The tests here are the ones that would catch a mistake that leaves passwords
readable, so several of them look at the raw bytes in the SQLite file rather
than at what the program says is in it.
"""

import sqlite3
import unittest
from unittest import mock

from password_vault.errors import (
    DuplicateEntryError,
    EntryNotFoundError,
    MasterPasswordError,
    ValidationError,
    VaultLockedError,
)
from password_vault.vault import Vault

from .support import MASTER, TempVaultCase


class LockingTests(TempVaultCase):
    unlock_on_setup = False

    def test_a_new_vault_starts_locked_and_new(self):
        self.assertTrue(self.vault.is_locked)
        self.assertTrue(self.vault.is_new)

    def test_nothing_can_be_read_before_the_vault_is_unlocked(self):
        for call in (lambda: self.vault.all(),
                     lambda: self.vault.get(1),
                     lambda: self.vault.find(1),
                     lambda: self.vault.search("anything"),
                     lambda: self.vault.count(),
                     lambda: self.vault.add("s", "u", "p"),
                     lambda: self.vault.delete(1),
                     lambda: self.vault.export_backup(self.folder / "b.txt", "pw")):
            with self.assertRaises(VaultLockedError):
                call()

    def test_creating_leaves_it_unlocked_and_no_longer_new(self):
        self.vault.create(MASTER)
        self.assertFalse(self.vault.is_locked)
        self.assertFalse(self.vault.is_new)

    def test_locking_shuts_it_again(self):
        self.vault.create(MASTER)
        self.vault.add("example.com", "someone", "a-password")
        self.vault.lock()
        self.assertTrue(self.vault.is_locked)
        with self.assertRaises(VaultLockedError):
            self.vault.all()

    def test_it_opens_again_with_the_right_password(self):
        self.vault.create(MASTER)
        entry = self.vault.add("example.com", "someone", "a-password")
        self.vault.lock()
        self.vault.unlock(MASTER)
        self.assertEqual(self.vault.get(entry.id).password, "a-password")

    def test_the_wrong_password_leaves_it_locked(self):
        self.vault.create(MASTER)
        self.vault.lock()
        with self.assertRaises(MasterPasswordError):
            self.vault.unlock("not the master password")
        self.assertTrue(self.vault.is_locked)

    def test_the_message_for_a_wrong_password_gives_nothing_away(self):
        self.vault.create(MASTER)
        self.vault.lock()
        with self.assertRaises(MasterPasswordError) as caught:
            self.vault.unlock("not the master password")
        message = str(caught.exception).lower()
        for leak in ("length", "characters", "close", "correct horse"):
            self.assertNotIn(leak, message)

    def test_a_second_master_password_cannot_be_set_over_the_first(self):
        self.vault.create(MASTER)
        with self.assertRaises(MasterPasswordError):
            self.vault.create("something else entirely")

    def test_a_vault_that_was_never_set_up_cannot_be_unlocked(self):
        with self.assertRaises(MasterPasswordError):
            self.vault.unlock(MASTER)

    def test_a_master_password_that_is_too_short_is_refused(self):
        with self.assertRaises(ValidationError):
            self.vault.create("short")

    def test_an_empty_master_password_is_refused(self):
        with self.assertRaises(ValidationError):
            self.vault.create("")

    def test_another_vault_object_opens_the_same_file(self):
        self.vault.create(MASTER)
        self.vault.add("example.com", "someone", "a-password")
        self.vault.close()

        again = Vault(self.vault_path)
        self.assertFalse(again.is_new)
        again.unlock(MASTER)
        self.assertEqual(again.count(), 1)
        again.close()


class AutoLockTests(TempVaultCase):

    def test_it_locks_once_it_has_been_left_alone(self):
        with mock.patch("password_vault.vault.time.monotonic", return_value=1000.0):
            self.vault.touch()
        with mock.patch("password_vault.vault.time.monotonic", return_value=1400.0):
            self.assertTrue(self.vault.lock_if_idle(300))
        self.assertTrue(self.vault.is_locked)

    def test_it_stays_open_while_it_is_being_used(self):
        with mock.patch("password_vault.vault.time.monotonic", return_value=1000.0):
            self.vault.touch()
        with mock.patch("password_vault.vault.time.monotonic", return_value=1100.0):
            self.assertFalse(self.vault.lock_if_idle(300))
        self.assertFalse(self.vault.is_locked)

    def test_zero_means_never_lock_by_itself(self):
        with mock.patch("password_vault.vault.time.monotonic", return_value=99999.0):
            self.assertFalse(self.vault.lock_if_idle(0))
        self.assertFalse(self.vault.is_locked)

    def test_an_already_locked_vault_is_not_locked_again(self):
        self.vault.lock()
        self.assertFalse(self.vault.lock_if_idle(1))

    def test_using_the_vault_puts_the_clock_back(self):
        with mock.patch("password_vault.vault.time.monotonic", return_value=1000.0):
            self.vault.touch()
        with mock.patch("password_vault.vault.time.monotonic", return_value=1200.0):
            self.vault.all()          # any use counts
            self.assertLess(self.vault.idle_seconds(), 1)


class WhatReachesTheFileTests(TempVaultCase):
    """What somebody who takes the vault file can actually read out of it."""

    def test_the_password_is_not_in_the_file_in_the_clear(self):
        self.vault.add("example.com", "someone", "sup3r-s3cret-value")
        raw = self.vault_path.read_bytes()
        self.assertNotIn(b"sup3r-s3cret-value", raw)

    def test_the_notes_are_not_in_the_file_in_the_clear(self):
        self.vault.add("example.com", "someone", "a-password", "my recovery codes")
        self.assertNotIn(b"my recovery codes", self.vault_path.read_bytes())

    def test_the_master_password_is_nowhere_in_the_file(self):
        self.vault.add("example.com", "someone", "a-password")
        self.assertNotIn(MASTER.encode(), self.vault_path.read_bytes())

    def test_the_site_and_user_name_are_in_the_file_in_the_clear(self):
        # Stated as a test rather than left implied, because it is a real
        # limit of the design and the documentation says so: the file shows
        # which sites there are accounts on, but not a single password.
        self.vault.add("example.com", "someone", "a-password")
        raw = self.vault_path.read_bytes()
        self.assertIn(b"example.com", raw)
        self.assertIn(b"someone", raw)

    def test_two_entries_with_the_same_password_do_not_look_alike(self):
        self.vault.add("first.example", "someone", "the same password")
        self.vault.add("second.example", "someone", "the same password")
        stored = [bytes(row["password"]) for row in self.raw_rows()]
        self.assertNotEqual(stored[0], stored[1])

    def test_an_entry_without_notes_stores_no_note_at_all(self):
        self.vault.add("example.com", "someone", "a-password")
        self.assertIsNone(self.raw_rows()[0]["notes"])

    def test_a_password_edited_in_the_file_is_refused_not_shown(self):
        entry = self.vault.add("example.com", "someone", "a-password")
        damaged = bytearray(self.raw_rows()[0]["password"])
        damaged[-1] ^= 0x01
        self.vault._database.execute(
            "UPDATE credentials SET password = ? WHERE id = ?", (bytes(damaged), entry.id))

        from password_vault.errors import DecryptionError
        with self.assertRaises(DecryptionError):
            self.vault.get(entry.id)


class ChangeMasterPasswordTests(TempVaultCase):

    def setUp(self):
        super().setUp()
        self.entries = self.add_sample_entries()

    def test_every_entry_is_written_again(self):
        self.assertEqual(self.vault.change_master_password(MASTER, "a-new-one-here"), 3)

    def test_the_new_password_opens_the_vault(self):
        self.vault.change_master_password(MASTER, "a-new-one-here")
        self.vault.lock()
        self.vault.unlock("a-new-one-here")
        self.assertEqual(self.vault.get(self.entries[0].id).password, "hunter2")

    def test_the_old_password_stops_working(self):
        self.vault.change_master_password(MASTER, "a-new-one-here")
        self.vault.lock()
        with self.assertRaises(MasterPasswordError):
            self.vault.unlock(MASTER)

    def test_every_entry_still_reads_the_same(self):
        before = {e.id: (e.site, e.username, e.password, e.notes) for e in self.vault.all()}
        self.vault.change_master_password(MASTER, "a-new-one-here")
        after = {e.id: (e.site, e.username, e.password, e.notes) for e in self.vault.all()}
        self.assertEqual(before, after)

    def test_the_stored_bytes_really_did_change(self):
        before = [bytes(row["password"]) for row in self.raw_rows()]
        self.vault.change_master_password(MASTER, "a-new-one-here")
        after = [bytes(row["password"]) for row in self.raw_rows()]
        self.assertNotEqual(before, after)

    def test_the_wrong_current_password_changes_nothing(self):
        with self.assertRaises(MasterPasswordError):
            self.vault.change_master_password("not the master password", "a-new-one-here")
        self.vault.lock()
        self.vault.unlock(MASTER)          # the old one still works
        self.assertEqual(self.vault.count(), 3)

    def test_a_new_password_that_is_too_short_changes_nothing(self):
        with self.assertRaises(ValidationError):
            self.vault.change_master_password(MASTER, "short")
        self.vault.lock()
        self.vault.unlock(MASTER)
        self.assertEqual(self.vault.get(self.entries[0].id).password, "hunter2")

    def test_a_failure_half_way_through_leaves_the_vault_exactly_as_it_was(self):
        """The transaction is the point of this one.

        Re-encrypting is made to fail after the new verifier has been written
        and after some rows have been rewritten. If the transaction did not
        hold, the file would be left with a new verifier beside entries under
        the old key, and neither password would open it.
        """
        before = [bytes(row["password"]) for row in self.raw_rows()]

        def explode(*_arguments, **_keywords):
            raise sqlite3.OperationalError("the disk went away")

        with mock.patch.object(type(self.vault._repository), "reencrypt_all", explode):
            with self.assertRaises(Exception):
                self.vault.change_master_password(MASTER, "a-new-one-here")

        self.vault.lock()
        self.vault.unlock(MASTER)          # the old password still opens it
        self.assertEqual([bytes(row["password"]) for row in self.raw_rows()], before)
        self.assertEqual(self.vault.get(self.entries[0].id).password, "hunter2")


class EntryOperationTests(TempVaultCase):

    def test_adding_and_counting(self):
        self.assertEqual(self.vault.count(), 0)
        self.add_sample_entries()
        self.assertEqual(self.vault.count(), 3)

    def test_the_same_user_on_the_same_site_twice_is_refused(self):
        self.vault.add("example.com", "someone", "a-password")
        with self.assertRaises(DuplicateEntryError):
            self.vault.add("example.com", "someone", "another-password")

    def test_the_same_user_on_a_different_site_is_fine(self):
        self.vault.add("example.com", "someone", "a-password")
        self.vault.add("other.example", "someone", "a-password")
        self.assertEqual(self.vault.count(), 2)

    def test_editing_changes_only_what_was_asked_for(self):
        entry = self.vault.add("example.com", "someone", "a-password", "a note")
        self.vault.update(entry.edited(password="a-different-password"))
        changed = self.vault.get(entry.id)
        self.assertEqual(changed.password, "a-different-password")
        self.assertEqual(changed.site, "example.com")
        self.assertEqual(changed.notes, "a note")

    def test_deleting_removes_it(self):
        entry = self.vault.add("example.com", "someone", "a-password")
        self.vault.delete(entry.id)
        self.assertEqual(self.vault.count(), 0)
        with self.assertRaises(EntryNotFoundError):
            self.vault.get(entry.id)

    def test_deleting_something_that_is_not_there(self):
        with self.assertRaises(EntryNotFoundError):
            self.vault.delete(999)

    def test_find_answers_none_rather_than_raising(self):
        self.assertIsNone(self.vault.find(999))

    def test_the_site_and_user_name_are_freed_by_deleting(self):
        entry = self.vault.add("example.com", "someone", "a-password")
        self.vault.delete(entry.id)
        self.vault.add("example.com", "someone", "a-password")   # no complaint
        self.assertEqual(self.vault.count(), 1)


if __name__ == "__main__":
    unittest.main()
