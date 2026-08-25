"""Reading and writing entries, and the searching that goes with it."""

import unittest

from password_vault.errors import DuplicateEntryError, EntryNotFoundError

from .support import TempVaultCase


class ReadingTests(TempVaultCase):

    def setUp(self):
        super().setUp()
        self.entries = self.add_sample_entries()

    def test_everything_comes_back(self):
        self.assertEqual(len(self.vault.all()), 3)

    def test_the_list_is_in_order_of_site(self):
        sites = [entry.site for entry in self.vault.all()]
        self.assertEqual(sites, sorted(sites, key=str.lower))

    def test_the_order_ignores_capital_letters(self):
        self.vault.add("Apple.example", "someone", "a-password")
        self.vault.add("zebra.example", "someone", "a-password")
        sites = [entry.site for entry in self.vault.all()]
        self.assertLess(sites.index("Apple.example"), sites.index("zebra.example"))

    def test_an_entry_comes_back_with_every_field(self):
        entry = self.vault.get(self.entries[0].id)
        self.assertEqual(entry.site, "github.com")
        self.assertEqual(entry.username, "andrei")
        self.assertEqual(entry.password, "hunter2")
        self.assertEqual(entry.notes, "work account")
        self.assertTrue(entry.created_at)
        self.assertTrue(entry.updated_at)

    def test_notes_over_several_lines_survive(self):
        entry = self.vault.get(self.entries[2].id)
        self.assertEqual(entry.notes, "line one\nline two")

    def test_an_entry_without_notes_reads_back_as_no_notes(self):
        entry = self.vault.get(self.entries[1].id)
        self.assertEqual(entry.notes, "")

    def test_asking_for_one_that_is_not_there(self):
        with self.assertRaises(EntryNotFoundError):
            self.vault.get(9999)


class SearchTests(TempVaultCase):

    def setUp(self):
        super().setUp()
        self.add_sample_entries()

    def test_finding_by_part_of_the_site(self):
        found = self.vault.search("git")
        self.assertEqual([entry.site for entry in found], ["github.com"])

    def test_finding_by_part_of_the_user_name(self):
        found = self.vault.search("donea")
        self.assertEqual([entry.site for entry in found], ["gmail.com"])

    def test_the_case_does_not_matter(self):
        self.assertEqual(len(self.vault.search("GITHUB")), 1)
        self.assertEqual(len(self.vault.search("github")), 1)

    def test_several_entries_can_match_at_once(self):
        # Two of the three have andrei as the user name.
        self.assertEqual(len(self.vault.search("andrei")), 3)

    def test_an_empty_search_finds_nothing_rather_than_everything(self):
        self.assertEqual(self.vault.search(""), [])
        self.assertEqual(self.vault.search("   "), [])

    def test_a_search_that_matches_nothing(self):
        self.assertEqual(self.vault.search("nowhere.example"), [])

    def test_an_underscore_is_a_character_and_not_a_wildcard(self):
        # my_bank.example is in the vault. Without the ESCAPE clause in the
        # query, "my_bank" would also match "myXbank" and a user searching for
        # one site would be shown another.
        self.assertEqual(len(self.vault.search("my_bank")), 1)
        self.vault.add("myXbank.example", "someone", "a-password")
        self.assertEqual(len(self.vault.search("my_bank")), 1)

    def test_a_percent_sign_is_a_character_and_not_a_wildcard(self):
        self.vault.add("100%.example", "someone", "a-password")
        self.assertEqual(len(self.vault.search("100%")), 1)
        self.assertEqual(len(self.vault.search("%")), 1)

    def test_searching_does_not_look_at_the_notes(self):
        # Stated on purpose: the notes are encrypted, so the database cannot
        # look inside them. Anyone who changes that has to change this test.
        self.assertEqual(self.vault.search("work account"), [])


class WritingTests(TempVaultCase):

    def test_an_added_entry_comes_back_with_an_id(self):
        entry = self.vault.add("example.com", "someone", "a-password")
        self.assertIsNotNone(entry.id)
        self.assertEqual(self.vault.get(entry.id).site, "example.com")

    def test_ids_are_not_handed_out_twice(self):
        first = self.vault.add("first.example", "someone", "a-password")
        second = self.vault.add("second.example", "someone", "a-password")
        self.assertNotEqual(first.id, second.id)

    def test_updating_writes_every_field(self):
        entry = self.vault.add("example.com", "someone", "a-password", "old note")
        self.vault.update(entry.edited(
            site="new.example", username="new-user",
            password="new-password", notes="new note"))
        changed = self.vault.get(entry.id)
        self.assertEqual(
            (changed.site, changed.username, changed.password, changed.notes),
            ("new.example", "new-user", "new-password", "new note"))

    def test_updating_moves_the_changed_stamp_but_not_the_added_one(self):
        entry = self.vault.add("example.com", "someone", "a-password")
        self.vault.update(entry.edited(password="a-different-one"))
        changed = self.vault.get(entry.id)
        self.assertEqual(changed.created_at, entry.created_at)

    def test_updating_something_that_is_not_there(self):
        entry = self.sample_credential()
        with self.assertRaises(EntryNotFoundError):
            self.vault.update(entry.edited(site="anywhere.example"))

    def test_renaming_onto_an_entry_that_already_exists_is_refused(self):
        self.vault.add("example.com", "someone", "a-password")
        second = self.vault.add("other.example", "someone", "a-password")
        with self.assertRaises(DuplicateEntryError):
            self.vault.update(second.edited(site="example.com"))

    def test_notes_can_be_cleared(self):
        entry = self.vault.add("example.com", "someone", "a-password", "a note")
        self.vault.update(entry.edited(notes=""))
        self.assertEqual(self.vault.get(entry.id).notes, "")
        self.assertIsNone(self.raw_rows()[0]["notes"])


if __name__ == "__main__":
    unittest.main()
