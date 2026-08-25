"""The Credential class and the checks every field goes through."""

import unittest

from password_vault import validation
from password_vault.errors import ValidationError
from password_vault.models import Credential, now_stamp


class CredentialTests(unittest.TestCase):

    def make(self, **changes) -> Credential:
        values = dict(site="example.com", username="someone",
                      password="a-password", notes="")
        values.update(changes)
        return Credential(**values)

    def test_it_keeps_every_field_it_was_given(self):
        entry = self.make(notes="a note")
        self.assertEqual(entry.site, "example.com")
        self.assertEqual(entry.username, "someone")
        self.assertEqual(entry.password, "a-password")
        self.assertEqual(entry.notes, "a note")

    def test_the_spaces_at_the_ends_are_cut_off(self):
        entry = self.make(site="  example.com  ", username="\tsomeone ")
        self.assertEqual(entry.site, "example.com")
        self.assertEqual(entry.username, "someone")

    def test_a_password_keeps_its_spaces(self):
        # Trimming a password would quietly change it into a different one, and
        # the user would be locked out of a site by their own vault.
        self.assertEqual(self.make(password="  spaces  ").password, "  spaces  ")

    def test_an_empty_site_or_user_name_is_refused(self):
        for field in ("site", "username"):
            with self.assertRaises(ValidationError):
                self.make(**{field: ""})
            with self.assertRaises(ValidationError):
                self.make(**{field: "    "})

    def test_an_empty_password_is_refused(self):
        with self.assertRaises(ValidationError):
            self.make(password="")

    def test_empty_notes_are_fine(self):
        self.assertEqual(self.make(notes="").notes, "")

    def test_notes_may_run_to_several_lines(self):
        self.assertEqual(self.make(notes="one\ntwo").notes, "one\ntwo")

    def test_a_line_break_in_a_single_line_field_is_refused(self):
        with self.assertRaises(ValidationError):
            self.make(site="two\nlines")
        with self.assertRaises(ValidationError):
            self.make(password="two\nlines")

    def test_text_that_is_too_long_is_refused(self):
        with self.assertRaises(ValidationError):
            self.make(site="x" * (validation.MAX_SITE + 1))
        with self.assertRaises(ValidationError):
            self.make(password="x" * (validation.MAX_PASSWORD + 1))

    def test_text_of_exactly_the_greatest_length_is_allowed(self):
        self.assertEqual(len(self.make(site="x" * validation.MAX_SITE).site),
                         validation.MAX_SITE)

    def test_the_error_names_the_field_that_was_wrong(self):
        with self.assertRaises(ValidationError) as caught:
            self.make(site="")
        self.assertEqual(caught.exception.field, "site")

    # --- the part that keeps passwords out of log files --------------------

    def test_printing_an_entry_never_prints_the_password(self):
        """A repr lands in tracebacks, log files and the debugger.

        A password manager that writes a password into a traceback has given it
        away to whatever collects the tracebacks.
        """
        entry = self.make(password="sup3r-s3cret", notes="also secret")
        printed = repr(entry)
        self.assertNotIn("sup3r-s3cret", printed)
        self.assertNotIn("also secret", printed)
        self.assertIn("example.com", printed)
        self.assertIn("12 characters", printed)

    def test_the_masked_password_is_the_right_length_and_nothing_else(self):
        entry = self.make(password="abcdefgh")
        self.assertEqual(entry.masked_password, "*" * 8)

    def test_the_label_shows_the_site_and_the_user(self):
        self.assertIn("example.com", self.make().label)
        self.assertIn("someone", self.make().label)

    # --- editing -----------------------------------------------------------

    def test_editing_gives_a_copy_and_leaves_the_original_alone(self):
        entry = self.make(password="the-first-one")
        changed = entry.edited(password="the-second-one")
        self.assertEqual(changed.password, "the-second-one")
        self.assertEqual(entry.password, "the-first-one")

    def test_editing_keeps_the_fields_that_were_not_named(self):
        entry = self.make(notes="a note")
        changed = entry.edited(password="another-one")
        self.assertEqual(changed.site, entry.site)
        self.assertEqual(changed.notes, "a note")

    def test_editing_checks_the_new_value(self):
        with self.assertRaises(ValidationError):
            self.make().edited(site="")

    def test_editing_a_field_that_does_not_exist(self):
        with self.assertRaises(TypeError):
            self.make().edited(colour="blue")

    def test_an_entry_cannot_be_changed_underneath_whoever_holds_it(self):
        entry = self.make()
        with self.assertRaises(Exception):
            entry.site = "somewhere.else"


class ValidationTests(unittest.TestCase):

    def test_trim_takes_the_ends_and_leaves_the_middle(self):
        self.assertEqual(validation.trim("  two  words  "), "two  words")
        self.assertEqual(validation.trim("      "), "")
        self.assertEqual(validation.trim(None), "")

    def test_control_characters_are_found(self):
        self.assertTrue(validation.has_control_character("two\nlines"))
        self.assertTrue(validation.has_control_character("a\ttab"))
        self.assertFalse(validation.has_control_character("ordinary text"))

    def test_accented_letters_are_not_control_characters(self):
        # Otherwise half of Europe cannot type their own name into the vault.
        self.assertFalse(validation.has_control_character("Charlotte Brontë"))
        self.assertEqual(validation.check_username("Brontë"), "Brontë")

    def test_a_master_password_has_to_be_long_enough(self):
        with self.assertRaises(ValidationError):
            validation.check_master_password("x" * (validation.MIN_MASTER_PASSWORD - 1))
        self.assertTrue(
            validation.check_master_password("x" * validation.MIN_MASTER_PASSWORD))

    def test_an_empty_master_password_is_refused(self):
        with self.assertRaises(ValidationError):
            validation.check_master_password("")

    def test_a_master_password_is_not_forced_into_a_shape(self):
        """No rule about capitals and digits, on purpose.

        Insisting on one pushes people towards Passw0rd!, which is on every
        guessing list. A long plain phrase is the better password and this
        allows it.
        """
        self.assertTrue(validation.check_master_password("correct horse battery staple"))


class StampTests(unittest.TestCase):

    def test_the_stamp_reads_the_way_it_is_meant_to(self):
        stamp = now_stamp()
        self.assertRegex(stamp, r"^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$")


if __name__ == "__main__":
    unittest.main()
