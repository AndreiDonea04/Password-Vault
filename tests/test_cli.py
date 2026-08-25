"""The console menu, driven with mock input.

The menu is given its questions from a list and its answers are captured, so a
whole session runs without a keyboard and without a terminal.
"""

import io
import unittest
from contextlib import redirect_stdout
from unittest import mock

from password_vault.cli import ConsoleApp, default_ask_secret

from .support import MASTER, TempVaultCase


class ScriptedApp:
    """A ConsoleApp whose questions are answered from a list."""

    def __init__(self, vault, typed, secrets):
        self.typed = list(typed)
        self.secrets = list(secrets)
        self.app = ConsoleApp(vault, ask_secret=self._next_secret)
        self.output = io.StringIO()

    def _next_secret(self, _prompt):
        # Running out is the end of the input, exactly as it would be at a
        # keyboard. Handing back "" for ever instead would let a menu that
        # keeps asking the same question spin without the test ever failing.
        if not self.secrets:
            raise KeyboardInterrupt
        return self.secrets.pop(0)

    def _next_line(self, _prompt=""):
        if not self.typed:
            raise KeyboardInterrupt
        return self.typed.pop(0)

    def run(self):
        with mock.patch("builtins.input", self._next_line):
            with redirect_stdout(self.output):
                self.app.run()
        return self.output.getvalue()


class SessionTests(TempVaultCase):

    def setUp(self):
        super().setUp()
        self.add_sample_entries()
        self.vault.lock()

    def run_session(self, typed, secrets=(MASTER,)):
        return ScriptedApp(self.vault, typed, secrets).run()

    def test_the_menu_appears_once_the_vault_is_unlocked(self):
        printed = self.run_session(["q"])
        self.assertIn("List every entry", printed)
        self.assertIn("Password Vault", printed)

    def test_listing_shows_every_site_and_no_password(self):
        printed = self.run_session(["1", "q"])
        self.assertIn("github.com", printed)
        self.assertIn("gmail.com", printed)
        self.assertNotIn("hunter2", printed)

    def test_the_list_masks_the_password(self):
        printed = self.run_session(["1", "q"])
        self.assertIn("*" * 8, printed)

    def test_searching_narrows_the_list(self):
        printed = self.run_session(["2", "github", "q"])
        self.assertIn("github.com", printed)
        self.assertNotIn("gmail.com", printed)

    def test_a_search_that_finds_nothing_says_so(self):
        printed = self.run_session(["2", "nowhere.example", "q"])
        self.assertIn("Nothing matches", printed)

    def test_a_password_is_only_shown_when_it_is_asked_for(self):
        # Answering no to "Show it?" keeps the password off the screen.
        printed = self.run_session(["3", "1", "n", "q"])
        self.assertNotIn("hunter2", printed)

    def test_a_password_is_shown_when_it_is_asked_for(self):
        printed = self.run_session(["3", "1", "y", "q"])
        self.assertIn("hunter2", printed)

    def test_asking_for_an_id_that_is_not_there(self):
        printed = self.run_session(["3", "999", "q"])
        self.assertIn("no entry with id 999", printed)

    def test_a_choice_that_is_not_on_the_menu(self):
        printed = self.run_session(["z", "q"])
        self.assertIn("no such choice", printed)

    def test_adding_an_entry_from_the_menu(self):
        self.run_session(
            ["4", "new.example", "a-user", "", "q"],
            secrets=[MASTER, "Kf7#mQ2vLx9!", "Kf7#mQ2vLx9!"])
        self.vault.unlock(MASTER)
        self.assertEqual(len(self.vault.search("new.example")), 1)

    def test_deleting_an_entry_from_the_menu(self):
        self.vault.unlock(MASTER)
        entry = self.vault.search("github")[0]
        self.vault.lock()
        self.run_session(["6", str(entry.id), "y", "q"])
        self.vault.unlock(MASTER)
        self.assertIsNone(self.vault.find(entry.id))

    def test_saying_no_to_a_delete_keeps_the_entry(self):
        self.vault.unlock(MASTER)
        entry = self.vault.search("github")[0]
        self.vault.lock()
        self.run_session(["6", str(entry.id), "n", "q"])
        self.vault.unlock(MASTER)
        self.assertIsNotNone(self.vault.find(entry.id))

    def test_the_vault_is_locked_again_on_the_way_out(self):
        self.run_session(["q"])
        self.assertTrue(self.vault.is_locked)

    def test_a_wrong_master_password_does_not_open_the_menu(self):
        printed = ScriptedApp(self.vault, ["q"],
                              ["wrong", "wrong", "wrong"]).run()
        self.assertNotIn("List every entry", printed)
        self.assertIn("stays locked", printed)

    def test_a_wrong_password_can_be_tried_again(self):
        printed = ScriptedApp(self.vault, ["1", "q"], ["wrong", MASTER]).run()
        self.assertIn("List every entry", printed)
        self.assertIn("github.com", printed)

    def test_the_master_password_is_never_printed(self):
        printed = self.run_session(["1", "3", "1", "y", "q"])
        self.assertNotIn(MASTER, printed)


class AskSecretTests(unittest.TestCase):

    def test_a_terminal_gets_the_hidden_reader(self):
        stdin = mock.Mock()
        stdin.isatty.return_value = True
        with mock.patch("password_vault.cli.sys.stdin", stdin):
            with mock.patch("password_vault.cli.getpass.getpass",
                            return_value="typed") as hidden:
                self.assertEqual(default_ask_secret("Password: "), "typed")
        hidden.assert_called_once()

    def test_a_pipe_is_read_as_a_plain_line(self):
        """The fix for a menu that would otherwise hang on Windows.

        getpass reads from the console rather than from stdin, so a session fed
        from a file waits for a keystroke that never arrives.
        """
        default_ask_secret._warned = False
        stdin = io.StringIO("from a pipe\n")
        stdin.isatty = lambda: False
        with mock.patch("password_vault.cli.sys.stdin", stdin):
            with redirect_stdout(io.StringIO()) as printed:
                self.assertEqual(default_ask_secret("Password: "), "from a pipe")
        self.assertIn("visible", printed.getvalue())

    def test_the_warning_is_printed_once_and_not_on_every_question(self):
        default_ask_secret._warned = False
        stdin = io.StringIO("one\ntwo\n")
        stdin.isatty = lambda: False
        with mock.patch("password_vault.cli.sys.stdin", stdin):
            with redirect_stdout(io.StringIO()) as printed:
                default_ask_secret("Password: ")
                default_ask_secret("Again: ")
        self.assertEqual(printed.getvalue().count("visible"), 1)

    def test_the_end_of_the_input_stops_the_program(self):
        default_ask_secret._warned = True
        stdin = io.StringIO("")
        stdin.isatty = lambda: False
        with mock.patch("password_vault.cli.sys.stdin", stdin):
            with redirect_stdout(io.StringIO()):
                with self.assertRaises(KeyboardInterrupt):
                    default_ask_secret("Password: ")


if __name__ == "__main__":
    unittest.main()
