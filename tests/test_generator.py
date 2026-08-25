"""The password generator, the strength estimate, and the field checks."""

import string
import unittest

from password_vault.errors import ValidationError
from password_vault.generator import (
    AMBIGUOUS,
    SYMBOLS,
    GeneratorSettings,
    PasswordGenerator,
)
from password_vault.strength import bar, estimate

#: Enough samples that a generator quietly ignoring one of its settings shows
#: up, without the tests taking any noticeable time.
SAMPLES = 300


class SettingsTests(unittest.TestCase):

    def test_the_default_length_is_not_a_short_one(self):
        self.assertGreaterEqual(GeneratorSettings().length, 16)

    def test_a_length_outside_the_range_is_refused(self):
        for length in (0, 3, 129, 10000):
            with self.assertRaises(ValidationError):
                GeneratorSettings(length=length)

    def test_a_length_that_is_not_a_whole_number_is_refused(self):
        for length in ("20", 20.5, None, True):
            with self.assertRaises(ValidationError):
                GeneratorSettings(length=length)

    def test_turning_every_kind_of_character_off_is_refused(self):
        with self.assertRaises(ValidationError):
            GeneratorSettings(lowercase=False, uppercase=False,
                              digits=False, symbols=False)

    def test_the_ends_of_the_range_are_allowed(self):
        self.assertEqual(GeneratorSettings(length=4).length, 4)
        self.assertEqual(GeneratorSettings(length=128).length, 128)


class GeneratingTests(unittest.TestCase):

    def setUp(self):
        self.generator = PasswordGenerator()

    def test_the_password_is_the_length_that_was_asked_for(self):
        for length in (4, 8, 20, 64, 128):
            generated = PasswordGenerator(GeneratorSettings(length=length)).generate()
            self.assertEqual(len(generated), length)

    def test_two_passwords_are_never_the_same(self):
        made = self.generator.generate_many(SAMPLES)
        self.assertEqual(len(set(made)), SAMPLES)

    def test_every_kind_of_character_that_was_asked_for_turns_up(self):
        for generated in self.generator.generate_many(SAMPLES):
            self.assertTrue(any(c.islower() for c in generated), generated)
            self.assertTrue(any(c.isupper() for c in generated), generated)
            self.assertTrue(any(c.isdigit() for c in generated), generated)
            self.assertTrue(any(c in SYMBOLS for c in generated), generated)

    def test_nothing_turns_up_that_was_asked_to_stay_out(self):
        settings = GeneratorSettings(length=30, symbols=False, digits=False)
        for generated in PasswordGenerator(settings).generate_many(50):
            self.assertTrue(all(c in string.ascii_letters for c in generated), generated)

    def test_look_alike_characters_can_be_left_out(self):
        settings = GeneratorSettings(length=40, avoid_ambiguous=True)
        for generated in PasswordGenerator(settings).generate_many(50):
            for character in AMBIGUOUS:
                self.assertNotIn(character, generated)

    def test_the_kinds_do_not_always_come_in_the_same_order(self):
        """The one that catches a missing shuffle.

        A generator that takes one character of each kind and then fills the
        rest would put a lowercase letter first every single time. Over three
        hundred passwords the first character has to vary.
        """
        first_is_lower = {generated[0].islower()
                          for generated in self.generator.generate_many(SAMPLES)}
        self.assertEqual(first_is_lower, {True, False})

    def test_the_characters_are_spread_over_the_whole_alphabet(self):
        # A generator stuck on a handful of characters would still pass every
        # test above. Twenty thousand characters should touch most of the pool.
        seen = set("".join(
            PasswordGenerator(GeneratorSettings(length=64)).generate_many(SAMPLES)))
        self.assertGreater(len(seen), 60)

    def test_asking_for_several_gives_several(self):
        self.assertEqual(len(self.generator.generate_many(7)), 7)

    def test_asking_for_none_is_refused(self):
        with self.assertRaises(ValidationError):
            self.generator.generate_many(0)

    def test_a_generated_password_is_rated_strong(self):
        # The generator and the strength estimate have to agree, or the program
        # offers a password and then warns about it.
        for generated in self.generator.generate_many(20):
            self.assertGreaterEqual(estimate(generated).score, 3)


class StrengthTests(unittest.TestCase):

    def test_an_empty_password_scores_nothing(self):
        self.assertEqual(estimate("").score, 0)

    def test_a_long_random_password_scores_full_marks(self):
        self.assertEqual(estimate("p2w2quRKSEb,Q!]oR^X{").score, 4)

    def test_the_usual_bad_ones_are_called_weak(self):
        for bad in ("password", "qwerty123", "abc123", "letmein", "admin"):
            self.assertTrue(estimate(bad).is_weak, bad)

    def test_word_then_digits_is_seen_through(self):
        self.assertTrue(estimate("hunter2").is_weak)

    def test_a_short_password_is_weak_however_mixed_it_is(self):
        self.assertTrue(estimate("aB3$x").is_weak)

    def test_a_long_passphrase_does_well(self):
        self.assertGreaterEqual(estimate("correct horse battery staple").score, 3)

    def test_repeating_one_character_is_marked_down(self):
        plain = estimate("aaaaaaaaaaaaaaaa")
        varied = estimate("aqzwsxedcrfvtgby")
        self.assertLess(plain.bits, varied.bits)

    def test_longer_is_stronger_all_else_being_equal(self):
        self.assertLess(estimate("aQ3$xY7!").bits, estimate("aQ3$xY7!mN2@pL5#").bits)

    def test_repeating_a_block_does_not_count_as_being_twice_as_long(self):
        """aQ3$ four times over is not four times the password aQ3$ is.

        The character count says it should be, which is why the estimate knocks
        down a password built from a handful of characters. Worth pinning down,
        because it is the one place where the count of characters and the real
        difficulty part company by a wide margin.
        """
        block = estimate("aQ3$aQ3$")
        repeated = estimate("aQ3$aQ3$aQ3$aQ3$")
        self.assertLess(repeated.bits, 2 * block.bits)
        self.assertTrue(repeated.notes)

    def test_a_reason_is_given_when_a_password_is_marked_down(self):
        self.assertTrue(estimate("password123").notes)

    def test_the_bar_grows_with_the_score(self):
        weak = bar(estimate("abc"))
        strong = bar(estimate("p2w2quRKSEb,Q!]oR^X{"))
        self.assertLess(weak.count("#"), strong.count("#"))
        self.assertEqual(len(weak), len(strong))


if __name__ == "__main__":
    unittest.main()
