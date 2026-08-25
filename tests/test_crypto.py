"""The key derivation and the encryption.

These are the tests that matter most in this program. Everything else can be
wrong and be noticed; if this part is wrong, the vault still looks as though it
works while giving nothing away about the fact that it does not.
"""

import base64
import unittest

from password_vault.crypto import (
    SALT_BYTES,
    KdfParameters,
    KeyDerivation,
    VaultCipher,
    random_token,
)
from password_vault.errors import DecryptionError

# A deliberately cheap n, so the tests are not slow. The program itself uses
# 2**15; nothing here depends on the number beyond it being a legal one.
CHEAP = dict(n=2 ** 12, r=8, p=1)


def cheap_parameters(salt: bytes = b"0123456789abcdef") -> KdfParameters:
    return KdfParameters(salt=salt, **CHEAP)


class KdfParametersTests(unittest.TestCase):

    def test_new_parameters_get_a_random_salt(self):
        first, second = KdfParameters.new(), KdfParameters.new()
        self.assertEqual(len(first.salt), SALT_BYTES)
        self.assertNotEqual(first.salt, second.salt)

    def test_the_default_cost_is_not_a_token_one(self):
        # If this is ever lowered, guessing the master password gets cheaper by
        # exactly the same factor, so it is worth a test noticing.
        self.assertGreaterEqual(KdfParameters.new().n, 2 ** 14)

    def test_a_short_salt_is_refused(self):
        with self.assertRaises(ValueError):
            KdfParameters(salt=b"abc")

    def test_n_has_to_be_a_power_of_two(self):
        with self.assertRaises(ValueError):
            KdfParameters(salt=b"0123456789abcdef", n=5000)

    def test_r_and_p_have_to_be_positive(self):
        with self.assertRaises(ValueError):
            KdfParameters(salt=b"0123456789abcdef", n=2 ** 12, r=0)
        with self.assertRaises(ValueError):
            KdfParameters(salt=b"0123456789abcdef", n=2 ** 12, p=0)


class KeyDerivationTests(unittest.TestCase):

    def test_the_same_password_and_salt_give_the_same_key(self):
        parameters = cheap_parameters()
        self.assertEqual(
            KeyDerivation.derive("a password", parameters),
            KeyDerivation.derive("a password", parameters))

    def test_a_different_password_gives_a_different_key(self):
        parameters = cheap_parameters()
        self.assertNotEqual(
            KeyDerivation.derive("a password", parameters),
            KeyDerivation.derive("a passwore", parameters))

    def test_the_same_password_under_a_different_salt_gives_a_different_key(self):
        # This is what the salt is for: two people who pick the same master
        # password do not end up with the same key, so one cracked vault says
        # nothing about the other.
        self.assertNotEqual(
            KeyDerivation.derive("a password", cheap_parameters(b"0123456789abcdef")),
            KeyDerivation.derive("a password", cheap_parameters(b"fedcba9876543210")))

    def test_the_key_is_the_shape_fernet_wants(self):
        key = KeyDerivation.derive("a password", cheap_parameters())
        self.assertEqual(len(base64.urlsafe_b64decode(key)), 32)

    def test_a_password_that_is_not_text_is_refused(self):
        with self.assertRaises(TypeError):
            KeyDerivation.derive(b"bytes are not a password", cheap_parameters())

    def test_an_empty_password_still_derives(self):
        # Refusing an empty master password is the validator's job, not this
        # one's. Here it only has to not fall over.
        self.assertTrue(KeyDerivation.derive("", cheap_parameters()))


class VaultCipherTests(unittest.TestCase):

    def setUp(self):
        self.parameters = cheap_parameters()
        self.cipher = VaultCipher.from_password("a password", self.parameters)

    def test_what_goes_in_comes_back_out(self):
        for text in ("hunter2", "", "a" * 500, "spaces  and  tabs\tin  it",
                     "accented: Bronte", "symbols: !@#$%^&*()"):
            self.assertEqual(self.cipher.decrypt(self.cipher.encrypt(text)), text)

    def test_the_same_text_encrypts_differently_every_time(self):
        # Otherwise anyone reading the file could see which entries share a
        # password, without decrypting a single one of them.
        self.assertNotEqual(self.cipher.encrypt("same"), self.cipher.encrypt("same"))

    def test_the_plain_text_is_nowhere_in_the_token(self):
        token = self.cipher.encrypt("hunter2")
        self.assertNotIn(b"hunter2", token)

    def test_another_password_cannot_decrypt(self):
        token = self.cipher.encrypt("hunter2")
        other = VaultCipher.from_password("another password", self.parameters)
        with self.assertRaises(DecryptionError):
            other.decrypt(token)

    def test_an_edited_token_is_refused_rather_than_decrypted_into_rubbish(self):
        # This is what the HMAC inside Fernet buys. Without it, somebody who
        # could write to the vault file could change a stored password and the
        # program would hand back whatever fell out.
        token = bytearray(self.cipher.encrypt("hunter2"))
        token[-1] ^= 0x01
        with self.assertRaises(DecryptionError):
            self.cipher.decrypt(bytes(token))

    def test_a_truncated_token_is_refused(self):
        token = self.cipher.encrypt("hunter2")
        with self.assertRaises(DecryptionError):
            self.cipher.decrypt(token[:-4])

    def test_something_that_is_not_a_token_at_all_is_refused(self):
        with self.assertRaises(DecryptionError):
            self.cipher.decrypt(b"this was never a token")

    def test_decrypting_nothing_is_a_mistake_not_a_wrong_password(self):
        with self.assertRaises(TypeError):
            self.cipher.decrypt(None)
        with self.assertRaises(TypeError):
            self.cipher.encrypt(None)


class VerifierTests(unittest.TestCase):

    def setUp(self):
        self.parameters = cheap_parameters()
        self.cipher = VaultCipher.from_password("a password", self.parameters)
        self.verifier = self.cipher.make_verifier()

    def test_the_right_password_matches(self):
        again = VaultCipher.from_password("a password", self.parameters)
        self.assertTrue(again.verifier_matches(self.verifier))

    def test_the_wrong_password_does_not(self):
        other = VaultCipher.from_password("not the password", self.parameters)
        self.assertFalse(other.verifier_matches(self.verifier))

    def test_a_wrong_password_is_answered_with_false_and_not_an_exception(self):
        other = VaultCipher.from_password("not the password", self.parameters)
        self.assertIs(other.verifier_matches(self.verifier), False)

    def test_rubbish_in_place_of_a_verifier_does_not_match(self):
        self.assertFalse(self.cipher.verifier_matches(b"not a verifier"))

    def test_the_verifier_gives_nothing_away_about_the_password(self):
        verifier = self.cipher.make_verifier()
        self.assertNotIn(b"a password", verifier)


class RandomTokenTests(unittest.TestCase):

    def test_two_tokens_differ(self):
        self.assertNotEqual(random_token(), random_token())

    def test_a_token_is_long_enough_to_be_unique(self):
        self.assertGreaterEqual(len(random_token()), 32)


if __name__ == "__main__":
    unittest.main()
