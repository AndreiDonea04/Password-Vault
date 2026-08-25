"""Turning the master password into a key, and the key into encryption.

This is the one place in the program that encrypts anything, and it is
deliberately short: none of the cryptography here was invented for this
project. Fernet does the encrypting, scrypt turns the password into the key,
and both come from the `cryptography` package.

How it fits together:

    master password  --scrypt(salt)-->  32 bytes  --base64-->  Fernet key
                                                                   |
                                    the password and the notes of every entry

The salt is random and is kept in the vault file. The key never is: it exists
only while the program is running and the vault is unlocked. There is nothing
written down anywhere that a master password could be worked out from, which
is also why a forgotten master password cannot be recovered - not by the user,
and not by anyone who takes the file.

Why scrypt and not a plain hash: a password typed by a person is short enough
to be guessed by trying millions of them. scrypt makes each attempt cost time
and, more to the point, memory, so a machine built to try many at once cannot
try many at once.

Why Fernet and not AES on its own: Fernet is AES-128 in CBC mode with an
HMAC-SHA256 over the result. The HMAC is the part that matters here. Without
it, someone who could edit the vault file could change the stored bytes and
the program would decrypt them into something else without noticing. With it,
any edited value fails to decrypt at all. Fernet also puts a fresh random IV
in every token, so two entries with the same password do not look the same in
the file.
"""

import base64
import hmac
import os
import secrets
from dataclasses import dataclass

from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

from .errors import DecryptionError

#: How long the salt is. 16 random bytes is the usual size and is far more than
#: enough for the salt never to repeat between two vaults.
SALT_BYTES = 16

#: What the verifier holds once decrypted. Any short constant would do; the
#: point is only that the program knows what it should read back.
VERIFIER_PLAINTEXT = b"password-vault-v1"


@dataclass(frozen=True)
class KdfParameters:
    """The salt and the cost of turning the master password into a key.

    They are kept in the vault file next to the entries, rather than written
    into the program, so that a vault made today still opens if the numbers are
    raised for new vaults tomorrow.
    """

    salt: bytes
    #: The work factor. 2**15 asks for about 32 MB of memory and a tenth of a
    #: second per attempt on an ordinary machine: not enough to be noticed when
    #: unlocking once, and a great deal when trying to guess.
    n: int = 2 ** 15
    r: int = 8
    p: int = 1

    @classmethod
    def new(cls) -> "KdfParameters":
        """Fresh parameters with a random salt, for a brand new vault."""
        return cls(salt=os.urandom(SALT_BYTES))

    def __post_init__(self) -> None:
        if len(self.salt) < 8:
            raise ValueError("The salt is too short to be any use.")
        if self.n < 2 ** 12 or (self.n & (self.n - 1)) != 0:
            raise ValueError("n has to be a power of two and not a small one.")
        if self.r < 1 or self.p < 1:
            raise ValueError("r and p have to be at least 1.")


class KeyDerivation:
    """Turns a password and a salt into the key Fernet works with."""

    @staticmethod
    def derive(password: str, parameters: KdfParameters) -> bytes:
        """The key for that password. The same password and salt always give
        the same key, which is the whole reason the salt is kept."""
        if not isinstance(password, str):
            raise TypeError("The master password has to be text.")
        raw = Scrypt(
            salt=parameters.salt,
            length=32,
            n=parameters.n,
            r=parameters.r,
            p=parameters.p,
        ).derive(password.encode("utf-8"))
        # Fernet wants its key as url-safe base64 rather than plain bytes.
        return base64.urlsafe_b64encode(raw)


class VaultCipher:
    """Encrypts and decrypts one value at a time with the vault key.

    Everything the vault has to keep secret goes through here, so if the way
    values are encrypted ever changes, it changes in this class alone.
    """

    def __init__(self, key: bytes) -> None:
        self._fernet = Fernet(key)

    # --- building one ------------------------------------------------------

    @classmethod
    def from_password(cls, password: str, parameters: KdfParameters) -> "VaultCipher":
        return cls(KeyDerivation.derive(password, parameters))

    # --- the work ----------------------------------------------------------

    def encrypt(self, text: str) -> bytes:
        """One value as a Fernet token. Two calls with the same text give two
        different tokens, because the IV inside is random every time."""
        if text is None:
            raise TypeError("There is nothing to encrypt.")
        return self._fernet.encrypt(text.encode("utf-8"))

    def decrypt(self, token: bytes) -> str:
        """The value back. Raises DecryptionError when the token was written
        under another master password, or has been edited since."""
        if token is None:
            raise TypeError("There is nothing to decrypt.")
        try:
            return self._fernet.decrypt(bytes(token)).decode("utf-8")
        except (InvalidToken, TypeError, ValueError) as error:
            raise DecryptionError(
                "A stored value could not be decrypted. The vault file has "
                "been damaged or edited, or it belongs to another master "
                "password."
            ) from error

    # --- proving that the master password was right ------------------------

    def make_verifier(self) -> bytes:
        """A small token kept in the vault so a master password can be checked.

        Nothing about the password can be worked out from it that could not be
        worked out from the entries themselves: it is the same encryption over
        a known short constant.
        """
        return self.encrypt(VERIFIER_PLAINTEXT.decode("ascii"))

    def verifier_matches(self, verifier: bytes) -> bool:
        """True when this key is the key that wrote that verifier."""
        try:
            plain = self.decrypt(verifier)
        except DecryptionError:
            return False
        return hmac.compare_digest(plain.encode("utf-8"), VERIFIER_PLAINTEXT)


def random_token(length: int = 32) -> str:
    """A url-safe random string, used where a unique name is wanted."""
    return secrets.token_urlsafe(length)
