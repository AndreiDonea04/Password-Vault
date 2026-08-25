"""Writing the whole vault out to one encrypted text file, and reading it back.

A backup of a password vault is the vault. Copying the entries into a plain
file would undo everything the rest of the program does, so the backup is
encrypted the same way the vault is, with its own fresh salt.

The password for a backup is asked for separately rather than taken from the
master password. That way a backup can be handed to somebody, or left on a
different machine, without giving away the password that opens the vault
itself. Using the master password again is allowed; it is just not assumed.

The file looks like this, and is meant to be readable enough that somebody
finding it in five years can tell what it is and what would open it:

    Password Vault backup
    format: 1
    created: 2026-08-18 00:45:12
    entries: 12
    kdf: scrypt n=32768 r=8 p=1
    salt: 5Jd2...
    -----BEGIN VAULT BACKUP-----
    gAAAAABm...
    -----END VAULT BACKUP-----

Everything above the BEGIN line is in the clear and has to be: without the salt
and the cost, the password could not be turned back into the key. None of it
says anything about what is in the vault beyond how many entries there are.
"""

import base64
import json
from pathlib import Path
from typing import List

from .crypto import KdfParameters, VaultCipher
from .errors import BackupError, DecryptionError, ValidationError
from .models import Credential, now_stamp

BACKUP_FORMAT = 1
BEGIN_MARKER = "-----BEGIN VAULT BACKUP-----"
END_MARKER = "-----END VAULT BACKUP-----"
LINE_WIDTH = 76


class BackupExporter:
    """Writes and reads the encrypted backup file."""

    # --- writing one -------------------------------------------------------

    def export(self, entries: List[Credential], path: Path, password: str) -> int:
        """Writes every entry to that file, encrypted under that password.

        Hands back how many entries were written.
        """
        if not password:
            raise ValidationError("password", "A backup needs a password of its own.")
        path = Path(path)

        payload = json.dumps(
            {
                "format": BACKUP_FORMAT,
                "entries": [
                    {
                        "site": entry.site,
                        "username": entry.username,
                        "password": entry.password,
                        "notes": entry.notes,
                        "created_at": entry.created_at,
                        "updated_at": entry.updated_at,
                    }
                    for entry in entries
                ],
            },
            ensure_ascii=False,
        )

        parameters = KdfParameters.new()
        cipher = VaultCipher.from_password(password, parameters)
        token = cipher.encrypt(payload).decode("ascii")

        lines = [
            "Password Vault backup",
            f"format: {BACKUP_FORMAT}",
            f"created: {now_stamp()}",
            f"entries: {len(entries)}",
            f"kdf: scrypt n={parameters.n} r={parameters.r} p={parameters.p}",
            f"salt: {base64.b64encode(parameters.salt).decode('ascii')}",
            BEGIN_MARKER,
        ]
        lines += [token[at:at + LINE_WIDTH] for at in range(0, len(token), LINE_WIDTH)]
        lines.append(END_MARKER)

        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        except OSError as error:
            raise BackupError(f"The backup could not be written to {path}: {error}") from error
        return len(entries)

    # --- reading one back --------------------------------------------------

    def load(self, path: Path, password: str) -> List[Credential]:
        """The entries out of a backup file.

        Raises BackupError when the file is not a backup or has been damaged,
        and DecryptionError when the password is wrong. The two are kept apart
        so the user is told which of the two problems they have.
        """
        path = Path(path)
        try:
            text = path.read_text(encoding="utf-8")
        except OSError as error:
            raise BackupError(f"The backup {path} could not be read: {error}") from error

        header, token = self._split(text, path)
        parameters = self._parameters_from(header, path)

        cipher = VaultCipher.from_password(password, parameters)
        try:
            payload = cipher.decrypt(token.encode("ascii"))
        except DecryptionError as error:
            raise DecryptionError(
                "That is not the password this backup was written with, or the "
                "file has been changed since."
            ) from error

        try:
            data = json.loads(payload)
            entries = data["entries"]
        except (ValueError, KeyError, TypeError) as error:
            raise BackupError(
                f"The backup {path} decrypted but does not hold a list of entries."
            ) from error

        return [self._to_credential(item, path) for item in entries]

    # --- the pieces of the file --------------------------------------------

    @staticmethod
    def _split(text: str, path: Path):
        """The header lines and the encrypted body, or BackupError."""
        if BEGIN_MARKER not in text or END_MARKER not in text:
            raise BackupError(
                f"{path} does not look like a vault backup: the "
                f"{BEGIN_MARKER} line is missing.")
        head, _, rest = text.partition(BEGIN_MARKER)
        body, _, _ = rest.partition(END_MARKER)
        token = "".join(body.split())
        if not token:
            raise BackupError(f"The backup {path} holds no encrypted data.")
        return head, token

    @staticmethod
    def _parameters_from(header: str, path: Path) -> KdfParameters:
        """Reads the salt and the scrypt cost out of the header."""
        fields = {}
        for line in header.splitlines():
            name, separator, value = line.partition(":")
            if separator:
                fields[name.strip().lower()] = value.strip()

        if "salt" not in fields:
            raise BackupError(f"The backup {path} has no salt line, so nothing can open it.")
        try:
            salt = base64.b64decode(fields["salt"], validate=True)
        except (ValueError, TypeError) as error:
            raise BackupError(f"The salt in {path} is not readable.") from error

        # scrypt n=32768 r=8 p=1
        cost = {"n": 2 ** 15, "r": 8, "p": 1}
        for part in fields.get("kdf", "").split():
            name, separator, value = part.partition("=")
            if separator and name in cost:
                try:
                    cost[name] = int(value)
                except ValueError as error:
                    raise BackupError(
                        f"The kdf line in {path} is not readable.") from error
        try:
            return KdfParameters(salt=salt, n=cost["n"], r=cost["r"], p=cost["p"])
        except ValueError as error:
            raise BackupError(f"The kdf settings in {path} make no sense: {error}") from error

    @staticmethod
    def _to_credential(item, path: Path) -> Credential:
        try:
            return Credential(
                site=item["site"],
                username=item["username"],
                password=item["password"],
                notes=item.get("notes", ""),
            )
        except (KeyError, TypeError) as error:
            raise BackupError(
                f"An entry in {path} is missing a field.") from error
