"""Where the program keeps its files.

Everything lives in one folder in the home directory, so the vault is not
scattered about and a backup of that one folder is a backup of everything.
"""

import os
from pathlib import Path

APP_DIR = Path.home() / ".password_vault"

#: The vault: the master password record and every entry, all in one SQLite file.
VAULT_FILE = APP_DIR / "vault.db"

#: Where an exported backup is offered by default.
DEFAULT_EXPORT = APP_DIR / "vault-backup.txt"


def ensure_app_dir(path: Path = APP_DIR) -> Path:
    """Makes the folder if it is not there, and keeps other users out of it.

    The permissions only mean something on Linux and macOS. Windows ignores
    them, which is why the vault does not rely on them for anything: what is
    secret inside the file is encrypted whatever the folder allows.
    """
    path.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(path, 0o700)
    except OSError:
        # A file system that has no idea what a permission is. Not fatal.
        pass
    return path


def restrict_file(path: Path) -> None:
    """Asks the system to let nobody but the owner read this file."""
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass
