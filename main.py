"""Password Vault - the way in.

Everything the program does lives in password_vault/. This file only reads the
command line, builds the vault and hands it to the window or to the menu.
"""

import argparse
import sys
from pathlib import Path

from password_vault import __version__
from password_vault.errors import VaultError
from password_vault.paths import VAULT_FILE
from password_vault.vault import Vault


def parse_arguments(argv=None):
    parser = argparse.ArgumentParser(
        prog="password-vault",
        description="A password manager that keeps its entries encrypted in a "
                    "SQLite file.")
    parser.add_argument("--cli", action="store_true",
                        help="use the console menu instead of the window")
    parser.add_argument("--file", metavar="PATH", default=str(VAULT_FILE),
                        help=f"the vault file to open (default: {VAULT_FILE})")
    parser.add_argument("--version", action="version",
                        version=f"Password Vault {__version__}")
    return parser.parse_args(argv)


def main(argv=None) -> int:
    arguments = parse_arguments(argv)
    vault = Vault(Path(arguments.file))

    try:
        if arguments.cli:
            from password_vault.cli import ConsoleApp
            return ConsoleApp(vault).run()

        try:
            from password_vault.gui import VaultWindow
        except ImportError as error:
            # tkinter is missing, which on Linux is a separate package. The menu
            # does everything the window does, so say so rather than stopping.
            print(f"The window cannot be opened ({error}).\n"
                  f"Falling back on the console menu; --cli skips this message.\n",
                  file=sys.stderr)
            from password_vault.cli import ConsoleApp
            return ConsoleApp(vault).run()

        return VaultWindow(vault).run()
    except VaultError as error:
        print(f"The vault cannot be opened: {error}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        return 0


if __name__ == "__main__":
    sys.exit(main())
