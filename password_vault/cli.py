"""The vault from a terminal.

The one thing worth pointing out here is how passwords are typed. At a keyboard
everything secret is read with getpass, which does not echo, so a master
password never appears on the screen and never lands in the scrollback of a
terminal somebody else can scroll back through. Fed from a file or a pipe, that
is not possible and the line is read plainly instead, with a warning saying so;
see `default_ask_secret` for why.

Nothing in this file encrypts anything or knows what SQL is. It asks questions
and calls Vault.
"""

import getpass
import sys
from pathlib import Path
from typing import Callable, List, Optional

from .errors import ValidationError, VaultError
from .generator import GeneratorSettings, PasswordGenerator
from .models import Credential
from .paths import DEFAULT_EXPORT, short_path
from .strength import bar, estimate
from .vault import Vault

RULE = "=" * 62


def default_ask_secret(prompt: str) -> str:
    """Reads a password without showing it, where that is possible.

    getpass reads straight from the console, which is exactly what is wanted
    from a keyboard and is a trap everywhere else: on Windows it goes to the
    console whatever stdin has been pointed at, so a menu fed from a file or a
    pipe waits for a key that is never coming. When stdin is not a terminal the
    line is read normally instead, and the user is told once that it will be
    visible, because a password echoed without warning is worse than one echoed
    with it.
    """
    if sys.stdin is not None and sys.stdin.isatty():
        return getpass.getpass(prompt)

    if not getattr(default_ask_secret, "_warned", False):
        print("  Note: the input is not a terminal, so what you type will be "
              "visible.")
        default_ask_secret._warned = True
    print(prompt, end="", flush=True)
    line = sys.stdin.readline()
    if not line:
        raise KeyboardInterrupt
    return line.rstrip("\r\n")


class ConsoleApp:
    """The console menu and what each of its entries does."""

    def __init__(self, vault: Vault,
                 ask_secret: Optional[Callable[[str], str]] = None) -> None:
        self.vault = vault
        # Hidden input from a keyboard; a test hands in something it can script.
        self._ask_secret = ask_secret or default_ask_secret
        self._running = False

    # --- asking things -----------------------------------------------------

    @staticmethod
    def _ask(prompt: str) -> str:
        try:
            return input(prompt).strip()
        except EOFError:
            raise KeyboardInterrupt from None

    def _ask_checked(self, prompt: str, check, current: Optional[str] = None) -> str:
        """Asks until the answer passes the check.

        When `current` is given, an empty answer keeps it, which is what makes
        editing one field of an entry bearable.
        """
        shown = f"{prompt} [{current}]: " if current is not None else f"{prompt}: "
        while True:
            answer = self._ask(shown)
            if not answer and current is not None:
                return current
            try:
                return check(answer)
            except ValidationError as error:
                print(f"  {error} Please try again.")

    def _ask_yes_no(self, prompt: str, default: bool = False) -> bool:
        suffix = " [Y/n]: " if default else " [y/N]: "
        while True:
            answer = self._ask(prompt + suffix).lower()
            if not answer:
                return default
            if answer in ("y", "yes"):
                return True
            if answer in ("n", "no"):
                return False
            print("  Please answer y or n.")

    def _ask_entry_password(self, current: Optional[str] = None) -> str:
        """The password of an entry: typed twice, generated, or left as it is."""
        while True:
            if current is not None:
                print("  Password: press Enter to keep it, g to generate a new one.")
            else:
                print("  Password: type one, or g to have one generated.")
            first = self._ask_secret("  Password: ")

            if not first and current is not None:
                return current
            if first.lower() == "g":
                generated = self._generate_interactively()
                if generated:
                    return generated
                continue
            if not first:
                print("  The password cannot be left empty.")
                continue

            again = self._ask_secret("  Again: ")
            if first != again:
                print("  Those two do not match.")
                continue

            quality = estimate(first)
            if quality.is_weak and not self._ask_yes_no(
                    f"  That password looks {quality.label}. Use it anyway?", False):
                continue
            return first

    # --- printing things ---------------------------------------------------

    @staticmethod
    def _print_table(entries: List[Credential]) -> None:
        if not entries:
            print("  There is nothing to show.")
            return
        width_id = max(2, max(len(str(e.id)) for e in entries))
        width_site = min(34, max(4, max(len(e.site) for e in entries)))
        width_user = min(26, max(9, max(len(e.username) for e in entries)))

        def fit(text, width):
            return text.ljust(width) if len(text) <= width else text[:width - 3] + "..."

        print(f"  {'ID'.ljust(width_id)} | {fit('Site', width_site)} | "
              f"{fit('User name', width_user)} | Password | Notes")
        print("  " + "-" * (width_id + width_site + width_user + 30))
        for entry in entries:
            notes = "yes" if entry.notes else "-"
            print(f"  {str(entry.id).ljust(width_id)} | {fit(entry.site, width_site)} | "
                  f"{fit(entry.username, width_user)} | {'*' * 8} | {notes}")
        print(f"\n  {len(entries)} entr{'y' if len(entries) == 1 else 'ies'}.")

    @staticmethod
    def _print_entry(entry: Credential, reveal: bool = False) -> None:
        quality = estimate(entry.password)
        print(f"  ID        : {entry.id}")
        print(f"  Site      : {entry.site}")
        print(f"  User name : {entry.username}")
        print(f"  Password  : {entry.password if reveal else entry.masked_password}")
        print(f"  Strength  : {bar(quality)} {quality.label} ({quality.bits:.0f} bits)")
        print(f"  Notes     : {entry.notes or '-'}")
        print(f"  Added     : {entry.created_at}")
        print(f"  Changed   : {entry.updated_at}")

    # --- the way in --------------------------------------------------------

    def run(self) -> int:
        """Unlocks the vault, runs the menu, and locks it again on the way out."""
        try:
            if not self._open_vault():
                return 1
            self._menu_loop()
        except KeyboardInterrupt:
            print("\n  Stopped.")
        finally:
            self.vault.close()
        return 0

    def _open_vault(self) -> bool:
        print(f"\n{RULE}\n  Password Vault\n  {short_path(self.vault.path)}\n{RULE}")
        if self.vault.is_new:
            return self._first_run()

        for attempt in range(3, 0, -1):
            try:
                self.vault.unlock(self._ask_secret("  Master password: "))
                return True
            except VaultError as error:
                remaining = attempt - 1
                print(f"  {error}"
                      + (f" {remaining} attempt(s) left.\n" if remaining else "\n"))
        print("  The vault stays locked.")
        return False

    def _first_run(self) -> bool:
        print("\n  There is no vault here yet, so this sets one up.\n"
              "  The master password is the only way in. It is not written down\n"
              "  anywhere, not even scrambled, so if it is forgotten the entries\n"
              "  cannot be recovered by anyone, including this program.\n")
        while True:
            first = self._ask_secret("  Choose a master password: ")
            try:
                from .validation import check_master_password
                check_master_password(first)
            except ValidationError as error:
                print(f"  {error}")
                continue
            quality = estimate(first)
            print(f"  Strength: {bar(quality)} {quality.label}")
            if quality.is_weak and not self._ask_yes_no("  Use it anyway?", False):
                continue
            if first != self._ask_secret("  Type it again: "):
                print("  Those two do not match.")
                continue
            self.vault.create(first)
            print("\n  The vault is ready.")
            return True

    # --- the menu ----------------------------------------------------------

    def _menu_loop(self) -> None:
        actions = {
            "1": ("List every entry", self._list_entries),
            "2": ("Search", self._search),
            "3": ("Show one entry, with the password", self._reveal),
            "4": ("Add an entry", self._add),
            "5": ("Edit an entry", self._edit),
            "6": ("Delete an entry", self._delete),
            "7": ("Generate a password", self._generate_only),
            "8": ("Export an encrypted backup", self._export),
            "9": ("Restore from a backup", self._import),
            "c": ("Change the master password", self._change_master),
            "l": ("Lock and quit", self._quit),
            "q": ("Lock and quit", self._quit),
        }

        self._running = True
        while self._running:
            print(f"\n{RULE}")
            print(f"  Password Vault - {self.vault.count()} entr"
                  f"{'y' if self.vault.count() == 1 else 'ies'}")
            print(RULE)
            for key in ("1", "2", "3", "4", "5", "6"):
                print(f"  [{key}]  {actions[key][0]}")
            print()
            for key in ("7", "8", "9", "c"):
                print(f"  [{key}]  {actions[key][0]}")
            print(f"\n  [q]  {actions['q'][0]}\n")

            choice = self._ask("  Choose: ").lower()
            if choice not in actions:
                print("  There is no such choice on the menu.")
                continue
            print()
            try:
                actions[choice][1]()
            except VaultError as error:
                print(f"  {error}")

    def _quit(self) -> None:
        self._running = False
        self.vault.lock()
        print("  The vault is locked. Goodbye.")

    # --- the entries of the menu -------------------------------------------

    def _list_entries(self) -> None:
        self._print_table(self.vault.all())

    def _search(self) -> None:
        found = self.vault.search(self._ask("  Site or user name: "))
        if not found:
            print("  Nothing matches.")
        else:
            self._print_table(found)

    def _pick_entry(self, prompt: str) -> Optional[Credential]:
        entries = self.vault.all()
        if not entries:
            print("  The vault is empty.")
            return None
        self._print_table(entries)
        print()
        answer = self._ask(prompt)
        if not answer.isdigit():
            print("  That is not an id.")
            return None
        entry = self.vault.find(int(answer))
        if entry is None:
            print(f"  There is no entry with id {answer}.")
        return entry

    def _reveal(self) -> None:
        entry = self._pick_entry("  Id to show: ")
        if entry is None:
            return
        print("\n  The password is about to be printed on the screen.")
        if not self._ask_yes_no("  Show it?", False):
            self._print_entry(entry, reveal=False)
            return
        print()
        self._print_entry(entry, reveal=True)

    def _add(self) -> None:
        from .validation import check_notes, check_site, check_username
        print("  Add an entry\n  ------------")
        site = self._ask_checked("  Site", check_site)
        username = self._ask_checked("  User name", check_username)
        password = self._ask_entry_password()
        notes = self._ask_checked("  Notes (may be left empty)", check_notes, current="")
        entry = self.vault.add(site, username, password, notes)
        print(f"\n  Added {entry.label}.")

    def _edit(self) -> None:
        from .validation import check_notes, check_site, check_username
        entry = self._pick_entry("  Id to edit: ")
        if entry is None:
            return
        print("\n  Press Enter at a field to leave it as it is.\n")
        site = self._ask_checked("  Site", check_site, entry.site)
        username = self._ask_checked("  User name", check_username, entry.username)
        password = self._ask_entry_password(entry.password)
        notes = self._ask_checked("  Notes", check_notes, entry.notes)
        self.vault.update(entry.edited(
            site=site, username=username, password=password, notes=notes))
        print(f"\n  Updated {site}  ({username}).")

    def _delete(self) -> None:
        entry = self._pick_entry("  Id to delete: ")
        if entry is None:
            return
        print()
        self._print_entry(entry)
        print()
        if not self._ask_yes_no("  Delete it for good?", False):
            print("  Nothing was deleted.")
            return
        self.vault.delete(entry.id)
        print(f"  Deleted {entry.label}.")

    # --- the generator -----------------------------------------------------

    def _generate_interactively(self) -> Optional[str]:
        """Offers a few passwords and hands back the one that was picked."""
        try:
            length = self._ask("  How long? [20]: ")
            settings = GeneratorSettings(
                length=int(length) if length.isdigit() else 20,
                symbols=self._ask_yes_no("  Include symbols?", True),
                avoid_ambiguous=self._ask_yes_no("  Leave out look-alike characters?", False))
        except ValidationError as error:
            print(f"  {error}")
            return None

        choices = PasswordGenerator(settings).generate_many(5)
        print()
        for number, candidate in enumerate(choices, start=1):
            quality = estimate(candidate)
            print(f"  {number}. {candidate}   {bar(quality, 10)} {quality.label}")
        print()
        picked = self._ask("  Which one? [1-5, or Enter to go back]: ")
        if picked.isdigit() and 1 <= int(picked) <= len(choices):
            return choices[int(picked) - 1]
        return None

    def _generate_only(self) -> None:
        print("  Generate a password\n  -------------------")
        generated = self._generate_interactively()
        if generated:
            print(f"\n  {generated}")
            print("  Copy it now; it is not stored anywhere unless you add an entry.")

    # --- backups -----------------------------------------------------------

    def _export(self) -> None:
        print("  Export an encrypted backup\n  --------------------------")
        print("  The backup gets its own password, so it can be kept somewhere\n"
              "  the master password should not go. Losing it loses the backup.\n")
        where = self._ask(f"  File to write [{DEFAULT_EXPORT}]: ") or str(DEFAULT_EXPORT)
        first = self._ask_secret("  Password for the backup: ")
        if not first:
            print("  A backup needs a password.")
            return
        if first != self._ask_secret("  Again: "):
            print("  Those two do not match.")
            return
        written = self.vault.export_backup(Path(where), first)
        print(f"\n  {written} entr{'y' if written == 1 else 'ies'} written to {where}.")

    def _import(self) -> None:
        print("  Restore from a backup\n  ---------------------")
        where = self._ask(f"  File to read [{DEFAULT_EXPORT}]: ") or str(DEFAULT_EXPORT)
        password = self._ask_secret("  Password of the backup: ")
        added, skipped = self.vault.import_backup(Path(where), password)
        print(f"\n  {added} added, {skipped} skipped because they were already there.")

    # --- the master password -----------------------------------------------

    def _change_master(self) -> None:
        print("  Change the master password\n  --------------------------")
        print("  Every entry is encrypted again under the new password.\n")
        current = self._ask_secret("  Current master password: ")
        new_password = self._ask_secret("  New master password: ")
        if new_password != self._ask_secret("  Type the new one again: "):
            print("  Those two do not match.")
            return
        changed = self.vault.change_master_password(current, new_password)
        print(f"\n  Done. {changed} entr{'y was' if changed == 1 else 'ies were'} "
              f"encrypted again.")
