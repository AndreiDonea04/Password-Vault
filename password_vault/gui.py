"""The vault in a window.

Three things in here are there for safety rather than for looks, and they are
the parts worth reading:

`_tick` locks the vault when nobody has touched it for a while. A vault left
open on a screen in an office is the way a password manager most often gives
everything away, and it is the one risk that encryption does nothing at all
about.

`copy_password` puts a password on the clipboard and takes it off again twenty
seconds later. The clipboard is readable by every program on the machine and by
most web pages, so a password left sitting there has been handed out.

Passwords are shown as dots until the user asks for one, one entry at a time,
and the list never shows them at all.

Beyond that the window only asks and shows. Every operation goes through Vault,
so the window holds no key, writes no SQL and encrypts nothing.
"""

import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox, ttk
from typing import List, Optional

from .errors import ValidationError, VaultError
from .generator import GeneratorSettings, PasswordGenerator
from .models import Credential
from .paths import DEFAULT_EXPORT, short_path
from .strength import estimate
from .validation import check_master_password
from .vault import Vault

#: How long the window sits untouched before it locks itself.
AUTO_LOCK_SECONDS = 5 * 60

#: How long a copied password stays on the clipboard.
CLIPBOARD_SECONDS = 20

STRENGTH_COLOURS = {
    0: "#c0392b", 1: "#e67e22", 2: "#d4ac0d", 3: "#27ae60", 4: "#1e8449",
}


class VaultWindow:
    """The window, and the two views it swaps between."""

    def __init__(self, vault: Vault) -> None:
        self.vault = vault
        self.root = tk.Tk()
        self.root.title("Password Vault")
        self.root.geometry("860x520")
        self.root.minsize(720, 420)

        self._body = ttk.Frame(self.root, padding=0)
        self._body.pack(fill="both", expand=True)
        self._status = tk.StringVar(value="")
        ttk.Label(self.root, textvariable=self._status,
                  relief="sunken", anchor="w", padding=(8, 3)).pack(fill="x")

        self._entries: List[Credential] = []
        self._clipboard_token: Optional[str] = None

        # Any of these counts as the user still being there.
        for event in ("<Key>", "<Button-1>", "<MouseWheel>"):
            self.root.bind_all(event, lambda _event: self.vault.touch(), add="+")

        self.root.protocol("WM_DELETE_WINDOW", self._on_close)
        self._show_unlock()
        self.root.after(1000, self._tick)

    # --- running -----------------------------------------------------------

    def run(self) -> int:
        self.root.mainloop()
        return 0

    def _on_close(self) -> None:
        self.vault.close()
        self.root.destroy()

    def _tick(self) -> None:
        """Once a second: lock the vault if it has been left alone."""
        if self.vault.lock_if_idle(AUTO_LOCK_SECONDS):
            self._show_unlock()
            self._say(f"Locked after {AUTO_LOCK_SECONDS // 60} minutes with nothing "
                      f"happening.")
        self.root.after(1000, self._tick)

    def _say(self, message: str) -> None:
        self._status.set(message)

    def _clear_body(self) -> None:
        for child in self._body.winfo_children():
            child.destroy()

    # --- the unlock view ---------------------------------------------------

    def _show_unlock(self) -> None:
        self._clear_body()
        outer = ttk.Frame(self._body, padding=40)
        outer.pack(fill="both", expand=True)

        # One narrow column in the middle of the window, so the label, the box
        # and the button line up with each other instead of with the window.
        frame = ttk.Frame(outer)
        frame.place(relx=0.5, rely=0.45, anchor="center")

        setting_up = self.vault.is_new
        ttk.Label(frame, text="Password Vault",
                  font=("Segoe UI", 20, "bold")).grid(row=0, column=0, pady=(0, 4))
        ttk.Label(frame, text=short_path(self.vault.path),
                  foreground="#666").grid(row=1, column=0, pady=(0, 18))

        if setting_up:
            ttk.Label(
                frame, justify="center", foreground="#444",
                text=("There is no vault here yet.\n\n"
                      "The master password you choose is the only way in. It is not\n"
                      "written down anywhere, not even scrambled, so if it is\n"
                      "forgotten nothing can recover the entries - not even this\n"
                      "program.")).grid(row=2, column=0, pady=(0, 18))

        password = tk.StringVar()
        confirm = tk.StringVar()

        ttk.Label(frame, text="Master password").grid(row=3, column=0, sticky="w")
        first = ttk.Entry(frame, textvariable=password, show="•", width=42)
        first.grid(row=4, column=0, pady=(2, 10))
        first.focus_set()

        if setting_up:
            ttk.Label(frame, text="Type it again").grid(row=5, column=0, sticky="w")
            ttk.Entry(frame, textvariable=confirm, show="•",
                      width=42).grid(row=6, column=0, pady=(2, 10))
            meter = ttk.Label(frame, text=" ")
            meter.grid(row=7, column=0, pady=(0, 8))
            password.trace_add(
                "write",
                lambda *_: self._update_meter(meter, password.get()))

        message = ttk.Label(frame, text="", foreground="#c0392b", wraplength=420,
                            justify="center")
        message.grid(row=8, column=0, pady=(4, 8))

        def attempt(*_event):
            try:
                if setting_up:
                    check_master_password(password.get())
                    if password.get() != confirm.get():
                        message.config(text="Those two do not match.")
                        return
                    self.vault.create(password.get())
                else:
                    self.vault.unlock(password.get())
            except VaultError as error:
                message.config(text=str(error))
                password.set("")
                return
            self._show_vault()
            self._say("Unlocked." if not setting_up else "The vault is ready.")

        ttk.Button(frame, text="Set up" if setting_up else "Unlock",
                   command=attempt).grid(row=9, column=0)
        self.root.bind("<Return>", attempt)

    @staticmethod
    def _update_meter(label: ttk.Label, password: str) -> None:
        if not password:
            label.config(text=" ", foreground="#666")
            return
        quality = estimate(password)
        blocks = "█" * (quality.score + 1) + "░" * (4 - quality.score)
        label.config(text=f"{blocks}   {quality.label}",
                     foreground=STRENGTH_COLOURS[quality.score])

    # --- the main view -----------------------------------------------------

    def _show_vault(self) -> None:
        self._clear_body()
        self.root.unbind("<Return>")
        self._build_menubar()

        frame = ttk.Frame(self._body, padding=10)
        frame.pack(fill="both", expand=True)
        frame.rowconfigure(1, weight=1)
        frame.columnconfigure(0, weight=1)

        # --- the search box ---
        top = ttk.Frame(frame)
        top.grid(row=0, column=0, sticky="ew", pady=(0, 8))
        top.columnconfigure(1, weight=1)
        ttk.Label(top, text="Search").grid(row=0, column=0, padx=(0, 6))
        self._needle = tk.StringVar()
        search_box = ttk.Entry(top, textvariable=self._needle)
        search_box.grid(row=0, column=1, sticky="ew")
        self._needle.trace_add("write", lambda *_: self._refresh())
        ttk.Button(top, text="Clear",
                   command=lambda: self._needle.set("")).grid(row=0, column=2, padx=6)

        # --- the list ---
        columns = ("site", "username", "notes", "changed")
        self._tree = ttk.Treeview(frame, columns=columns, show="headings",
                                  selectmode="browse")
        for name, title, width in (("site", "Site", 220), ("username", "User name", 180),
                                   ("notes", "Notes", 60), ("changed", "Changed", 150)):
            self._tree.heading(name, text=title)
            self._tree.column(name, width=width, anchor="w")
        self._tree.grid(row=1, column=0, sticky="nsew")
        self._tree.bind("<Double-1>", lambda _event: self._edit_selected())

        scroll = ttk.Scrollbar(frame, orient="vertical", command=self._tree.yview)
        scroll.grid(row=1, column=1, sticky="ns")
        self._tree.configure(yscrollcommand=scroll.set)

        # --- the buttons ---
        buttons = ttk.Frame(frame)
        buttons.grid(row=2, column=0, columnspan=2, sticky="ew", pady=(10, 0))
        for text, command in (
                ("Add", self._add_entry),
                ("Edit", self._edit_selected),
                ("Delete", self._delete_selected),
                ("Show password", self._reveal_selected),
                ("Copy password", self._copy_selected),
                ("Generate", self._generator_dialog),
                ("Lock", self._lock_now)):
            ttk.Button(buttons, text=text, command=command).pack(side="left", padx=(0, 6))

        self._refresh()

    def _build_menubar(self) -> None:
        menubar = tk.Menu(self.root)

        vault_menu = tk.Menu(menubar, tearoff=0)
        vault_menu.add_command(label="Change the master password...",
                               command=self._change_master)
        vault_menu.add_separator()
        vault_menu.add_command(label="Lock", command=self._lock_now)
        vault_menu.add_command(label="Quit", command=self._on_close)
        menubar.add_cascade(label="Vault", menu=vault_menu)

        backup_menu = tk.Menu(menubar, tearoff=0)
        backup_menu.add_command(label="Export an encrypted backup...",
                                command=self._export_backup)
        backup_menu.add_command(label="Restore from a backup...",
                                command=self._import_backup)
        menubar.add_cascade(label="Backup", menu=backup_menu)

        self.root.config(menu=menubar)

    # --- the list ----------------------------------------------------------

    def _refresh(self) -> None:
        if self.vault.is_locked:
            return
        needle = self._needle.get().strip()
        try:
            self._entries = self.vault.search(needle) if needle else self.vault.all()
        except VaultError as error:
            messagebox.showerror("Password Vault", str(error))
            return

        self._tree.delete(*self._tree.get_children())
        for entry in self._entries:
            self._tree.insert("", "end", iid=str(entry.id),
                              values=(entry.site, entry.username,
                                      "yes" if entry.notes else "", entry.updated_at))
        total = self.vault.count()
        if needle:
            self._say(f"{len(self._entries)} of {total} entries match \"{needle}\".")
        else:
            self._say(f"{total} entr{'y' if total == 1 else 'ies'}.")

    def _selected(self) -> Optional[Credential]:
        chosen = self._tree.selection()
        if not chosen:
            messagebox.showinfo("Password Vault", "Choose an entry from the list first.")
            return None
        return self.vault.find(int(chosen[0]))

    # --- what the buttons do -----------------------------------------------

    def _add_entry(self) -> None:
        result = EntryDialog(self.root, "Add an entry").show()
        if result is None:
            return
        try:
            entry = self.vault.add(**result)
        except VaultError as error:
            messagebox.showerror("Password Vault", str(error))
            return
        self._refresh()
        self._say(f"Added {entry.label}.")

    def _edit_selected(self) -> None:
        entry = self._selected()
        if entry is None:
            return
        result = EntryDialog(self.root, "Edit the entry", entry).show()
        if result is None:
            return
        try:
            self.vault.update(entry.edited(**result))
        except VaultError as error:
            messagebox.showerror("Password Vault", str(error))
            return
        self._refresh()
        self._say(f"Updated {result['site']}  ({result['username']}).")

    def _delete_selected(self) -> None:
        entry = self._selected()
        if entry is None:
            return
        if not messagebox.askyesno(
                "Password Vault",
                f"Delete the entry for {entry.username} on {entry.site}?\n\n"
                f"This cannot be undone."):
            return
        self.vault.delete(entry.id)
        self._refresh()
        self._say(f"Deleted {entry.label}.")

    def _reveal_selected(self) -> None:
        entry = self._selected()
        if entry is None:
            return
        RevealDialog(self.root, entry).show()

    def _copy_selected(self) -> None:
        entry = self._selected()
        if entry is None:
            return
        self._copy_password(entry.password)

    def _copy_password(self, password: str) -> None:
        """Puts a password on the clipboard, and takes it off again later."""
        self.root.clipboard_clear()
        self.root.clipboard_append(password)
        self._clipboard_token = password
        self._say(f"Password copied. The clipboard is cleared in "
                  f"{CLIPBOARD_SECONDS} seconds.")
        self.root.after(CLIPBOARD_SECONDS * 1000,
                        lambda: self._clear_clipboard(password))

    def _clear_clipboard(self, expected: str) -> None:
        """Clears the clipboard, unless something else has been copied since.

        Wiping whatever the user copied in the meantime would be its own small
        act of vandalism, so the clipboard is only touched if it still holds
        the password that was put there.
        """
        if self._clipboard_token != expected:
            return
        try:
            if self.root.clipboard_get() == expected:
                self.root.clipboard_clear()
                self._say("The clipboard has been cleared.")
        except tk.TclError:
            # Empty clipboard, or something on it that is not text.
            pass
        self._clipboard_token = None

    def _lock_now(self) -> None:
        self.vault.lock()
        self.root.config(menu=tk.Menu(self.root))
        self._show_unlock()
        self._say("Locked.")

    def _generator_dialog(self) -> None:
        generated = GeneratorDialog(self.root).show()
        if generated:
            self._copy_password(generated)

    # --- the menu bar ------------------------------------------------------

    def _change_master(self) -> None:
        result = ChangeMasterDialog(self.root).show()
        if result is None:
            return
        try:
            changed = self.vault.change_master_password(*result)
        except VaultError as error:
            messagebox.showerror("Password Vault", str(error))
            return
        messagebox.showinfo(
            "Password Vault",
            f"The master password has been changed.\n\n"
            f"{changed} entr{'y was' if changed == 1 else 'ies were'} encrypted "
            f"again under it.")
        self._say("The master password has been changed.")

    def _export_backup(self) -> None:
        where = filedialog.asksaveasfilename(
            title="Write the backup to", defaultextension=".txt",
            initialfile=DEFAULT_EXPORT.name,
            filetypes=[("Text file", "*.txt"), ("All files", "*.*")])
        if not where:
            return
        password = PasswordPrompt(
            self.root, "Password for the backup",
            "The backup gets its own password, so it can be kept somewhere the\n"
            "master password should not go. Lose it and the backup is lost.",
            confirm=True).show()
        if not password:
            return
        try:
            written = self.vault.export_backup(Path(where), password)
        except VaultError as error:
            messagebox.showerror("Password Vault", str(error))
            return
        messagebox.showinfo("Password Vault",
                            f"{written} entr{'y' if written == 1 else 'ies'} written to\n{where}")
        self._say(f"{written} entries exported.")

    def _import_backup(self) -> None:
        where = filedialog.askopenfilename(
            title="Read a backup", filetypes=[("Text file", "*.txt"), ("All files", "*.*")])
        if not where:
            return
        password = PasswordPrompt(self.root, "Password of the backup",
                                  "The password this backup was written with.").show()
        if not password:
            return
        try:
            added, skipped = self.vault.import_backup(Path(where), password)
        except VaultError as error:
            messagebox.showerror("Password Vault", str(error))
            return
        self._refresh()
        messagebox.showinfo(
            "Password Vault",
            f"{added} added.\n{skipped} skipped, because they were already in the vault.")


# --- the dialogs -------------------------------------------------------------


class _Dialog:
    """The plumbing every dialog in this file shares."""

    def __init__(self, parent, title: str) -> None:
        self.result = None
        self.window = tk.Toplevel(parent)
        self.window.title(title)
        self.window.transient(parent)
        self.window.resizable(False, False)
        self.body = ttk.Frame(self.window, padding=16)
        self.body.pack(fill="both", expand=True)

    def show(self):
        self.window.grab_set()          # nothing else until this is answered
        self.window.wait_window()
        return self.result

    def _close(self, result=None) -> None:
        self.result = result
        self.window.destroy()

    def _buttons(self, row: int, ok_text: str, on_ok, columnspan: int = 2) -> None:
        bar = ttk.Frame(self.body)
        bar.grid(row=row, column=0, columnspan=columnspan, sticky="e", pady=(14, 0))
        ttk.Button(bar, text="Cancel", command=self._close).pack(side="right")
        ttk.Button(bar, text=ok_text, command=on_ok).pack(side="right", padx=(0, 6))
        self.window.bind("<Return>", lambda _event: on_ok())
        self.window.bind("<Escape>", lambda _event: self._close())


class EntryDialog(_Dialog):
    """Adding or editing one entry."""

    def __init__(self, parent, title: str, entry: Optional[Credential] = None) -> None:
        super().__init__(parent, title)
        self.body.columnconfigure(1, weight=1)

        self._site = tk.StringVar(value=entry.site if entry else "")
        self._username = tk.StringVar(value=entry.username if entry else "")
        self._password = tk.StringVar(value=entry.password if entry else "")
        self._show = tk.BooleanVar(value=False)

        ttk.Label(self.body, text="Site").grid(row=0, column=0, sticky="w", pady=4)
        site_box = ttk.Entry(self.body, textvariable=self._site, width=42)
        site_box.grid(row=0, column=1, sticky="ew", pady=4)
        site_box.focus_set()

        ttk.Label(self.body, text="User name").grid(row=1, column=0, sticky="w", pady=4)
        ttk.Entry(self.body, textvariable=self._username,
                  width=42).grid(row=1, column=1, sticky="ew", pady=4)

        ttk.Label(self.body, text="Password").grid(row=2, column=0, sticky="w", pady=4)
        self._password_box = ttk.Entry(self.body, textvariable=self._password,
                                       show="•", width=42)
        self._password_box.grid(row=2, column=1, sticky="ew", pady=4)

        row = ttk.Frame(self.body)
        row.grid(row=3, column=1, sticky="w")
        ttk.Checkbutton(row, text="Show", variable=self._show,
                        command=self._toggle_show).pack(side="left")
        ttk.Button(row, text="Generate", command=self._generate).pack(side="left", padx=8)
        self._meter = ttk.Label(row, text=" ")
        self._meter.pack(side="left", padx=8)
        self._password.trace_add(
            "write", lambda *_: VaultWindow._update_meter(self._meter, self._password.get()))
        VaultWindow._update_meter(self._meter, self._password.get())

        ttk.Label(self.body, text="Notes").grid(row=4, column=0, sticky="nw", pady=4)
        self._notes = tk.Text(self.body, width=42, height=4, wrap="word")
        self._notes.grid(row=4, column=1, sticky="ew", pady=4)
        if entry and entry.notes:
            self._notes.insert("1.0", entry.notes)

        self._error = ttk.Label(self.body, text="", foreground="#c0392b", wraplength=380)
        self._error.grid(row=5, column=0, columnspan=2, sticky="w", pady=(6, 0))

        self._buttons(6, "Save", self._save)

    def _toggle_show(self) -> None:
        self._password_box.config(show="" if self._show.get() else "•")

    def _generate(self) -> None:
        generated = GeneratorDialog(self.window).show()
        if generated:
            self._password.set(generated)
            self._show.set(True)
            self._toggle_show()

    def _save(self) -> None:
        try:
            from .validation import check_notes, check_password, check_site, check_username
            values = {
                "site": check_site(self._site.get()),
                "username": check_username(self._username.get()),
                "password": check_password(self._password.get()),
                "notes": check_notes(self._notes.get("1.0", "end")),
            }
        except ValidationError as error:
            self._error.config(text=str(error))
            return
        self._close(values)


class RevealDialog(_Dialog):
    """Shows one entry, with the password in the clear."""

    def __init__(self, parent, entry: Credential) -> None:
        super().__init__(parent, entry.label)
        quality = estimate(entry.password)

        rows = (("Site", entry.site), ("User name", entry.username),
                ("Password", entry.password),
                ("Strength", f"{quality.label}  ({quality.bits:.0f} bits)"),
                ("Notes", entry.notes or "-"),
                ("Added", entry.created_at), ("Changed", entry.updated_at))
        for number, (name, value) in enumerate(rows):
            ttk.Label(self.body, text=name, foreground="#666").grid(
                row=number, column=0, sticky="nw", padx=(0, 12), pady=2)
            widget = ttk.Label(self.body, text=value, wraplength=420, justify="left")
            if name == "Password":
                widget.config(font=("Consolas", 11))
            if name == "Strength":
                widget.config(foreground=STRENGTH_COLOURS[quality.score])
            widget.grid(row=number, column=1, sticky="w", pady=2)

        bar = ttk.Frame(self.body)
        bar.grid(row=len(rows), column=0, columnspan=2, sticky="e", pady=(14, 0))
        ttk.Button(bar, text="Close", command=self._close).pack(side="right")
        self.window.bind("<Escape>", lambda _event: self._close())


class GeneratorDialog(_Dialog):
    """Offers a few generated passwords and hands back the one that is picked."""

    def __init__(self, parent) -> None:
        super().__init__(parent, "Generate a password")

        self._length = tk.IntVar(value=20)
        self._symbols = tk.BooleanVar(value=True)
        self._digits = tk.BooleanVar(value=True)
        self._uppercase = tk.BooleanVar(value=True)
        self._unambiguous = tk.BooleanVar(value=False)

        options = ttk.Frame(self.body)
        options.grid(row=0, column=0, sticky="ew")
        ttk.Label(options, text="Length").pack(side="left")
        ttk.Spinbox(options, from_=4, to=128, width=5, textvariable=self._length,
                    command=self._roll).pack(side="left", padx=(6, 14))
        for text, variable in (("A-Z", self._uppercase), ("0-9", self._digits),
                               ("Symbols", self._symbols),
                               ("No look-alikes", self._unambiguous)):
            ttk.Checkbutton(options, text=text, variable=variable,
                            command=self._roll).pack(side="left", padx=4)

        self._list = tk.Listbox(self.body, width=52, height=6,
                                font=("Consolas", 11), activestyle="none")
        self._list.grid(row=1, column=0, sticky="ew", pady=(12, 0))
        self._list.bind("<Double-1>", lambda _event: self._take())

        self._error = ttk.Label(self.body, text="", foreground="#c0392b")
        self._error.grid(row=2, column=0, sticky="w", pady=(6, 0))

        bar = ttk.Frame(self.body)
        bar.grid(row=3, column=0, sticky="e", pady=(14, 0))
        ttk.Button(bar, text="Cancel", command=self._close).pack(side="right")
        ttk.Button(bar, text="Use this one", command=self._take).pack(side="right", padx=(0, 6))
        ttk.Button(bar, text="Again", command=self._roll).pack(side="right", padx=(0, 6))
        self.window.bind("<Escape>", lambda _event: self._close())

        self._roll()

    def _roll(self) -> None:
        self._list.delete(0, "end")
        try:
            settings = GeneratorSettings(
                length=int(self._length.get()),
                uppercase=self._uppercase.get(),
                digits=self._digits.get(),
                symbols=self._symbols.get(),
                avoid_ambiguous=self._unambiguous.get())
        except (ValidationError, tk.TclError) as error:
            self._error.config(text=str(error))
            return
        self._error.config(text="")
        for candidate in PasswordGenerator(settings).generate_many(6):
            self._list.insert("end", candidate)
        self._list.selection_set(0)

    def _take(self) -> None:
        chosen = self._list.curselection()
        if not chosen:
            self._error.config(text="Pick one from the list.")
            return
        self._close(self._list.get(chosen[0]))


class PasswordPrompt(_Dialog):
    """Asks for one password, optionally twice."""

    def __init__(self, parent, title: str, explanation: str = "",
                 confirm: bool = False) -> None:
        super().__init__(parent, title)
        self._confirm = confirm
        self._first = tk.StringVar()
        self._second = tk.StringVar()

        row = 0
        if explanation:
            ttk.Label(self.body, text=explanation, foreground="#444",
                      justify="left").grid(row=row, column=0, columnspan=2,
                                           sticky="w", pady=(0, 12))
            row += 1

        ttk.Label(self.body, text="Password").grid(row=row, column=0, sticky="w", pady=4)
        box = ttk.Entry(self.body, textvariable=self._first, show="•", width=34)
        box.grid(row=row, column=1, pady=4)
        box.focus_set()
        row += 1

        if confirm:
            ttk.Label(self.body, text="Again").grid(row=row, column=0, sticky="w", pady=4)
            ttk.Entry(self.body, textvariable=self._second, show="•",
                      width=34).grid(row=row, column=1, pady=4)
            row += 1

        self._error = ttk.Label(self.body, text="", foreground="#c0392b")
        self._error.grid(row=row, column=0, columnspan=2, sticky="w", pady=(6, 0))
        self._buttons(row + 1, "OK", self._accept)

    def _accept(self) -> None:
        if not self._first.get():
            self._error.config(text="A password is needed.")
            return
        if self._confirm and self._first.get() != self._second.get():
            self._error.config(text="Those two do not match.")
            return
        self._close(self._first.get())


class ChangeMasterDialog(_Dialog):
    """Asks for the current master password and the new one."""

    def __init__(self, parent) -> None:
        super().__init__(parent, "Change the master password")
        self._current = tk.StringVar()
        self._new = tk.StringVar()
        self._again = tk.StringVar()

        ttk.Label(self.body, justify="left", foreground="#444",
                  text=("Every entry is encrypted again under the new password.\n"
                        "Any backup already written keeps its own password and is\n"
                        "not affected.")).grid(row=0, column=0, columnspan=2,
                                               sticky="w", pady=(0, 12))

        for number, (label, variable) in enumerate(
                (("Current", self._current), ("New", self._new), ("Again", self._again)),
                start=1):
            ttk.Label(self.body, text=label).grid(row=number, column=0, sticky="w", pady=4)
            ttk.Entry(self.body, textvariable=variable, show="•",
                      width=34).grid(row=number, column=1, pady=4)

        self._meter = ttk.Label(self.body, text=" ")
        self._meter.grid(row=4, column=1, sticky="w")
        self._new.trace_add(
            "write", lambda *_: VaultWindow._update_meter(self._meter, self._new.get()))

        self._error = ttk.Label(self.body, text="", foreground="#c0392b", wraplength=340)
        self._error.grid(row=5, column=0, columnspan=2, sticky="w", pady=(6, 0))
        self._buttons(6, "Change it", self._accept)

    def _accept(self) -> None:
        try:
            check_master_password(self._new.get())
        except ValidationError as error:
            self._error.config(text=str(error))
            return
        if self._new.get() != self._again.get():
            self._error.config(text="The two new ones do not match.")
            return
        self._close((self._current.get(), self._new.get()))
