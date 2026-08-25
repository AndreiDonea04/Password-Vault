# Password Vault

A password manager that keeps its entries in an encrypted SQLite file. One
master password opens it; nothing is stored that could be turned back into that
password, so a forgotten master password cannot be recovered by anyone,
including this program. It has a tkinter window and a console menu.

![The vault](docs/screenshots/gui_main.png)

## Features

- Every entry holds a site, a user name, a password and notes. The password and
  the notes are encrypted; the site and the user name are not, so the list can
  be searched without decrypting the whole vault.
- The master password is turned into the key with scrypt and a random salt, so
  guessing it costs time and 32 MB of memory per attempt.
- Fernet does the encrypting: AES-128-CBC with an HMAC over the result, so a
  value edited in the file fails to decrypt instead of decrypting into rubbish.
- A generator that makes strong passwords from the operating system's own
  randomness, with a rough strength estimate on everything you type.
- Copying a password to the clipboard clears it again after twenty seconds.
- The window locks itself after five minutes with nothing happening.
- The master password can be changed; every entry is re-encrypted in one
  transaction, so a failure halfway leaves the old password working.
- Backups go to one encrypted text file with a password of its own.

## Requirements

Python 3.10 or newer and one package:

```
pip install -r requirements.txt
```

That package is `cryptography`, which brings Fernet and scrypt. Everything else
— SQLite, the window, the tests — is already in Python.

On Linux, tkinter may need installing separately:

```
sudo apt install python3-tk
```

## How to run

```
git clone https://github.com/AndreiDonea04/Password-Vault.git
cd Password-Vault
pip install -r requirements.txt
python main.py
```

For the console menu:

```
python main.py --cli
```

To work on a different vault file:

```
python main.py --file work.db
```

The first time it runs there is no vault, so it asks for a master password and
makes one:

![Setting up](docs/screenshots/gui_setup.png)

## Using the window

The list shows every entry. It never shows a password, not even as an option:
to see one you select the entry and press **Show password**, one at a time.

**Copy password** puts it on the clipboard and takes it off again twenty
seconds later, because everything running on the machine can read the
clipboard.

Typing in the search box narrows the list as you go. It searches the site and
the user name:

![Searching](docs/screenshots/gui_search.png)

**Add** and **Edit** open the same form. **Generate** fills the password field
from the generator, and the bar beside it says what the estimate makes of
whatever is in the box:

![Editing an entry](docs/screenshots/gui_entry.png)

![Showing one password](docs/screenshots/gui_reveal.png)

The generator offers six at a time. The length and the kinds of character are
up to you, and **No look-alikes** drops `Il1O0o` and friends for a password
that has to be read off a screen and typed on a phone:

![The generator](docs/screenshots/gui_generator.png)

**Backup > Export** writes every entry to one encrypted text file. It asks for
a password of its own rather than using the master password, so the backup can
be kept somewhere the master password should not go. **Backup > Restore** reads
one back; entries already in the vault are skipped rather than overwritten, so
restoring an old backup cannot quietly put yesterday's password back.

## Using the console menu

The same operations, with the passwords hidden as you type them:

![The console menu](docs/screenshots/cli_menu.png)

![Showing an entry](docs/screenshots/cli_reveal.png)

## How the encryption works

```
master password ──scrypt(salt, n=32768)──▶ 32 bytes ──base64──▶ Fernet key
                                                                     │
                                              the password and notes of
                                              every entry, one token each
```

The vault file holds the salt, the scrypt cost, and one small verifier token.
Checking a master password means deriving the key from it and seeing whether
that key opens the verifier. There is no stored password and no separate hash
of one.

| Question | Answer |
|---|---|
| Where is the master password kept? | Nowhere. Only a salt and a verifier token. |
| What if I forget it? | The entries are gone. There is no recovery, by design. |
| What is encrypted? | Every password and every note. |
| What is not? | The site, the user name, and the times an entry changed. |
| Why not those too? | So the list can be searched without decrypting the whole vault. Someone who takes the file learns which sites you have accounts on, and no passwords. |
| Two entries with the same password? | Look completely different in the file. Fernet puts a fresh random IV in every token. |
| Someone edits the file? | The value fails to decrypt and is reported, rather than decrypting into something else. |

## Where the files live

Everything is under `~/.password_vault/`:

| File | What is in it |
|---|---|
| `vault.db` | the master password record and every entry |
| `vault-backup.txt` | where an export goes, if you take the offered name |

On Linux and macOS the folder is set to `700` and the file to `600`. Windows
ignores that, which is why nothing depends on it: what is secret inside the
file is encrypted whatever the folder allows.

## Project structure

```
main.py                 reads the command line, starts the window or the menu
password_vault/
    crypto.py           KdfParameters, KeyDerivation, VaultCipher
    master.py           MasterPassword: setting one, checking one, replacing one
    vault.py            Vault, the locked/unlocked state and everything on it
    database.py         VaultDatabase, the SQLite file and its tables
    repository.py       CredentialRepository, encrypting on the way in and out
    models.py           Credential
    validation.py       what each field is allowed to hold
    generator.py        GeneratorSettings, PasswordGenerator
    strength.py         the strength estimate
    exporter.py         BackupExporter, the encrypted backup file
    errors.py           the exceptions
    paths.py            where the files live
    cli.py              the console menu
    gui.py              the tkinter window
tests/                  unit tests
```

`Vault` is the only class the window and the menu talk to. Neither of them
holds a key, writes SQL or encrypts anything, and every method that touches an
entry is marked `@requires_unlocked`, so there is one list of the doors and it
is easy to see that none was left off.

`CredentialRepository` is where a plain password and the database meet, and the
only place. `VaultCipher` is where anything is encrypted, and the only place.
`crypto.py` is about a hundred lines because none of the cryptography in it was
invented here.

## What happens when something goes wrong

| Situation | What the program does |
|---|---|
| Wrong master password | Says only that it is wrong; three tries in the menu |
| A field is typed wrongly | Says which field and why, and asks again |
| The same site and user twice | Refused, before anything is written |
| A value in the file was edited | Refuses to decrypt it and says so |
| The file was written by a newer version | Says so instead of misreading it |
| Changing the master password fails halfway | One transaction, so the old password still works |
| A backup with the wrong password | Says it is the wrong password, not that the file is broken |
| A file that is not a backup | Says it is not a backup, not that the password is wrong |
| Left alone for five minutes | The window locks itself |
| The input ends, or Ctrl+C | Locks and leaves quietly |

## Tests

```
python -m unittest discover -s tests -t . -v
```

184 tests. They cover the key derivation and the encryption, what actually
reaches the SQLite file, the locked state, changing the master password
including a failure halfway through, the entries, searching, the generator, the
strength estimate, the backup file, and a scripted run of the whole console
menu. Every test that touches a file works in a temporary folder of its own, so
none of them can reach a real vault.
