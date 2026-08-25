"""The SQLite file: opening it, making the tables, and nothing else.

This class knows about rows and columns and knows nothing about encryption.
What it stores in the password and notes columns are Fernet tokens - opaque
bytes as far as it is concerned - and it never sees a plain password. That
separation is deliberate: it means there is no path from the database code to a
readable password, however it is called.
"""

import sqlite3
from contextlib import contextmanager
from pathlib import Path
from typing import Optional

from .errors import StorageError
from .paths import ensure_app_dir, restrict_file

#: Bumped only if the shape of the tables ever changes, so an older vault can
#: be recognised rather than silently misread.
SCHEMA_FORMAT = 1

CREATE_META = """
CREATE TABLE IF NOT EXISTS vault_meta (
    id         INTEGER PRIMARY KEY CHECK (id = 1),
    format     INTEGER NOT NULL,
    salt       BLOB    NOT NULL,
    scrypt_n   INTEGER NOT NULL,
    scrypt_r   INTEGER NOT NULL,
    scrypt_p   INTEGER NOT NULL,
    verifier   BLOB    NOT NULL,
    created_at TEXT    NOT NULL
)
"""

CREATE_CREDENTIALS = """
CREATE TABLE IF NOT EXISTS credentials (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    site       TEXT NOT NULL,
    username   TEXT NOT NULL,
    password   BLOB NOT NULL,
    notes      BLOB,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,

    -- The same user name on the same site twice is a mistake rather than two
    -- entries, and the server is a better place to say so than the program.
    UNIQUE (site, username)
)
"""

CREATE_SITE_INDEX = "CREATE INDEX IF NOT EXISTS credentials_by_site ON credentials (site)"


class VaultDatabase:
    """The vault file, and the connection to it."""

    def __init__(self, path: Path) -> None:
        self.path = Path(path)
        self._connection: Optional[sqlite3.Connection] = None

    # --- opening and closing -----------------------------------------------

    def connect(self) -> sqlite3.Connection:
        """The open connection, making the file and the tables if need be."""
        if self._connection is not None:
            return self._connection

        ensure_app_dir(self.path.parent)
        existed = self.path.exists()
        try:
            connection = sqlite3.connect(self.path)
            connection.row_factory = sqlite3.Row
            # Without this SQLite would let a NULL into a NOT NULL column in
            # some older builds; it also makes the CHECK above mean something.
            connection.execute("PRAGMA foreign_keys = ON")
        except sqlite3.Error as error:
            raise StorageError(f"The vault file {self.path} cannot be opened: {error}") from error

        self._connection = connection
        self._create_tables()
        if not existed:
            restrict_file(self.path)
        return connection

    def close(self) -> None:
        if self._connection is not None:
            self._connection.close()
            self._connection = None

    def __enter__(self) -> "VaultDatabase":
        self.connect()
        return self

    def __exit__(self, *exception) -> None:
        self.close()

    # --- the tables --------------------------------------------------------

    def _create_tables(self) -> None:
        try:
            with self._connection:
                self._connection.execute(CREATE_META)
                self._connection.execute(CREATE_CREDENTIALS)
                self._connection.execute(CREATE_SITE_INDEX)
        except sqlite3.Error as error:
            raise StorageError(f"The vault tables could not be made: {error}") from error

    # --- several statements as one -----------------------------------------

    @contextmanager
    def transaction(self):
        """Runs a block where either every statement lands or none of them does.

        This is what makes changing the master password safe. That job rewrites
        the salt, the verifier and every single entry, and a vault left holding
        a new verifier beside entries still under the old key would not open at
        all. Inside this block, an error part way through rolls back the lot.
        """
        connection = self.connect()
        try:
            with connection:
                yield connection
        except sqlite3.IntegrityError:
            raise
        except sqlite3.Error as error:
            raise StorageError(f"The vault could not be written: {error}") from error

    # --- running statements ------------------------------------------------

    def execute(self, statement: str, parameters=()) -> sqlite3.Cursor:
        """One statement inside its own transaction.

        Every value travels as a `?` parameter and never as text pasted into
        the statement, so nothing a user types can change what the statement
        does.
        """
        connection = self.connect()
        try:
            with connection:
                return connection.execute(statement, parameters)
        except sqlite3.IntegrityError:
            raise  # The caller knows what a broken rule means; this does not.
        except sqlite3.Error as error:
            raise StorageError(f"The vault could not be written: {error}") from error

    def query(self, statement: str, parameters=()) -> list:
        connection = self.connect()
        try:
            return connection.execute(statement, parameters).fetchall()
        except sqlite3.Error as error:
            raise StorageError(f"The vault could not be read: {error}") from error

    def query_one(self, statement: str, parameters=()) -> Optional[sqlite3.Row]:
        rows = self.query(statement, parameters)
        return rows[0] if rows else None
