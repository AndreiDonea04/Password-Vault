"""One place that decides what a field of an entry is allowed to hold.

Both the window and the menu ask this module, and so does the Credential class
itself, so a value typed by a person and a value read back out of the vault are
held to the same rule.
"""

from .errors import ValidationError

MAX_SITE = 100
MAX_USERNAME = 100
MAX_PASSWORD = 256
MAX_NOTES = 2000

#: The shortest master password the program will set up. Short enough not to be
#: a nuisance, long enough that scrypt is doing work that matters.
MIN_MASTER_PASSWORD = 8


def trim(text: str) -> str:
    """The text without the spaces at either end."""
    return "" if text is None else str(text).strip()


def has_control_character(text: str) -> bool:
    """True when the text holds a character that would break a line of output.

    Accented letters and everything else printable are fine; only the control
    codes are refused.
    """
    return any(ord(character) < 0x20 or ord(character) == 0x7F for character in text)


def _check_text(value: str, field: str, maximum: int, allow_empty: bool,
                allow_newlines: bool = False) -> str:
    value = trim(value)
    if not value:
        if allow_empty:
            return ""
        raise ValidationError(field, f"The {field} cannot be left empty.")
    if len(value) > maximum:
        raise ValidationError(
            field, f"The {field} cannot be longer than {maximum} characters.")
    checked = value.replace("\n", "").replace("\r", "") if allow_newlines else value
    if has_control_character(checked):
        raise ValidationError(field, f"The {field} cannot hold control characters.")
    return value


def check_site(site: str) -> str:
    return _check_text(site, "site", MAX_SITE, allow_empty=False)


def check_username(username: str) -> str:
    return _check_text(username, "user name", MAX_USERNAME, allow_empty=False)


def check_password(password: str) -> str:
    """The password of an entry.

    It is not trimmed and it is not judged: a password that begins with a space
    is a password, and a weak one is still the one the site insists on. The only
    things refused are an empty password and one long enough to suggest that
    something other than a password has been pasted in.
    """
    if password is None or password == "":
        raise ValidationError("password", "The password cannot be left empty.")
    if len(password) > MAX_PASSWORD:
        raise ValidationError(
            "password", f"The password cannot be longer than {MAX_PASSWORD} characters.")
    if has_control_character(password):
        raise ValidationError("password", "The password cannot hold control characters.")
    return password


def check_notes(notes: str) -> str:
    """The notes may be left out, and may run to several lines."""
    return _check_text(notes, "notes", MAX_NOTES, allow_empty=True, allow_newlines=True)


def check_master_password(password: str) -> str:
    """The master password, when one is being set for the first time.

    Only the length is insisted on. A rule demanding a capital letter and a
    digit pushes people towards Passw0rd!, which is worse than the long plain
    words they would have chosen anyway.
    """
    if password is None or password == "":
        raise ValidationError("master password", "The master password cannot be empty.")
    if len(password) < MIN_MASTER_PASSWORD:
        raise ValidationError(
            "master password",
            f"The master password has to be at least {MIN_MASTER_PASSWORD} characters.")
    if has_control_character(password):
        raise ValidationError(
            "master password", "The master password cannot hold control characters.")
    return password
