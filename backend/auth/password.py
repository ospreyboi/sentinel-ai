"""Password hashing with Argon2id (pwdlib's recommended settings).

Never store plaintext, never use MD5/SHA-256 for passwords, never return hashes from the API.
"""

from pwdlib import PasswordHash

_hasher = PasswordHash.recommended()  # Argon2id
MIN_LENGTH, MAX_LENGTH = 12, 128

# Verifying against this when the email is unknown makes "no such user" take as long as
# "wrong password", so response timing does not reveal which emails exist.
_DUMMY_HASH = _hasher.hash("timing-equaliser-not-a-real-password")


class WeakPassword(ValueError):
    pass


def check_policy(password: str) -> None:
    if not MIN_LENGTH <= len(password) <= MAX_LENGTH:
        raise WeakPassword(f"password must be {MIN_LENGTH}-{MAX_LENGTH} characters")
    if password.lower() == password or password.upper() == password or not any(c.isdigit() for c in password):
        raise WeakPassword("password needs upper- and lower-case letters and a digit")


def hash_password(password: str) -> str:
    check_policy(password)
    return _hasher.hash(password)


def verify_password(password: str, password_hash: str | None) -> bool:
    if len(password) > MAX_LENGTH:  # refuse huge inputs before spending CPU on them
        return False
    if password_hash is None:
        _hasher.verify(password, _DUMMY_HASH)
        return False
    return _hasher.verify(password, password_hash)
