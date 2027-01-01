import base64
import hashlib
import os
from pathlib import Path
import tempfile

from cryptography.fernet import Fernet, InvalidToken

BACKUP_MAGIC = b"ZIRCON-BACKUP1\x00"
BACKUP_SALT_SIZE = 16
BACKUP_ITERATIONS = 600_000


def _backup_key(passphrase: str, salt: bytes) -> bytes:
    derived = hashlib.pbkdf2_hmac(
        "sha256",
        passphrase.encode("utf-8"),
        salt,
        BACKUP_ITERATIONS,
        dklen=32,
    )
    return base64.urlsafe_b64encode(derived)


def encrypt_backup(source: Path, destination: Path, passphrase: str) -> None:
    salt = os.urandom(BACKUP_SALT_SIZE)
    cipher = Fernet(_backup_key(passphrase, salt))
    payload = cipher.encrypt(source.read_bytes())
    destination.write_bytes(BACKUP_MAGIC + salt + payload)


def decrypt_backup(source: Path, passphrase: str) -> Path:
    data = source.read_bytes()
    if not data.startswith(BACKUP_MAGIC):
        raise ValueError("The backup is not encrypted with Zircon backup encryption.")
    offset = len(BACKUP_MAGIC)
    salt = data[offset : offset + BACKUP_SALT_SIZE]
    if len(salt) != BACKUP_SALT_SIZE:
        raise ValueError("The encrypted backup is truncated.")
    cipher = Fernet(_backup_key(passphrase, salt))
    try:
        plaintext = cipher.decrypt(data[offset + BACKUP_SALT_SIZE :])
    except InvalidToken as error:
        raise ValueError("The backup key is incorrect or the backup is corrupt.") from error
    descriptor, temporary_name = tempfile.mkstemp(
        prefix=f".{source.name}.", suffix=".decrypt.tmp"
    )
    os.close(descriptor)
    temporary_path = Path(temporary_name)
    temporary_path.write_bytes(plaintext)
    return temporary_path
