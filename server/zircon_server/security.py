import base64
import hashlib
import hmac
import json
import os
import secrets
import time


def _environment_integer(name: str, default: int, minimum: int, maximum: int) -> int:
    raw_value = os.environ.get(name)
    if raw_value is None:
        return default
    try:
        value = int(raw_value)
    except ValueError as error:
        raise RuntimeError(f"{name} must be an integer.") from error
    if value < minimum or value > maximum:
        raise RuntimeError(
            f"{name} must be between {minimum} and {maximum}."
        )
    return value


PASSWORD_ITERATIONS = _environment_integer(
    "ZIRCON_PASSWORD_ITERATIONS", 600_000, 310_000, 2_000_000
)
TOKEN_LIFETIME_SECONDS = _environment_integer(
    "ZIRCON_TOKEN_LIFETIME_SECONDS",
    7 * 24 * 60 * 60,
    60,
    30 * 24 * 60 * 60,
)

def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    password_hash = hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), salt, PASSWORD_ITERATIONS
    )
    return f"pbkdf2_sha256${PASSWORD_ITERATIONS}${salt.hex()}${password_hash.hex()}"

def verify_password(password: str, stored_hash: str) -> bool:
    try:
        algorithm, iterations, salt_hex, hash_hex = stored_hash.split("$")
        if algorithm != "pbkdf2_sha256":
            return False
        expected_hash = bytes.fromhex(hash_hex)
        actual_hash = hashlib.pbkdf2_hmac(
            "sha256", password.encode("utf-8"), bytes.fromhex(salt_hex), int(iterations)
        )
    except (ValueError, TypeError):
        return False
    return hmac.compare_digest(actual_hash, expected_hash)

def create_access_token(
    user_id: int, secret_key: str, auth_version: int = 0
) -> str:
    payload = json.dumps(
        {
            "sub": user_id,
            "exp": int(time.time()) + TOKEN_LIFETIME_SECONDS,
            "jti": secrets.token_urlsafe(24),
            "ver": auth_version,
        },
        separators=(",", ":"),
    ).encode("utf-8")
    encoded_payload = base64.urlsafe_b64encode(payload).rstrip(b"=").decode("ascii")
    signature = hmac.new(
        secret_key.encode("utf-8"), encoded_payload.encode("ascii"), hashlib.sha256
    ).digest()
    encoded_signature = base64.urlsafe_b64encode(signature).rstrip(b"=").decode("ascii")
    return f"{encoded_payload}.{encoded_signature}"

def create_refresh_token(user_id: int, secret_key: str) -> tuple[str, str]:
    token = secrets.token_urlsafe(48)
    token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
    del user_id, secret_key
    return token, token_hash

def decode_access_token_claims(
    token: str, secret_key: str
) -> tuple[int, int] | None:
    if not isinstance(token, str):
        return None
    try:
        encoded_payload, encoded_signature = token.split(".")
        signature = base64.urlsafe_b64decode(
            encoded_signature + "=" * (-len(encoded_signature) % 4)
        )
        expected_signature = hmac.new(
            secret_key.encode("utf-8"), encoded_payload.encode("ascii"), hashlib.sha256
        ).digest()
        if not hmac.compare_digest(signature, expected_signature):
            return None

        payload = base64.urlsafe_b64decode(
            encoded_payload + "=" * (-len(encoded_payload) % 4)
        )
        claims = json.loads(payload)
        if not isinstance(claims, dict):
            return None
        user_id = claims.get("sub")
        expires_at = claims.get("exp")
        auth_version = claims.get("ver", 0)
        if (
            type(user_id) is not int
            or type(expires_at) is not int
            or type(auth_version) is not int
        ):
            return None
        if expires_at <= int(time.time()):
            return None
        return user_id, auth_version
    except (ValueError, TypeError, UnicodeDecodeError, json.JSONDecodeError):
        return None

def decode_access_token(token: str, secret_key: str) -> int | None:
    claims = decode_access_token_claims(token, secret_key)
    return claims[0] if claims else None