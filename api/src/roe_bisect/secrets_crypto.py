"""Dedicated multi-key HKDF-SHA256 + MultiFernet encryption for tenant and platform secrets.

Never falls back to plaintext storage. Every ciphertext is bound to `(org_id, secret_kind)`
via HKDF domain separation so swapping ciphertexts across organizations or secret kinds
fails authenticated decryption.
"""
from __future__ import annotations

import base64
import re
from collections.abc import Sequence

from cryptography.fernet import Fernet, InvalidToken, MultiFernet
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

_HKDF_SALT = b"bisect-org-secrets-hkdf-v1"
_VERSION_PREFIX_RE = re.compile(r"^([A-Za-z0-9_-]{1,24}):(.+)$")
_MIN_KEY_LENGTH = 16


class EncryptionKeyRequiredError(RuntimeError):
    """Raised when `BISECT_ENCRYPTION_KEYS` is unset or invalid during secret read/write."""


class SecretDecryptionError(ValueError):
    """Raised when a secret ciphertext fails authentication or cannot be decrypted."""


def generate_encryption_key() -> str:
    """Return a freshly generated URL-safe base64 32-byte Fernet master key."""
    return Fernet.generate_key().decode("ascii")


def parse_master_keys(master_keys: str | Sequence[str] | None) -> list[tuple[str, bytes]]:
    """Parse comma-separated or sequence `BISECT_ENCRYPTION_KEYS` into `(version, key_bytes)` pairs.

    Supports rotation by listing multiple keys (`new_key,old_key`) and optional explicit
    version tags (`v2:<key>,v1:<old_key>`). First key encrypts; all keys decrypt.
    """
    raw_items: list[str]
    if master_keys is None:
        raw_items = []
    elif isinstance(master_keys, str):
        raw_items = [part.strip() for part in master_keys.split(",") if part.strip()]
    else:
        raw_items = [str(part).strip() for part in master_keys if str(part).strip()]

    if not raw_items:
        raise EncryptionKeyRequiredError(
            "BISECT_ENCRYPTION_KEYS is not configured. Refusing to store secrets in plaintext. "
            'Generate a key with: python -c "from cryptography.fernet import Fernet; '
            'print(Fernet.generate_key().decode())"'
        )

    parsed: list[tuple[str, bytes]] = []
    for idx, item in enumerate(raw_items):
        version = f"v{idx + 1}" if idx > 0 else "v1"
        material = item
        match = _VERSION_PREFIX_RE.match(item)
        if match:
            candidate_version, candidate_material = match.group(1), match.group(2).strip()
            if len(candidate_material) >= _MIN_KEY_LENGTH:
                version = candidate_version
                material = candidate_material
        if len(material) < _MIN_KEY_LENGTH:
            raise EncryptionKeyRequiredError(
                f"Invalid key entry in BISECT_ENCRYPTION_KEYS (minimum {_MIN_KEY_LENGTH} characters)."
            )
        parsed.append((version, material.encode("utf-8")))
    return parsed


def derive_domain_fernet_key(master_key: bytes, *, org_id: int, secret_kind: str) -> bytes:
    """Derive a domain-separated 32-byte Fernet key bound to `(org_id, secret_kind)`."""
    norm_kind = (secret_kind or "").strip().lower()
    if not norm_kind:
        raise ValueError("secret_kind must be a non-empty string.")
    if int(org_id) < 0:
        raise ValueError("org_id must be a non-negative integer.")
    info = f"bisect:org:{int(org_id)}:kind:{norm_kind}".encode()
    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=_HKDF_SALT,
        info=info,
    )
    return base64.urlsafe_b64encode(hkdf.derive(master_key))


def _build_multi_fernet(
    master_keys: str | Sequence[str] | None, *, org_id: int, secret_kind: str
) -> tuple[MultiFernet, str]:
    parsed = parse_master_keys(master_keys)
    primary_version = parsed[0][0]
    fernets = [
        Fernet(derive_domain_fernet_key(raw_key, org_id=org_id, secret_kind=secret_kind))
        for _, raw_key in parsed
    ]
    return MultiFernet(fernets), primary_version


def mask_secret_preview(plaintext: str) -> str:
    """Return a non-reversible masked preview such as `AIza...9f3k` (max 32 chars)."""
    cleaned = (plaintext or "").strip()
    if not cleaned:
        return ""
    if len(cleaned) <= 4:
        return "••••"
    if len(cleaned) <= 8:
        return f"••••{cleaned[-2:]}"
    return f"{cleaned[:4]}...{cleaned[-4:]}"


def encrypt_secret(
    master_keys: str | Sequence[str] | None,
    *,
    org_id: int,
    secret_kind: str,
    plaintext: str,
) -> tuple[str, str, str]:
    """Encrypt `plaintext` bound to `(org_id, secret_kind)`.

    Returns `(ciphertext, key_version, masked_preview)`.
    Raises `EncryptionKeyRequiredError` when `master_keys` is missing or invalid.
    """
    if not isinstance(plaintext, str) or not plaintext.strip():
        raise ValueError("Secret plaintext cannot be empty.")
    mf, primary_version = _build_multi_fernet(
        master_keys, org_id=org_id, secret_kind=secret_kind
    )
    token = mf.encrypt(plaintext.encode("utf-8")).decode("ascii")
    return token, primary_version, mask_secret_preview(plaintext)


def decrypt_secret(
    master_keys: str | Sequence[str] | None,
    *,
    org_id: int,
    secret_kind: str,
    ciphertext: str,
) -> str:
    """Decrypt `ciphertext` bound to `(org_id, secret_kind)` across all configured master keys."""
    if not isinstance(ciphertext, str) or not ciphertext.strip():
        raise SecretDecryptionError("Ciphertext cannot be empty.")
    mf, _ = _build_multi_fernet(master_keys, org_id=org_id, secret_kind=secret_kind)
    try:
        raw = mf.decrypt(ciphertext.strip().encode("ascii"))
    except (InvalidToken, ValueError) as exc:
        raise SecretDecryptionError(
            "Failed to decrypt secret (invalid key, wrong org/kind domain, or corrupted ciphertext)."
        ) from exc
    return raw.decode("utf-8")


def rotate_secret(
    master_keys: str | Sequence[str] | None,
    *,
    org_id: int,
    secret_kind: str,
    ciphertext: str,
) -> tuple[str, str]:
    """Re-encrypt `ciphertext` under the primary key without altering plaintext."""
    if not isinstance(ciphertext, str) or not ciphertext.strip():
        raise SecretDecryptionError("Ciphertext cannot be empty.")
    mf, primary_version = _build_multi_fernet(
        master_keys, org_id=org_id, secret_kind=secret_kind
    )
    try:
        rotated = mf.rotate(ciphertext.strip().encode("ascii")).decode("ascii")
    except (InvalidToken, ValueError) as exc:
        raise SecretDecryptionError(
            "Failed to rotate secret (invalid key, wrong org/kind domain, or corrupted ciphertext)."
        ) from exc
    return rotated, primary_version
