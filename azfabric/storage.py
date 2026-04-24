"""Persist Fabric service-principal credentials in a local SQLite DB.

The client secret is encrypted before it touches disk. On Windows we use
DPAPI (CryptProtectData) with the current-user scope, so the ciphertext can
only be decrypted by the same Windows user on the same machine — which is
what binds the secret to "readable by this CLI only". On other OSes we fall
back to a machine-bound PBKDF2-derived key with an HMAC-SHA256 stream cipher.

Only the Python standard library (plus ctypes bindings to crypt32.dll on
Windows) is used.
"""

from __future__ import annotations

import hashlib
import hmac
import os
import sqlite3
import sys
import uuid
from pathlib import Path
from typing import Optional, Tuple

DB_FILENAME = "azfabricsettings"


class _Cipher:
    """Abstract base for the platform-specific secret cipher."""

    def encrypt(self, plaintext: bytes) -> bytes:
        raise NotImplementedError

    def decrypt(self, ciphertext: bytes) -> bytes:
        raise NotImplementedError


class _WindowsDPAPICipher(_Cipher):
    """Wraps Win32 CryptProtectData / CryptUnprotectData via ctypes.

    CRYPTPROTECT_LOCAL_MACHINE is NOT set, so the ciphertext is scoped to the
    current Windows user account: only processes running as this user on this
    machine can decrypt it.
    """

    def __init__(self) -> None:
        import ctypes
        from ctypes import wintypes

        self._ctypes = ctypes
        self._wintypes = wintypes

        class DATA_BLOB(ctypes.Structure):
            _fields_ = [
                ("cbData", wintypes.DWORD),
                ("pbData", ctypes.POINTER(ctypes.c_byte)),
            ]

        self._BLOB = DATA_BLOB
        self._crypt32 = ctypes.WinDLL("crypt32.dll")
        self._kernel32 = ctypes.WinDLL("kernel32.dll")

        # A static entropy string mixed in so the ciphertext is useless
        # even if another program running as the same user tries to unwrap it
        # blindly without knowing this constant.
        self._entropy = b"azfabric-cli/v1/secretstore"

    def _blob(self, data: bytes):
        buf = self._ctypes.create_string_buffer(data, len(data))
        blob = self._BLOB(len(data), self._ctypes.cast(buf, self._ctypes.POINTER(self._ctypes.c_byte)))
        return blob, buf  # keep buf alive

    def _bytes_from_blob(self, blob) -> bytes:
        data = self._ctypes.string_at(blob.pbData, blob.cbData)
        self._kernel32.LocalFree(blob.pbData)
        return data

    def encrypt(self, plaintext: bytes) -> bytes:
        in_blob, _in_buf = self._blob(plaintext)
        entropy_blob, _e_buf = self._blob(self._entropy)
        out_blob = self._BLOB()
        ok = self._crypt32.CryptProtectData(
            self._ctypes.byref(in_blob),
            None,
            self._ctypes.byref(entropy_blob),
            None,
            None,
            0,
            self._ctypes.byref(out_blob),
        )
        if not ok:
            raise OSError("CryptProtectData failed: %d" % self._ctypes.get_last_error())
        return self._bytes_from_blob(out_blob)

    def decrypt(self, ciphertext: bytes) -> bytes:
        in_blob, _in_buf = self._blob(ciphertext)
        entropy_blob, _e_buf = self._blob(self._entropy)
        out_blob = self._BLOB()
        ok = self._crypt32.CryptUnprotectData(
            self._ctypes.byref(in_blob),
            None,
            self._ctypes.byref(entropy_blob),
            None,
            None,
            0,
            self._ctypes.byref(out_blob),
        )
        if not ok:
            raise OSError("CryptUnprotectData failed: %d" % self._ctypes.get_last_error())
        return self._bytes_from_blob(out_blob)


class _FallbackCipher(_Cipher):
    """Non-Windows fallback: HMAC-SHA256 stream cipher, key derived from a
    per-install salt + a machine-bound secret.

    This is not as strong as DPAPI — an attacker with read access to both the
    DB and the machine's /etc/machine-id can decrypt — but it keeps the secret
    from being usable if the DB file is copied off the machine in isolation.
    """

    def __init__(self, salt: bytes) -> None:
        self._key = hashlib.pbkdf2_hmac(
            "sha256",
            password=self._machine_secret(),
            salt=salt,
            iterations=200_000,
            dklen=32,
        )

    @staticmethod
    def _machine_secret() -> bytes:
        for path in ("/etc/machine-id", "/var/lib/dbus/machine-id"):
            try:
                with open(path, "rb") as f:
                    data = f.read().strip()
                    if data:
                        return data
            except OSError:
                continue
        return uuid.getnode().to_bytes(8, "big")

    def _keystream(self, nonce: bytes, length: int) -> bytes:
        out = bytearray()
        counter = 0
        while len(out) < length:
            block = hmac.new(self._key, nonce + counter.to_bytes(8, "big"), hashlib.sha256).digest()
            out.extend(block)
            counter += 1
        return bytes(out[:length])

    def encrypt(self, plaintext: bytes) -> bytes:
        nonce = os.urandom(16)
        ks = self._keystream(nonce, len(plaintext))
        ct = bytes(p ^ k for p, k in zip(plaintext, ks))
        tag = hmac.new(self._key, nonce + ct, hashlib.sha256).digest()
        return nonce + tag + ct

    def decrypt(self, ciphertext: bytes) -> bytes:
        nonce, tag, ct = ciphertext[:16], ciphertext[16:48], ciphertext[48:]
        expected = hmac.new(self._key, nonce + ct, hashlib.sha256).digest()
        if not hmac.compare_digest(tag, expected):
            raise ValueError("secret ciphertext failed integrity check")
        ks = self._keystream(nonce, len(ct))
        return bytes(c ^ k for c, k in zip(ct, ks))


def _default_db_path() -> Path:
    if sys.platform == "win32":
        base = os.environ.get("APPDATA") or str(Path.home())
        return Path(base) / "azfabric" / f"{DB_FILENAME}.db"
    base = os.environ.get("XDG_CONFIG_HOME") or str(Path.home() / ".config")
    return Path(base) / "azfabric" / f"{DB_FILENAME}.db"


class SecretStore:
    """SQLite-backed store for service-principal credentials."""

    def __init__(self, db_path: Optional[Path] = None) -> None:
        self.db_path = Path(db_path) if db_path else _default_db_path()
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(str(self.db_path))
        self._conn.execute(
            "CREATE TABLE IF NOT EXISTS settings ("
            "  key TEXT PRIMARY KEY,"
            "  value BLOB NOT NULL"
            ")"
        )
        self._conn.commit()
        try:
            os.chmod(self.db_path, 0o600)
        except OSError:
            pass
        self._cipher = self._build_cipher()

    def _build_cipher(self) -> _Cipher:
        if sys.platform == "win32":
            return _WindowsDPAPICipher()
        salt = self._get_raw("_salt")
        if salt is None:
            salt = os.urandom(16)
            self._set_raw("_salt", salt)
        return _FallbackCipher(salt)

    def _get_raw(self, key: str) -> Optional[bytes]:
        row = self._conn.execute("SELECT value FROM settings WHERE key = ?", (key,)).fetchone()
        return row[0] if row else None

    def _set_raw(self, key: str, value: bytes) -> None:
        self._conn.execute(
            "INSERT INTO settings(key, value) VALUES(?, ?) "
            "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            (key, value),
        )
        self._conn.commit()

    def save_credentials(self, tenant_id: str, client_id: str, client_secret: str) -> None:
        self._set_raw("tenant_id", tenant_id.encode("utf-8"))
        self._set_raw("client_id", client_id.encode("utf-8"))
        self._set_raw("client_secret", self._cipher.encrypt(client_secret.encode("utf-8")))

    def has_credentials(self) -> bool:
        return all(self._get_raw(k) is not None for k in ("tenant_id", "client_id", "client_secret"))

    def load_credentials(self) -> Tuple[str, str, str]:
        tenant_id = self._get_raw("tenant_id")
        client_id = self._get_raw("client_id")
        enc_secret = self._get_raw("client_secret")
        if not (tenant_id and client_id and enc_secret):
            raise LookupError("credentials not configured; run a command to be prompted, or `azfabric config set`")
        secret = self._cipher.decrypt(enc_secret).decode("utf-8")
        return tenant_id.decode("utf-8"), client_id.decode("utf-8"), secret

    def reset(self) -> None:
        self._conn.execute("DELETE FROM settings WHERE key IN ('tenant_id','client_id','client_secret')")
        self._conn.commit()

    def close(self) -> None:
        self._conn.close()
