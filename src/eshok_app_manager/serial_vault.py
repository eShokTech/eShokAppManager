from __future__ import annotations

import os
from pathlib import Path

from cryptography.fernet import Fernet, InvalidToken


class SerialVaultError(RuntimeError):
    """The local recovery key or encrypted commercial key is unavailable."""


class LicenseSerialVault:
    """Encrypt recoverable customer keys with a per-installation local key.

    The database stores only a one-way lookup hash plus this ciphertext. The
    encryption key stays in the local App Manager data directory and is never
    returned through the API.
    """

    def __init__(self, key_path: Path) -> None:
        self.key_path = key_path
        self._fernet: Fernet | None = None

    def _cipher(self) -> Fernet:
        if self._fernet is not None:
            return self._fernet

        self.key_path.parent.mkdir(parents=True, exist_ok=True)
        try:
            descriptor = os.open(
                self.key_path,
                os.O_WRONLY | os.O_CREAT | os.O_EXCL,
                0o600,
            )
        except FileExistsError:
            key = self.key_path.read_bytes().strip()
        else:
            key = Fernet.generate_key()
            try:
                os.write(descriptor, key)
                os.fsync(descriptor)
            finally:
                os.close(descriptor)

        try:
            self._fernet = Fernet(key)
        except (TypeError, ValueError) as exc:
            raise SerialVaultError(
                "La llave local de recuperación de licencias no es válida."
            ) from exc
        return self._fernet

    def encrypt(self, serial_number: str) -> str:
        try:
            return self._cipher().encrypt(serial_number.encode("utf-8")).decode("ascii")
        except (OSError, ValueError, TypeError) as exc:
            raise SerialVaultError(
                "No se pudo resguardar cifrada la clave comercial."
            ) from exc

    def decrypt(self, ciphertext: str) -> str:
        try:
            return self._cipher().decrypt(ciphertext.encode("ascii")).decode("utf-8")
        except (InvalidToken, UnicodeDecodeError, OSError, ValueError, TypeError) as exc:
            raise SerialVaultError(
                "No se pudo recuperar la clave comercial cifrada."
            ) from exc
