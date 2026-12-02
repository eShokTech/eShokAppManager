from __future__ import annotations

import os
from pathlib import Path
from typing import Protocol

from cryptography.fernet import Fernet, InvalidToken


class DataProtector(Protocol):
    def protect(self, value: bytes) -> bytes: ...
    def unprotect(self, value: bytes) -> bytes: ...


class SerialVaultError(RuntimeError):
    """The local recovery key or encrypted commercial key is unavailable."""


class LicenseSerialVault:
    """Encrypt customer serials and protect the vault key with machine DPAPI."""

    def __init__(self, key_path: Path, protector: DataProtector) -> None:
        self.key_path = key_path
        self.protector = protector
        self._fernet: Fernet | None = None

    def _cipher(self) -> Fernet:
        if self._fernet is not None:
            return self._fernet

        self.key_path.parent.mkdir(parents=True, exist_ok=True)
        try:
            protected_key = self.key_path.read_bytes()
        except FileNotFoundError:
            raw_key = Fernet.generate_key()
            protected_key = self.protector.protect(raw_key)
            try:
                descriptor = os.open(
                    self.key_path,
                    os.O_WRONLY | os.O_CREAT | os.O_EXCL,
                    0o600,
                )
            except FileExistsError:
                protected_key = self.key_path.read_bytes()
            else:
                try:
                    with os.fdopen(descriptor, "wb") as stream:
                        stream.write(protected_key)
                        stream.flush()
                        os.fsync(stream.fileno())
                except OSError as exc:
                    raise SerialVaultError(
                        "No se pudo guardar la llave cifrada de recuperación."
                    ) from exc
                # Keep raw_key only for this process. It is never written in
                # plaintext to disk or returned through the API.
                self._fernet = Fernet(raw_key)
                return self._fernet

        try:
            raw_key = self.protector.unprotect(protected_key)
            self._fernet = Fernet(raw_key)
        except Exception as exc:
            raise SerialVaultError(
                "No se pudo abrir la llave local DPAPI de recuperación. "
                "Conserva la carpeta de llaves de App Manager."
            ) from exc
        return self._fernet

    def encrypt(self, serial_number: str) -> str:
        if not serial_number or not serial_number.strip():
            raise SerialVaultError("La clave comercial está vacía.")
        try:
            return self._cipher().encrypt(serial_number.encode("utf-8")).decode("ascii")
        except SerialVaultError:
            raise
        except (OSError, ValueError, TypeError) as exc:
            raise SerialVaultError(
                "No se pudo resguardar cifrada la clave comercial."
            ) from exc

    def decrypt(self, ciphertext: str) -> str:
        try:
            value = self._cipher().decrypt(ciphertext.encode("ascii")).decode("utf-8")
            if not value:
                raise ValueError("Clave vacía")
            return value
        except SerialVaultError:
            raise
        except (InvalidToken, UnicodeDecodeError, OSError, ValueError, TypeError) as exc:
            raise SerialVaultError(
                "No se pudo recuperar la clave comercial cifrada."
            ) from exc
