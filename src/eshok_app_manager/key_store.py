from __future__ import annotations

import ctypes
import hashlib
import os
from ctypes import wintypes
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey


@dataclass(frozen=True, slots=True)
class SigningKeyPair:
    key_id: str
    private_key: Ed25519PrivateKey
    public_key: bytes


class DataProtector(Protocol):
    def protect(self, value: bytes) -> bytes: ...

    def unprotect(self, value: bytes) -> bytes: ...


class WindowsDPAPIProtector:
    """Protect key material with machine-scoped Windows DPAPI."""

    _CRYPTPROTECT_LOCAL_MACHINE = 0x4

    class _DataBlob(ctypes.Structure):
        _fields_ = [
            ("cbData", wintypes.DWORD),
            ("pbData", ctypes.POINTER(ctypes.c_byte)),
        ]

    @staticmethod
    def _input_blob(value: bytes) -> tuple[WindowsDPAPIProtector._DataBlob, ctypes.Array]:
        buffer = ctypes.create_string_buffer(value, len(value))
        blob = WindowsDPAPIProtector._DataBlob(
            len(value),
            ctypes.cast(buffer, ctypes.POINTER(ctypes.c_byte)),
        )
        return blob, buffer

    @staticmethod
    def _libraries():
        if os.name != "nt":
            raise RuntimeError("La protección DPAPI solo está disponible en Windows.")
        crypt32 = ctypes.WinDLL("Crypt32.dll", use_last_error=True)
        kernel32 = ctypes.WinDLL("Kernel32.dll", use_last_error=True)
        return crypt32, kernel32

    def protect(self, value: bytes) -> bytes:
        crypt32, kernel32 = self._libraries()
        source, keepalive = self._input_blob(value)
        _ = keepalive
        target = self._DataBlob()
        crypt32.CryptProtectData.argtypes = [
            ctypes.POINTER(self._DataBlob),
            wintypes.LPCWSTR,
            ctypes.c_void_p,
            ctypes.c_void_p,
            ctypes.c_void_p,
            wintypes.DWORD,
            ctypes.POINTER(self._DataBlob),
        ]
        crypt32.CryptProtectData.restype = wintypes.BOOL
        kernel32.LocalFree.argtypes = [ctypes.c_void_p]
        kernel32.LocalFree.restype = ctypes.c_void_p

        ok = crypt32.CryptProtectData(
            ctypes.byref(source),
            "eShok App Manager Ed25519 signing key",
            None,
            None,
            None,
            self._CRYPTPROTECT_LOCAL_MACHINE,
            ctypes.byref(target),
        )
        if not ok:
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            return ctypes.string_at(target.pbData, target.cbData)
        finally:
            kernel32.LocalFree(ctypes.cast(target.pbData, ctypes.c_void_p))

    def unprotect(self, value: bytes) -> bytes:
        crypt32, kernel32 = self._libraries()
        source, keepalive = self._input_blob(value)
        _ = keepalive
        target = self._DataBlob()
        crypt32.CryptUnprotectData.argtypes = [
            ctypes.POINTER(self._DataBlob),
            ctypes.c_void_p,
            ctypes.c_void_p,
            ctypes.c_void_p,
            ctypes.c_void_p,
            wintypes.DWORD,
            ctypes.POINTER(self._DataBlob),
        ]
        crypt32.CryptUnprotectData.restype = wintypes.BOOL
        kernel32.LocalFree.argtypes = [ctypes.c_void_p]
        kernel32.LocalFree.restype = ctypes.c_void_p

        ok = crypt32.CryptUnprotectData(
            ctypes.byref(source),
            None,
            None,
            None,
            None,
            0,
            ctypes.byref(target),
        )
        if not ok:
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            return ctypes.string_at(target.pbData, target.cbData)
        finally:
            kernel32.LocalFree(ctypes.cast(target.pbData, ctypes.c_void_p))


class Ed25519KeyStore:
    """Persist one machine-bound signing key; never fall back to plaintext."""

    def __init__(
        self,
        directory: Path,
        protector: DataProtector | None = None,
    ) -> None:
        self.directory = directory
        self.path = directory / "license-signing-key.dpapi"
        self._protector = protector or WindowsDPAPIProtector()

    @property
    def exists(self) -> bool:
        return self.path.is_file()

    @property
    def data_protector(self) -> DataProtector:
        """Expose the same DPAPI protector for other local secrets."""
        return self._protector

    @staticmethod
    def _secure_ntfs_path(path: Path) -> None:
        if os.name != "nt":
            raise RuntimeError("La protección NTFS solo está disponible en Windows.")
        try:
            import win32security
        except ImportError as exc:
            raise RuntimeError("pywin32 es necesario para proteger la clave privada.") from exc

        dacl = win32security.ACL()
        full_access = 0x1F01FF
        for sid_text in ("S-1-5-18", "S-1-5-32-544"):
            sid = win32security.ConvertStringSidToSid(sid_text)
            dacl.AddAccessAllowedAceEx(
                win32security.ACL_REVISION_DS,
                0x03,  # OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE
                full_access,
                sid,
            )

        # pywin32 converts this argument through a signed C long. The
        # PROTECTED_DACL_SECURITY_INFORMATION bit is the sign bit of a DWORD,
        # so pass its equivalent signed 32-bit value rather than 0x80000000.
        protected_dacl_flag = -0x80000000
        security_info = win32security.DACL_SECURITY_INFORMATION | protected_dacl_flag
        win32security.SetNamedSecurityInfo(
            str(path),
            win32security.SE_FILE_OBJECT,
            security_info,
            None,
            None,
            dacl,
            None,
        )

    @staticmethod
    def _pair(raw_private_key: bytes) -> SigningKeyPair:
        if len(raw_private_key) != 32:
            raise RuntimeError("El material de la clave privada Ed25519 está dañado.")
        private_key = Ed25519PrivateKey.from_private_bytes(raw_private_key)
        public_key = private_key.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        key_id = hashlib.sha256(public_key).hexdigest()[:16]
        return SigningKeyPair(key_id, private_key, public_key)

    def load_or_create(self) -> SigningKeyPair:
        if os.name != "nt" and isinstance(self._protector, WindowsDPAPIProtector):
            raise RuntimeError("La autoridad de licencias requiere Windows DPAPI.")

        self.directory.mkdir(parents=True, exist_ok=True)
        if isinstance(self._protector, WindowsDPAPIProtector):
            self._secure_ntfs_path(self.directory)

        if self.path.exists():
            encrypted = self.path.read_bytes()
            try:
                raw = self._protector.unprotect(encrypted)
            except Exception as exc:
                raise RuntimeError(
                    "No se pudo descifrar la clave Ed25519 existente. "
                    "No se generará otra clave automáticamente."
                ) from exc
            pair = self._pair(raw)
            if isinstance(self._protector, WindowsDPAPIProtector):
                self._secure_ntfs_path(self.path)
            return pair

        raw = Ed25519PrivateKey.generate().private_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PrivateFormat.Raw,
            encryption_algorithm=serialization.NoEncryption(),
        )
        encrypted = self._protector.protect(raw)
        try:
            descriptor = os.open(
                self.path,
                os.O_CREAT | os.O_EXCL | os.O_WRONLY,
                0o600,
            )
        except FileExistsError:
            return self._pair(self._protector.unprotect(self.path.read_bytes()))

        with os.fdopen(descriptor, "wb") as stream:
            stream.write(encrypted)
            stream.flush()
            os.fsync(stream.fileno())

        if isinstance(self._protector, WindowsDPAPIProtector):
            self._secure_ntfs_path(self.path)
        return self._pair(raw)
