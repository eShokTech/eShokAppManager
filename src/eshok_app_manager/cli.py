from __future__ import annotations

import argparse
import ctypes
import getpass
import os
import sys

import uvicorn

from .api import create_app, create_owner, reset_owner_pin
from .config import Settings
from .database import initialize
from .security import hash_pin


def require_local_administrator() -> None:
    if sys.platform == "win32":
        is_admin = bool(ctypes.windll.shell32.IsUserAnAdmin())
    else:
        is_admin = hasattr(os, "geteuid") and os.geteuid() == 0
    if not is_admin:
        raise PermissionError(
            "La recuperación requiere ejecutar PowerShell como administrador "
            "en la PC donde está instalado eShok App Manager."
        )


def read_new_pin() -> str:
    pin = getpass.getpass("Nuevo PIN (6 dígitos): ")
    confirmation = getpass.getpass("Confirmar PIN: ")
    if pin != confirmation:
        raise ValueError("Los PIN no coinciden.")
    return pin


def main() -> None:
    parser = argparse.ArgumentParser(prog="eshok-manager")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("init-db", help="Inicializa la base de datos local")
    owner = sub.add_parser("create-owner", help="Crea la cuenta propietaria inicial")
    owner.add_argument("--username", required=True)
    recovery = sub.add_parser(
        "reset-owner-pin",
        help="Restablece localmente el PIN del propietario e invalida todas las sesiones",
    )
    recovery.add_argument("--username", required=True)
    run = sub.add_parser("run", help="Inicia el servidor local")
    run.add_argument("--port", type=int, default=None)
    args = parser.parse_args()
    settings = Settings.from_env()

    if args.command == "init-db":
        initialize(settings.database_path)
        print(f"Base inicializada: {settings.database_path}")
    elif args.command == "create-owner":
        pin = read_new_pin()
        try:
            pin_hash = hash_pin(pin)
        except ValueError as exc:
            parser.error(str(exc))
        create_owner(settings.database_path, args.username, pin_hash)
        print("Cuenta propietaria creada.")
    elif args.command == "reset-owner-pin":
        require_local_administrator()
        pin = read_new_pin()
        try:
            pin_hash = hash_pin(pin)
        except ValueError as exc:
            parser.error(str(exc))
        reset_owner_pin(settings.database_path, args.username, pin_hash)
        print("PIN restablecido. Todas las sesiones anteriores fueron cerradas.")
    elif args.command == "run":
        if args.port is not None and not 1 <= args.port <= 65535:
            parser.error("El puerto debe estar entre 1 y 65535.")
        uvicorn.run(
            create_app(settings),
            host=settings.host,
            port=args.port if args.port is not None else settings.port,
            log_level="info",
        )


if __name__ == "__main__":
    main()
