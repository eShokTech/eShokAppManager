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
from .remote_access import save_remote_tunnel_configuration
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
    remote = sub.add_parser(
        "configure-remote",
        help="Configura una conexión HTTPS persistente de Cloudflare Tunnel para el servicio Windows",
    )
    remote.add_argument("--public-url", required=True)
    remote.add_argument("--cloudflared-path", required=True)
    run = sub.add_parser("run", help="Inicia el servidor local")
    run.add_argument("--port", type=int, default=None)
    args = parser.parse_args()
    settings = Settings.from_env()

    if args.command == "init-db":
        initialize(settings.database_path)
        print(f"Base inicializada: {settings.database_path}")
    elif args.command == "create-owner":
        try:
            pin_hash = hash_pin(read_new_pin())
        except ValueError as exc:
            parser.error(str(exc))
        create_owner(settings.database_path, args.username, pin_hash)
        print("Cuenta propietaria creada.")
    elif args.command == "reset-owner-pin":
        try:
            require_local_administrator()
            pin_hash = hash_pin(read_new_pin())
        except (PermissionError, ValueError) as exc:
            parser.error(str(exc))
        reset_owner_pin(settings.database_path, args.username, pin_hash)
        print("PIN restablecido. Todas las sesiones anteriores fueron cerradas.")
    elif args.command == "configure-remote":
        try:
            require_local_administrator()
            token = getpass.getpass("Cloudflare Tunnel token (no se mostrará): ").strip()
            github_token = settings.github_token or getpass.getpass(
                "GitHub fine-grained token (Contents: Read-only, no se mostrará): "
            ).strip()
            save_remote_tunnel_configuration(
                public_url=args.public_url,
                token=token,
                github_token=github_token,
                cloudflared_path=args.cloudflared_path,
            )
        except (PermissionError, ValueError, OSError, RuntimeError) as exc:
            parser.error(str(exc))
        print("Conexión remota y token de actualizaciones guardados con DPAPI de Windows.")
        print("Reinicia el servicio eShokAppManager para levantar el túnel permanente.")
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
