from __future__ import annotations

import argparse
import getpass

import uvicorn

from .api import create_app, create_owner
from .config import Settings
from .database import initialize
from .security import hash_password


def main() -> None:
    parser = argparse.ArgumentParser(prog="eshok-manager")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("init-db", help="Inicializa la base de datos local")
    owner = sub.add_parser("create-owner", help="Crea la cuenta propietaria inicial")
    owner.add_argument("--username", required=True)
    run = sub.add_parser("run", help="Inicia el servidor local")
    run.add_argument("--port", type=int, default=None)
    args = parser.parse_args()
    settings = Settings.from_env()

    if args.command == "init-db":
        initialize(settings.database_path)
        print(f"Base inicializada: {settings.database_path}")
    elif args.command == "create-owner":
        password = getpass.getpass("Nueva contraseña (mínimo 12 caracteres): ")
        confirm = getpass.getpass("Confirmar contraseña: ")
        if password != confirm:
            parser.error("Las contraseñas no coinciden.")
        create_owner(settings.database_path, args.username, hash_password(password))
        print("Cuenta propietaria creada.")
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
