from __future__ import annotations

import argparse
import getpass

import uvicorn

from .api import create_app, create_owner
from .config import Settings
from .security import hash_password


def main() -> None:
    parser = argparse.ArgumentParser(prog="eshok-manager")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("init-db", help="Inicializa la base de datos local")
    owner = sub.add_parser("create-owner", help="Crea la cuenta propietaria inicial")
    owner.add_argument("--username", required=True)
    run = sub.add_parser("run", help="Inicia el servidor local")
    run.add_argument("--host", default=None)
    run.add_argument("--port", type=int, default=None)
    args = parser.parse_args()
    settings = Settings.from_env()

    if args.command == "init-db":
        from .database import initialize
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
        uvicorn.run(
            create_app(settings),
            host=args.host or settings.host,
            port=args.port or settings.port,
            log_level="info",
        )


if __name__ == "__main__":
    main()
