from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Annotated, Any

from fastapi import Depends, FastAPI, Header, HTTPException, status
from pydantic import BaseModel, Field

from . import __version__
from .config import Settings
from .database import database, initialize
from .security import hash_token, issue_token, verify_password


class LoginRequest(BaseModel):
    username: str = Field(min_length=1, max_length=80)
    password: str = Field(min_length=1, max_length=256)


class AccountView(BaseModel):
    id: str
    username: str
    role: str


def utc_now() -> datetime:
    return datetime.now(UTC)


def iso(value: datetime) -> str:
    return value.isoformat()


def create_app(settings: Settings | None = None) -> FastAPI:
    config = settings or Settings.from_env()
    initialize(config.database_path)
    app = FastAPI(
        title="eShok App Manager",
        version=__version__,
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )
    app.state.settings = config

    @app.get("/healthz")
    def health() -> dict[str, str]:
        return {"status": "ok", "service": "eshok-app-manager"}

    def current_account(
        authorization: Annotated[str | None, Header()] = None,
    ) -> dict[str, Any]:
        if not authorization or not authorization.startswith("Bearer "):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Autenticación requerida",
            )
        token = authorization.removeprefix("Bearer ").strip()
        if not token or len(token) > 512:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Sesión inválida",
            )
        now = iso(utc_now())
        with database(config.database_path) as connection:
            row = connection.execute(
                """SELECT a.id, a.username, a.role
                   FROM sessions s JOIN accounts a ON a.id = s.account_id
                   WHERE s.token_hash = ? AND s.expires_at > ?""",
                (hash_token(token), now),
            ).fetchone()
        if row is None:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Sesión inválida o vencida",
            )
        return dict(row)

    @app.post("/api/v1/auth/session")
    def login(payload: LoginRequest) -> dict[str, Any]:
        with database(config.database_path) as connection:
            account = connection.execute(
                "SELECT id, username, password_hash, role FROM accounts "
                "WHERE username = ? COLLATE NOCASE",
                (payload.username.strip(),),
            ).fetchone()
            if account is None or not verify_password(
                account["password_hash"], payload.password
            ):
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    detail="Credenciales incorrectas",
                )
            token = issue_token()
            now = utc_now()
            expires = now + timedelta(hours=config.token_ttl_hours)
            connection.execute(
                "INSERT INTO sessions(token_hash, account_id, created_at, expires_at) "
                "VALUES (?, ?, ?, ?)",
                (hash_token(token), account["id"], iso(now), iso(expires)),
            )
        return {
            "access_token": token,
            "token_type": "bearer",
            "expires_at": iso(expires),
            "account": {
                "id": account["id"],
                "username": account["username"],
                "role": account["role"],
            },
        }

    @app.get("/api/v1/auth/me", response_model=AccountView)
    def me(account: dict[str, Any] = Depends(current_account)) -> dict[str, Any]:  # noqa: B008
        return account

    @app.delete("/api/v1/auth/session", status_code=status.HTTP_204_NO_CONTENT)
    def logout(
        authorization: Annotated[str | None, Header()] = None,
        account: dict[str, Any] = Depends(current_account),  # noqa: B008
    ) -> None:
        token = authorization.removeprefix("Bearer ").strip()
        with database(config.database_path) as connection:
            connection.execute(
                "DELETE FROM sessions WHERE token_hash = ?", (hash_token(token),)
            )

    @app.get("/api/v1/server/status")
    def server_status(account: dict[str, Any] = Depends(current_account)) -> dict[str, Any]:  # noqa: B008
        with database(config.database_path) as connection:
            account_count = connection.execute(
                "SELECT COUNT(*) FROM accounts"
            ).fetchone()[0]
            session_count = connection.execute(
                "SELECT COUNT(*) FROM sessions WHERE expires_at > ?",
                (iso(utc_now()),),
            ).fetchone()[0]
        return {
            "service": "eShok App Manager",
            "version": __version__,
            "status": "running",
            "database": "connected",
            "accounts": account_count,
            "active_sessions": session_count,
            "server_time": iso(utc_now()),
            "authenticated_as": account["username"],
        }

    return app


def create_owner(path: Path, username: str, password_hash: str) -> None:
    normalized_username = username.strip()
    if not normalized_username:
        raise ValueError("El nombre de usuario no puede estar vacío.")
    initialize(path)
    with database(path) as connection:
        connection.execute("BEGIN IMMEDIATE")
        count = connection.execute("SELECT COUNT(*) FROM accounts").fetchone()[0]
        if count:
            raise RuntimeError(
                "Ya existe una cuenta. El alta inicial solo se permite en una base vacía."
            )
        connection.execute(
            "INSERT INTO accounts(id, username, password_hash, role, created_at) "
            "VALUES (?, ?, ?, ?, ?)",
            (
                str(uuid.uuid4()),
                normalized_username,
                password_hash,
                "owner",
                iso(utc_now()),
            ),
        )
