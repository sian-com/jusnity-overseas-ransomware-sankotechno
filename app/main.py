"""架空の海外拠点（lab site）の社内システムを模した教材用アプリ（脆弱性のある構成）。

- /remote/*        リモート接続の入口（ログインしてファイル共有を見る）
- /device-admin/*  ネットワーク機器（エッジ）の管理画面の代わり
- /ready           このラボの識別子
"""
import hashlib
import logging
import os
import secrets
from typing import Optional

import psycopg
from fastapi import FastAPI, Header, HTTPException, Request
from fastapi.responses import JSONResponse
from psycopg.rows import dict_row
from pydantic import BaseModel

DATABASE_URL = os.environ["DATABASE_URL"]
SERVICE_ID = "jusnity-overseas-site-lab"
VARIANT = "vulnerable-main"

logger = logging.getLogger("lab_site")
app = FastAPI(title="Lab Site Remote Portal", docs_url=None, redoc_url=None, openapi_url=None)


class LoginIn(BaseModel):
    username: str
    password: str


@app.exception_handler(psycopg.Error)
async def handle_db_error(_request: Request, exc: psycopg.Error):
    logger.error("database error sqlstate=%s", getattr(exc, "sqlstate", "unknown"))
    return JSONResponse(status_code=500, content={"detail": "internal_server_error"})


def get_conn():
    return psycopg.connect(DATABASE_URL, row_factory=dict_row)


def token_digest(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def check_password(conn, username: str, password: str) -> Optional[dict]:
    # 脆弱性：平文のパスワードと比べるだけ。工場出荷時の共有管理者も通し、失敗の回数も数えない
    with conn.cursor() as cur:
        cur.execute(
            "SELECT account_id, username, role FROM lab_device_accounts "
            "WHERE username = %s AND password_plain = %s AND enabled",
            (username, password),
        )
        return cur.fetchone()


def issue_session(conn, account: dict) -> str:
    token = secrets.token_urlsafe(24)
    with conn.cursor() as cur:
        cur.execute(
            "INSERT INTO lab_sessions (token_hash, account_id) VALUES (%s, %s)",
            (token_digest(token), account["account_id"]),
        )
    conn.commit()
    return token


def current_account(conn, authorization: Optional[str]) -> dict:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="authentication_required")
    token = authorization.removeprefix("Bearer ").strip()
    if not token or len(token) > 128:
        raise HTTPException(status_code=401, detail="authentication_required")
    with conn.cursor() as cur:
        cur.execute(
            "SELECT a.account_id, a.username, a.role FROM lab_sessions s "
            "JOIN lab_device_accounts a ON a.account_id = s.account_id "
            "WHERE s.token_hash = %s AND a.enabled",
            (token_digest(token),),
        )
        row = cur.fetchone()
    if not row:
        raise HTTPException(status_code=401, detail="authentication_required")
    return row


@app.get("/ready")
def ready():
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute("SELECT count(*) AS n FROM lab_files")
        n = cur.fetchone()["n"]
    return {"service": SERVICE_ID, "variant": VARIANT, "files_seeded": n}


# ---- リモート接続の入口 ----

@app.post("/remote/login")
def remote_login(body: LoginIn):
    with get_conn() as conn:
        account = check_password(conn, body.username, body.password)
        if not account:
            raise HTTPException(status_code=401, detail="invalid_credentials")
        token = issue_session(conn, account)
    return {"token": token, "username": account["username"], "role": account["role"]}


@app.get("/remote/shares")
def list_shares(authorization: Optional[str] = Header(default=None)):
    with get_conn() as conn:
        current_account(conn, authorization)
        with conn.cursor() as cur:
            # 脆弱性：ログインできれば役割に関係なく、すべての共有が見える
            cur.execute("SELECT DISTINCT share FROM lab_files ORDER BY share")
            shares = [r["share"] for r in cur.fetchall()]
    return {"shares": shares}


@app.get("/remote/shares/{share}/files")
def list_share_files(share: str, authorization: Optional[str] = Header(default=None)):
    with get_conn() as conn:
        current_account(conn, authorization)
        with conn.cursor() as cur:
            # 脆弱性：共有ごとの権限を確かめず、本文まで一括で返す
            cur.execute(
                "SELECT file_id, share, file_name, content_text FROM lab_files WHERE share = %s ORDER BY file_id",
                (share,),
            )
            files = cur.fetchall()
    if not files:
        raise HTTPException(status_code=404, detail="not_found")
    return {"share": share, "files": files}


@app.get("/remote/files/{file_id}")
def get_file(file_id: int, authorization: Optional[str] = Header(default=None)):
    with get_conn() as conn:
        current_account(conn, authorization)
        with conn.cursor() as cur:
            cur.execute(
                "SELECT file_id, share, file_name, content_text FROM lab_files WHERE file_id = %s",
                (file_id,),
            )
            row = cur.fetchone()
    if not row:
        raise HTTPException(status_code=404, detail="not_found")
    return {"file": row}


# ---- ネットワーク機器の管理画面（の代わり） ----

@app.post("/device-admin/login")
def device_admin_login(body: LoginIn):
    with get_conn() as conn:
        account = check_password(conn, body.username, body.password)
        if not account or account["role"] != "device_admin":
            raise HTTPException(status_code=401, detail="invalid_credentials")
        token = issue_session(conn, account)
    return {"token": token, "username": account["username"], "role": account["role"]}


@app.get("/device-admin/config")
def device_admin_config(authorization: Optional[str] = Header(default=None)):
    with get_conn() as conn:
        account = current_account(conn, authorization)
        if account["role"] != "device_admin":
            raise HTTPException(status_code=403, detail="forbidden")
        with conn.cursor() as cur:
            cur.execute("SELECT config_key, config_value FROM lab_device_config ORDER BY config_key")
            rows = cur.fetchall()
    return {"device_config": {r["config_key"]: r["config_value"] for r in rows}}
