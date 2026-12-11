"""架空の海外拠点（lab site）の社内システムを模した教材用アプリ（solution：修正済み）。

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
VARIANT = "hardened-solution"

# 認証層：続けて失敗した回数がこれに達したアカウントを LOCK_MINUTES 分だけ締め出す
LOCK_THRESHOLD = 5
LOCK_MINUTES = 15

# 権限層：共有ごとに読める役割（vendor・device_admin はどの共有も読めない）
SHARE_ROLES = {
    "general": {"it_ops", "hr_data", "sales_data"},
    "personnel": {"hr_data"},
    "customers": {"sales_data"},
}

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


class AccountLocked(Exception):
    pass


def check_password(conn, username: str, password: str) -> Optional[dict]:
    """crypt() のハッシュで照合する。共有管理者・無効のアカウントは通さず、続けて失敗したら締め出す。"""
    if len(username) > 64 or len(password) > 128:
        return None
    with conn.cursor() as cur:
        cur.execute(
            "SELECT account_id, username, role, enabled, is_factory_default, "
            "(locked_until IS NOT NULL AND locked_until > now()) AS locked, "
            "(password_hash = crypt(%s, password_hash)) AS password_ok "
            "FROM lab_device_accounts WHERE username = %s",
            (password, username),
        )
        row = cur.fetchone()
        if not row or not row["enabled"] or row["is_factory_default"]:
            return None
        if row["locked"]:
            raise AccountLocked()
        if not row["password_ok"]:
            cur.execute(
                "UPDATE lab_device_accounts SET failed_count = failed_count + 1, "
                "locked_until = CASE WHEN failed_count + 1 >= %s "
                "THEN now() + make_interval(mins => %s) ELSE locked_until END "
                "WHERE account_id = %s",
                (LOCK_THRESHOLD, LOCK_MINUTES, row["account_id"]),
            )
            conn.commit()
            return None
        cur.execute(
            "UPDATE lab_device_accounts SET failed_count = 0, locked_until = NULL WHERE account_id = %s",
            (row["account_id"],),
        )
    conn.commit()
    return {"account_id": row["account_id"], "username": row["username"], "role": row["role"]}


def login_or_error(conn, body: "LoginIn", required_role: Optional[str] = None) -> dict:
    try:
        account = check_password(conn, body.username, body.password)
    except AccountLocked:
        raise HTTPException(status_code=423, detail="account_locked")
    if not account or (required_role and account["role"] != required_role):
        raise HTTPException(status_code=401, detail="invalid_credentials")
    return account


def allowed_shares(role: str) -> list:
    return sorted(s for s, roles in SHARE_ROLES.items() if role in roles)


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
            "WHERE s.token_hash = %s AND a.enabled AND NOT a.is_factory_default",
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
        account = login_or_error(conn, body)
        token = issue_session(conn, account)
    return {"token": token, "username": account["username"], "role": account["role"]}


@app.get("/remote/shares")
def list_shares(authorization: Optional[str] = Header(default=None)):
    with get_conn() as conn:
        account = current_account(conn, authorization)
    return {"shares": allowed_shares(account["role"])}


@app.get("/remote/shares/{share}/files")
def list_share_files(share: str, authorization: Optional[str] = Header(default=None)):
    with get_conn() as conn:
        account = current_account(conn, authorization)
        if share not in allowed_shares(account["role"]):
            raise HTTPException(status_code=403, detail="forbidden")
        with conn.cursor() as cur:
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
        account = current_account(conn, authorization)
        with conn.cursor() as cur:
            # 許可されない共有のファイルは「無い」と同じ 404 を返す（有無を知らせない）
            cur.execute(
                "SELECT file_id, share, file_name, content_text FROM lab_files "
                "WHERE file_id = %s AND share = ANY(%s)",
                (file_id, allowed_shares(account["role"])),
            )
            row = cur.fetchone()
    if not row:
        raise HTTPException(status_code=404, detail="not_found")
    return {"file": row}


# ---- ネットワーク機器の管理画面（の代わり） ----

@app.post("/device-admin/login")
def device_admin_login(body: LoginIn):
    with get_conn() as conn:
        account = login_or_error(conn, body, required_role="device_admin")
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
