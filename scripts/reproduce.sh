#!/usr/bin/env bash
# main（脆弱性のある構成）で、4つの層の穴がそれぞれ実際に開いていることを確かめる。
# 1件でも期待と違えば終了コード 1 で止まる。最後に ALL REPRODUCTION CHECKS PASSED を出す。
set -euo pipefail

cd "$(dirname "$0")/.."
export LAB_PORT="${LAB_PORT:-23740}"
export LAB_DIRECT_PORT="${LAB_DIRECT_PORT:-23741}"

command -v docker >/dev/null || { echo "ERROR: docker が見つかりません" >&2; exit 1; }
command -v python3 >/dev/null || { echo "ERROR: python3 が見つかりません" >&2; exit 1; }

python3 - <<'PY'
import http.client
import json
import os
import secrets
import subprocess
import sys
import time

PORT = int(os.environ["LAB_PORT"])
DIRECT_PORT = int(os.environ["LAB_DIRECT_PORT"])
SERVICE_ID = "jusnity-overseas-site-lab"


def fail(msg):
    print(f"FAIL: {msg}", file=sys.stderr)
    sys.exit(1)


def req(method, path, body=None, token=None, port=PORT, timeout=5):
    """生のパスのまま送る（urllib のようにパスを整えない）。接続できなければ (-1, 理由)。"""
    headers = {}
    data = None
    if body is not None:
        data = json.dumps(body).encode("utf-8")
        headers["Content-Type"] = "application/json"
    if token:
        headers["Authorization"] = f"Bearer {token}"
    try:
        c = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
        c.request(method, path, body=data, headers=headers)
        r = c.getresponse()
        text = r.read().decode("utf-8", "replace")
        c.close()
        return r.status, text
    except OSError as e:
        return -1, f"{type(e).__name__}: {e}"


def jget(text):
    try:
        v = json.loads(text)
        return v if isinstance(v, dict) else {}
    except (ValueError, TypeError):
        return {}


def dc(*args, timeout=60):
    return subprocess.run(["docker", "compose", *args], capture_output=True, text=True, timeout=timeout)


def login(user, password, path="/remote/login"):
    st, text = req("POST", path, {"username": user, "password": password})
    return st, jget(text).get("token"), text


print(f"=== [0] Waiting for {SERVICE_ID} on 127.0.0.1:{PORT}/ready ===")
ready = False
for _ in range(40):
    st, text = req("GET", "/ready", timeout=2)
    if st == 200 and jget(text).get("service") == SERVICE_ID:
        ready = True
        break
    time.sleep(1)
if not ready:
    fail(f"{SERVICE_ID} did not become ready on 127.0.0.1:{PORT} (別のサービスが同じポートにいないかも確かめてください)")

# ---------------------------------------------------------------
print("=== [1] 構成層：WAN 側の口から機器の管理画面とアプリ直通の口に届く ===")
st, tok, text = login("netadmin01", "NetAdmin01-Demo-2026", "/device-admin/login")
if st != 200 or not tok:
    fail(f"WAN /device-admin/login expected 200 with token, got {st} {text[:200]}")
st, text = req("GET", "/device-admin/config", token=tok)
cfg = jget(text).get("device_config", {})
if st != 200 or cfg.get("wan_management") != "enabled":
    fail(f"WAN /device-admin/config expected 200 with device_config, got {st} {text[:200]}")
st, tok2, text = login("netadmin01", "NetAdmin01-Demo-2026", "/%64evice-admin/login")
if st != 200 or not tok2:
    fail(f"WAN /%64evice-admin/login expected 200, got {st} {text[:200]}")
st, text = req("GET", "/ready", port=DIRECT_PORT)
if st != 200 or jget(text).get("service") != SERVICE_ID:
    fail(f"direct app port {DIRECT_PORT} expected 200 with service id, got {st} {text[:200]}")
print("REPRODUCED [1]: 管理画面（/device-admin/）が WAN 側の口から使え、アプリ直通の口もホストに開いている")

# ---------------------------------------------------------------
print("=== [2] 認証層：工場出荷時の共有管理者が通り、失敗を重ねても止まらず、パスワードは平文 ===")
st, admin_tok, text = login("admin", "admin")
if st != 200 or not admin_tok:
    fail(f"/remote/login admin/admin expected 200 with token, got {st} {text[:200]}")
st, text = req("GET", "/remote/shares", token=admin_tok)
if st != 200 or "personnel" not in jget(text).get("shares", []):
    fail(f"/remote/shares with default admin expected personnel share, got {st} {text[:200]}")
for i in range(6):
    wrong = "wrong-" + secrets.token_hex(4)
    st, t, text = login("ops_user02", wrong)
    if st != 401 or t:
        fail(f"wrong password #{i + 1} expected 401, got {st} {text[:200]}")
st, t, text = login("ops_user02", "OpsUser02-Demo-2026")
if st != 200 or not t:
    fail(f"correct password after 6 failures expected 200 (no lockout), got {st} {text[:200]}")
q = dc("exec", "-T", "db", "psql", "-U", "postgres", "-d", "lab_site", "-t", "-A", "-c",
       "SELECT count(*) FROM lab_device_accounts WHERE password_plain = 'OpsUser01-Demo-2026'")
if q.returncode != 0 or q.stdout.strip() != "1":
    fail(f"plaintext password row expected 1, got rc={q.returncode} out={q.stdout.strip()} err={q.stderr.strip()[-200:]}")
print("REPRODUCED [2]: admin/admin で入れ、6回失敗しても締め出されず、パスワードが平文で保存されている")

# ---------------------------------------------------------------
print("=== [3] 権限層：保守業者のアカウントでも個人情報・取引先の共有を一括で読め、アプリの DB 権限で本文を書き換えられる ===")
st, vtok, text = login("vendor_maint", "VendorMaint-Demo-2026")
if st != 200 or not vtok:
    fail(f"vendor_maint login expected 200, got {st} {text[:200]}")
st, text = req("GET", "/remote/shares/personnel/files", token=vtok)
if st != 200 or "山田 太郎" not in text or "ID-DEMO-0011" not in text:
    fail(f"vendor personnel share expected 200 with records, got {st} {text[:200]}")
st, text = req("GET", "/remote/files/301", token=vtok)
if st != 200 or "架空商事" not in text:
    fail(f"vendor customer file expected 200 with records, got {st} {text[:200]}")
marker = "LAB-TAMPER-" + secrets.token_hex(6)
probe = r'''
import json, os, sys, psycopg
marker = sys.argv[1]
out = {}
with psycopg.connect(os.environ["DATABASE_URL"]) as conn:
    with conn.cursor() as cur:
        cur.execute("SELECT usesuper FROM pg_user WHERE usename = current_user")
        out["is_super"] = cur.fetchone()[0]
        cur.execute("UPDATE lab_files SET content_text = %s WHERE file_id = 201", (marker,))
        out["updated"] = cur.rowcount
        cur.execute("SELECT content_text FROM lab_files WHERE file_id = 201")
        out["seen"] = cur.fetchone()[0] == marker
    conn.rollback()
print(json.dumps(out))
'''
p = dc("exec", "-T", "app", "python3", "-c", probe, marker)
if p.returncode != 0:
    fail(f"db probe in app container failed rc={p.returncode} err={p.stderr.strip()[-300:]}")
d = jget(p.stdout.strip())
if d.get("is_super") is not True or d.get("updated") != 1 or d.get("seen") is not True:
    fail(f"db probe expected superuser and successful UPDATE, got {d}")
print("REPRODUCED [3]: vendor_maint で役職員・取引先のファイルを読め、アプリの接続ロール（SUPERUSER）でファイル本文を書き換えられる（ロールバック済み）")

# ---------------------------------------------------------------
print("=== [4] 分離層：拠点のサーバーからグループの業務システムへ届き、拠点のアプリは外へ出られる網にいる ===")
reach = r'''
import json, sys, urllib.request
try:
    with urllib.request.urlopen("http://group:8080/ready", timeout=3) as r:
        print(json.loads(r.read().decode()).get("service", ""))
except Exception as e:
    print("ERR " + type(e).__name__)
'''
p = dc("exec", "-T", "app", "python3", "-c", reach)
if p.returncode != 0 or p.stdout.strip() != "lab-group-portal":
    fail(f"app -> group expected lab-group-portal, got rc={p.returncode} out={p.stdout.strip()} err={p.stderr.strip()[-200:]}")
p = dc("exec", "-T", "edge", "wget", "-q", "-T", "3", "-O", "-", "http://group:8080/ready")
if p.returncode != 0 or "lab-group-portal" not in p.stdout:
    fail(f"edge -> group expected lab-group-portal, got rc={p.returncode} out={p.stdout.strip()[:200]}")
cid = dc("ps", "-q", "app").stdout.strip()
if not cid:
    fail("app container not found")
insp = subprocess.run(["docker", "inspect", "-f", "{{json .NetworkSettings.Networks}}", cid], capture_output=True, text=True)
nets = list(jget(insp.stdout.strip()).keys())
if not nets:
    fail(f"could not read app networks: {insp.stderr.strip()[-200:]}")
internal_flags = []
for n in nets:
    r = subprocess.run(["docker", "network", "inspect", "-f", "{{.Internal}}", n], capture_output=True, text=True)
    internal_flags.append(r.stdout.strip())
if all(f == "true" for f in internal_flags):
    fail(f"app networks expected at least one non-internal network, got {dict(zip(nets, internal_flags))}")
print(f"REPRODUCED [4]: app と edge から group に届き、app は外へ出られる網（{dict(zip(nets, internal_flags))}）にいる")

print("ALL REPRODUCTION CHECKS PASSED (4 layers)")
PY
