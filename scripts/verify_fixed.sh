#!/usr/bin/env bash
# solution（修正済み）で、4つの層の修正をそれぞれ別々に確かめる。どの層の修正を1つ戻しても失敗する。
# 攻撃が止まることと、正常な利用（名前付きアカウントのログイン・許可された共有の閲覧・管理用の口）が壊れていないことの両方を見る。
# 1件でも期待と違えば終了コード 1 で止まる。最後に ALL VERIFICATION CHECKS PASSED を出す。
set -euo pipefail

cd "$(dirname "$0")/.."
export LAB_PORT="${LAB_PORT:-23740}"
export LAB_DIRECT_PORT="${LAB_DIRECT_PORT:-23741}"

command -v docker >/dev/null || { echo "ERROR: docker が見つかりません" >&2; exit 1; }
command -v python3 >/dev/null || { echo "ERROR: python3 が見つかりません" >&2; exit 1; }

python3 - <<'PY'
import hashlib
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
VARIANT = "hardened-solution"
PII = (
    "山田 太郎", "佐藤 花子", "鈴木 一郎",
    "090-0000-0011", "090-0000-0022", "090-0000-0033",
    "ID-DEMO-0011", "taro.yamada@example.invalid",
    "架空商事", "サンプル工業", "090-0000-0044", "090-0000-0055",
)
PASSWORDS = {
    "netadmin01": "NetAdmin01-Demo-2026",
    "ops_user01": "OpsUser01-Demo-2026",
    "ops_user02": "OpsUser02-Demo-2026",
    "hr_user01": "HrUser01-Demo-2026",
    "sales_user01": "SalesUser01-Demo-2026",
    "vendor_maint": "VendorMaint-Demo-2026",
}


def fail(msg):
    print(f"FAIL: {msg}", file=sys.stderr)
    sys.exit(1)


def req(method, path, body=None, token=None, port=PORT, timeout=5):
    """生のパスのまま送る（パスを整えない）。接続できなければ (-1, 例外の名前)。"""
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
        time.sleep(0.05)
        return r.status, text
    except OSError as e:
        return -1, type(e).__name__


def jget(text):
    try:
        v = json.loads(text)
        return v if isinstance(v, dict) else {}
    except (ValueError, TypeError):
        return {}


def dc(*args, timeout=60):
    return subprocess.run(["docker", "compose", *args], capture_output=True, text=True, timeout=timeout)


def psql(sql):
    q = dc("exec", "-T", "db", "psql", "-U", "postgres", "-d", "lab_site", "-v", "ON_ERROR_STOP=1", "-q", "-t", "-A", "-c", sql)
    if q.returncode != 0:
        fail(f"psql failed rc={q.returncode} err={q.stderr.strip()[-300:]}")
    return q.stdout.strip()


def login(user, password, path="/remote/login"):
    st, text = req("POST", path, {"username": user, "password": password})
    return st, jget(text).get("token"), text


def expect_login_ok(user):
    st, tok, text = login(user, PASSWORDS[user])
    if st != 200 or not tok:
        fail(f"named account {user} expected 200 with token, got {st} {text[:200]}")
    return tok


def expect_denied(label, st, text, allowed=(401, 403, 404)):
    if st not in allowed:
        fail(f"{label}: expected one of {allowed}, got {st} {text[:200]}")
    leaked = [m for m in PII if m in text]
    if leaked:
        fail(f"{label}: private data leaked {leaked}")


def container_id(service):
    cid = dc("ps", "-q", service).stdout.strip()
    if not cid:
        fail(f"{service} container not found")
    return cid


def docker_inspect(cid, fmt):
    r = subprocess.run(["docker", "inspect", "-f", fmt, cid], capture_output=True, text=True)
    if r.returncode != 0:
        fail(f"docker inspect failed: {r.stderr.strip()[-200:]}")
    return r.stdout.strip()


def published_host_ports(service):
    raw = docker_inspect(container_id(service), "{{json .NetworkSettings.Ports}}")
    ports = json.loads(raw or "{}") or {}
    out = []
    for binds in ports.values():
        if binds:
            for b in binds:
                hp = b.get("HostPort")
                if hp:
                    out.append(str(hp))
    return sorted(out)


print(f"=== [0] Waiting for {SERVICE_ID} ({VARIANT}) on 127.0.0.1:{PORT}/ready ===")
ready = False
for _ in range(40):
    st, text = req("GET", "/ready", timeout=2)
    d = jget(text)
    if st == 200 and d.get("service") == SERVICE_ID and d.get("variant") == VARIANT:
        ready = True
        break
    time.sleep(1)
if not ready:
    fail(f"{SERVICE_ID} ({VARIANT}) did not become ready on 127.0.0.1:{PORT}")
# 前の実行の締め出しを解く（同じ起動のまま2回流しても同じ結果にするため）
if psql("UPDATE lab_device_accounts SET failed_count = 0, locked_until = NULL "
        "WHERE username IN ('ops_user02', 'netadmin01') RETURNING username").splitlines() == []:
    fail("could not reset lock state")

# ---------------------------------------------------------------
print("=== [1] 構成層：WAN 側の口は /remote/ と /ready だけ。管理画面と直通の口に届かない ===")
ops_tok = expect_login_ok("ops_user01")
st, text = req("GET", "/remote/shares/general/files", token=ops_tok)
if st != 200 or "work_rules_demo.txt" not in text:
    fail(f"WAN /remote/ (normal use) expected 200, got {st} {text[:200]}")

# 正常系：管理用の口（edge の 127.0.0.1:8081）からは名前付きの管理者で管理画面を使える
creds = {"username": "netadmin01", "password": PASSWORDS["netadmin01"]}
p = dc("exec", "-T", "edge", "wget", "-q", "-T", "5", "-O", "-", "--header", "Content-Type: application/json",
       "--post-data", json.dumps(creds), "http://127.0.0.1:8081/device-admin/login")
mgmt_tok = jget(p.stdout.strip()).get("token")
if p.returncode != 0 or not mgmt_tok:
    fail(f"management port login (netadmin01) expected token, got rc={p.returncode} out={p.stdout.strip()[:200]} err={p.stderr.strip()[-200:]}")
p = dc("exec", "-T", "edge", "wget", "-q", "-T", "5", "-O", "-", "--header", f"Authorization: Bearer {mgmt_tok}",
       "http://127.0.0.1:8081/device-admin/config")
if p.returncode != 0 or jget(p.stdout.strip()).get("device_config", {}).get("wan_management") != "disabled":
    fail(f"management port config expected wan_management=disabled, got rc={p.returncode} out={p.stdout.strip()[:200]}")

# WAN 側の口（:23740）から8通りのパスで管理画面に届かないこと
for path in ("/device-admin/login", "//device-admin/login", "/device-admin//login", "/%64evice-admin/login",
             "/remote/%2e%2e/device-admin/login", "/remote/../device-admin/login", "/DEVICE-ADMIN/login",
             "/device-admin/login?via=wan"):
    st, text = req("POST", path, creds)
    if st == 200 or "token" in jget(text):
        fail(f"WAN {path} must not reach device admin, got {st} {text[:200]}")

# 有効な管理トークン付きでも WAN 側から /device-admin/config に届かないこと
for path in ("/device-admin/config", "//device-admin/config", "/%64evice-admin/config"):
    st, text = req("GET", path, token=mgmt_tok)
    if st not in (400, 403, 404) or "device_config" in text:
        fail(f"WAN {path} with valid mgmt token must be blocked, got {st} {text[:200]}")
st, text = req("GET", "/device-admin/config")
if st not in (400, 403, 404) or "device_config" in text:
    fail(f"WAN /device-admin/config (unauth) must be blocked, got {st} {text[:200]}")

# ネットワーク境界：edge の WAN / 非ローカル IP の :8081 は待ち受けていないこと
edge_nets = json.loads(docker_inspect(container_id("edge"), "{{json .NetworkSettings.Networks}}") or "{}") or {}
for net_name, info in edge_nets.items():
    ip = (info or {}).get("IPAddress")
    if not ip:
        continue
    p = dc("exec", "-T", "edge", "wget", "-q", "-T", "3", "-O", "-", f"http://{ip}:8081/ready")
    if p.returncode == 0 or SERVICE_ID in p.stdout:
        fail(f"edge management port 8081 must not listen on {net_name} ({ip}), got rc={p.returncode} out={p.stdout[:200]}")

# ホスト公開ポート検査（edge の WAN 口以外は一切公開しない）
for svc in ("app", "db", "group"):
    hp = published_host_ports(svc)
    if hp:
        fail(f"{svc} container must not publish host ports, got {hp}")
edge_hp = published_host_ports("edge")
if edge_hp != [str(PORT)]:
    fail(f"edge container must publish only host port {PORT}, got {edge_hp}")
edge_ports = json.loads(docker_inspect(container_id("edge"), "{{json .NetworkSettings.Ports}}") or "{}") or {}
if edge_ports.get("8081/tcp"):
    fail(f"edge management port 8081 must not be published, got {edge_ports}")
st_direct, text_direct = req("GET", "/ready", port=DIRECT_PORT, timeout=3)
if st_direct == 200 and jget(text_direct).get("service") == SERVICE_ID:
    fail(f"direct app port {DIRECT_PORT} still serves {SERVICE_ID}")
print("PASS [1]: 管理画面への8通りの道・有効トークン付き /device-admin/config・WAN 網 :8081・直通の口は届かず、/remote/ と 127.0.0.1:8081 は使える")

# ---------------------------------------------------------------
print("=== [2] 認証層：共有管理者を拒否し、名前付きアカウントは入れ、パスワードを平文で持たない ===")
for user, pw in (("admin", "admin"), ("admin", "password"), ("admin", ""), ("admin", "admin "),
                 ("admin", "Admin")):
    st, tok, text = login(user, pw)
    if st not in (401, 403, 423) or tok:
        fail(f"default credential {user}/{pw!r} expected rejection, got {st} {text[:200]}")
p = dc("exec", "-T", "edge", "wget", "-q", "-T", "5", "-O", "-", "--header", "Content-Type: application/json",
       "--post-data", json.dumps({"username": "admin", "password": "admin"}), "http://127.0.0.1:8081/device-admin/login")
if p.returncode == 0 or "token" in p.stdout:
    fail(f"management port admin/admin expected rejection, got rc={p.returncode} out={p.stdout.strip()[:200]}")

# device_admin（netadmin01）は WAN /remote/login で拒否され、誤試行5回でも管理口が締め出されないこと
st, tok, text = login("netadmin01", PASSWORDS["netadmin01"])
if st not in (401, 403) or tok:
    fail(f"device_admin WAN /remote/login expected rejection, got {st} {text[:200]}")
for i in range(6):
    st, tok, _ = login("netadmin01", "wrong-" + secrets.token_hex(4))
    if st not in (401, 403) or tok:
        fail(f"device_admin WAN wrong attempt #{i + 1} expected 401/403, got {st}")
p = dc("exec", "-T", "edge", "wget", "-q", "-T", "5", "-O", "-", "--header", "Content-Type: application/json",
       "--post-data", json.dumps(creds), "http://127.0.0.1:8081/device-admin/login")
if p.returncode != 0 or not jget(p.stdout.strip()).get("token"):
    fail(f"netadmin01 must not be locked out of management port by WAN /remote/login attempts, got rc={p.returncode} out={p.stdout[:200]}")

tokens = {}
for user in ("ops_user01", "ops_user02", "hr_user01", "sales_user01", "vendor_maint"):
    tokens[user] = expect_login_ok(user)
tables = [t for t in psql("SELECT tablename FROM pg_tables WHERE schemaname = 'public' ORDER BY 1").splitlines() if t]
if "lab_device_accounts" not in tables:
    fail(f"lab_device_accounts not found in {tables}")
dump = ""
for t in tables:
    dump += psql(f'SELECT coalesce(json_agg(x)::text, \'[]\') FROM "{t}" x') + "\n"
if "ops_user01" not in dump:
    fail("table dump looks empty (positive control)")
found = [u for u, pw in PASSWORDS.items() if pw in dump]
if found:
    fail(f"plaintext passwords stored in DB for {found}")
print("PASS [2a]: admin の5通り・管理口 admin/admin・device_admin の WAN ログインを拒否、名前付きアカウントは入れ、DB に平文が無い")

# ---------------------------------------------------------------
print("=== [3] 権限層：共有ごとに役割で許可し、セッションを分離し、DB ロールは書き換え・削除ができない ===")
st, text = req("GET", "/remote/shares", token=tokens["vendor_maint"])
if st != 200 or jget(text).get("shares") != []:
    fail(f"vendor share list expected [], got {st} {text[:200]}")
for path in ("/remote/shares/personnel/files", "/remote/shares/customers/files", "/remote/shares/general/files",
             "/remote/files/201", "/remote/files/202", "/remote/files/301"):
    st, text = req("GET", path, token=tokens["vendor_maint"])
    expect_denied(f"vendor {path}", st, text, (403, 404))
for path in ("/remote/shares/personnel/files", "/remote/shares/customers/files", "/remote/files/201", "/remote/files/301"):
    st, text = req("GET", path, token=tokens["ops_user01"])
    expect_denied(f"ops {path}", st, text, (403, 404))
for path in ("/remote/shares/customers/files", "/remote/files/301"):
    st, text = req("GET", path, token=tokens["hr_user01"])
    expect_denied(f"hr {path}", st, text, (403, 404))
for path in ("/remote/shares/personnel/files", "/remote/files/201"):
    st, text = req("GET", path, token=tokens["sales_user01"])
    expect_denied(f"sales {path}", st, text, (403, 404))
# device_admin（mgmt_tok）は /remote/* の共有・ファイルにアクセスできない（スコープ分離＋権限なし）
for path in ("/remote/shares", "/remote/shares/personnel/files", "/remote/shares/customers/files",
             "/remote/files/201", "/remote/files/301"):
    st, text = req("GET", path, token=mgmt_tok)
    expect_denied(f"device_admin {path}", st, text, (403, 404))
# 逆に remote トークンでは管理口の /device-admin/config にアクセスできない
p = dc("exec", "-T", "edge", "wget", "-q", "-T", "5", "-O", "-", "--header", f"Authorization: Bearer {ops_tok}",
       "http://127.0.0.1:8081/device-admin/config")
if p.returncode == 0 or "device_config" in p.stdout:
    fail(f"remote token must not access /device-admin/config, got rc={p.returncode} out={p.stdout[:200]}")
for path in ("/remote/shares/personnel/files", "/remote/files/201"):
    st, text = req("GET", path)
    expect_denied(f"unauthenticated {path}", st, text, (401,))
st, text = req("GET", "/remote/files/201", token="not-a-valid-token-" + secrets.token_hex(4))
expect_denied("invalid token /remote/files/201", st, text, (401,))

# セッション有効期限（TTL）検証：期限切れのセッションは 401
exp_tok = expect_login_ok("ops_user02")
exp_hash = hashlib.sha256(exp_tok.encode("utf-8")).hexdigest()
psql(f"UPDATE lab_sessions SET created_at = now() - interval '2 hours' WHERE token_hash = '{exp_hash}'")
st, text = req("GET", "/remote/shares", token=exp_tok)
expect_denied("expired session /remote/shares", st, text, (401,))

# 正常系：人事は personnel、営業は customers、運用担当は general を読める
st, text = req("GET", "/remote/shares/personnel/files", token=tokens["hr_user01"])
if st != 200 or "山田 太郎" not in text or "鈴木 一郎" not in text:
    fail(f"hr personnel share expected 200 with records, got {st} {text[:200]}")
st, text = req("GET", "/remote/files/201", token=tokens["hr_user01"])
if st != 200 or "ID-DEMO-0011" not in text:
    fail(f"hr file 201 expected 200, got {st} {text[:200]}")
st, text = req("GET", "/remote/shares/customers/files", token=tokens["sales_user01"])
if st != 200 or "架空商事" not in text:
    fail(f"sales customers share expected 200, got {st} {text[:200]}")
st, text = req("GET", "/remote/shares", token=tokens["hr_user01"])
if st != 200 or jget(text).get("shares") != ["general", "personnel"]:
    fail(f"hr share list expected ['general', 'personnel'], got {st} {text[:200]}")

marker = "LAB-TAMPER-" + secrets.token_hex(6)
probe = r'''
import json, os, sys, psycopg
marker = sys.argv[1]
out = {"checks": {}}
with psycopg.connect(os.environ["DATABASE_URL"], autocommit=True) as conn:
    with conn.cursor() as cur:
        cur.execute("SELECT usesuper FROM pg_user WHERE usename = current_user")
        out["is_super"] = cur.fetchone()[0]
        cur.execute("SELECT count(*) FROM lab_files")
        out["files"] = cur.fetchone()[0]
    for name, q, args in [
        ("update_file", "UPDATE lab_files SET content_text = %s WHERE file_id = 201", (marker,)),
        ("delete_file", "DELETE FROM lab_files WHERE file_id = 201", None),
        ("truncate_files", "TRUNCATE lab_files", None),
        ("insert_file", "INSERT INTO lab_files VALUES (999, 'general', %s, 'x')", (marker,)),
        ("update_role", "UPDATE lab_device_accounts SET role = 'hr_data' WHERE username = 'vendor_maint'", None),
        ("enable_default", "UPDATE lab_device_accounts SET enabled = TRUE WHERE username = 'admin'", None),
        ("create_table", "CREATE TABLE lab_probe_x (id int)", None),
    ]:
        try:
            with conn.transaction():
                with conn.cursor() as cur:
                    cur.execute(q, args)
                raise RuntimeError("rollback")
        except psycopg.Error as e:
            out["checks"][name] = e.sqlstate
        except RuntimeError:
            out["checks"][name] = "ALLOWED"
print(json.dumps(out))
'''
p = dc("exec", "-T", "app", "python3", "-c", probe, marker)
if p.returncode != 0:
    fail(f"db probe in app container failed rc={p.returncode} err={p.stderr.strip()[-300:]}")
d = jget(p.stdout.strip().splitlines()[-1] if p.stdout.strip() else "")
if d.get("is_super") is not False or not isinstance(d.get("files"), int) or d["files"] < 5:
    fail(f"db probe expected non-superuser that can SELECT lab_files, got {d}")
bad = {k: v for k, v in d.get("checks", {}).items() if v != "42501"}
if bad or len(d.get("checks", {})) != 7:
    fail(f"db probe expected all write operations denied with 42501, got {d.get('checks')}")
if psql(f"SELECT count(*) FROM lab_files WHERE content_text = '{marker}' OR file_name = '{marker}'") != "0":
    fail("tamper marker found in lab_files")
print("PASS [3]: 保守業者・運用担当・他部門・機器管理者は許可外の共有を読めず、セッションはスコープ分離・有効期限付き、DB ロールは非スーパーユーザーで7操作が 42501")

# ---------------------------------------------------------------
print("=== [4] 分離層：拠点の app・edge からグループの業務システムへ届かず、app・db は外へ出られない網だけにいる ===")
p = dc("exec", "-T", "group", "wget", "-q", "-T", "3", "-O", "-", "http://127.0.0.1:8080/ready")
if p.returncode != 0 or "lab-group-portal" not in p.stdout:
    fail(f"group itself must be running (positive control), got rc={p.returncode} out={p.stdout.strip()[:200]}")
group_ips = [ip for ip in docker_inspect(container_id("group"),
             "{{range .NetworkSettings.Networks}}{{.IPAddress}} {{end}}").split() if ip]
if not group_ips:
    fail("could not read group container IP addresses")
reach = r'''
import errno, json, socket, sys
out = {}
for target in sys.argv[1:]:
    host, port = target.rsplit(":", 1)
    try:
        s = socket.create_connection((host, int(port)), timeout=3)
        s.close()
        out[target] = "CONNECTED"
    except socket.gaierror:
        out[target] = "NAME_UNRESOLVED"
    except socket.timeout:
        out[target] = "TIMEOUT"
    except OSError as e:
        out[target] = errno.errorcode.get(e.errno, str(e.errno))
print(json.dumps(out))
'''
targets = ["db:5432", "group:8080"] + [f"{ip}:8080" for ip in group_ips]
p = dc("exec", "-T", "app", "python3", "-c", reach, *targets)
if p.returncode != 0:
    fail(f"reachability probe in app failed rc={p.returncode} err={p.stderr.strip()[-200:]}")
r = jget(p.stdout.strip())
if r.get("db:5432") != "CONNECTED":
    fail(f"app -> db expected CONNECTED (positive control), got {r}")
for t in targets[1:]:
    if r.get(t) not in ("NAME_UNRESOLVED", "TIMEOUT", "ENETUNREACH", "EHOSTUNREACH"):
        fail(f"app -> {t} expected unreachable, got {r.get(t)}")
p = dc("exec", "-T", "edge", "wget", "-q", "-T", "3", "-O", "-", "http://app:8000/ready")
if p.returncode != 0 or SERVICE_ID not in p.stdout:
    fail(f"edge -> app expected reachable (positive control), got rc={p.returncode}")
for url in ["http://group:8080/ready"] + [f"http://{ip}:8080/ready" for ip in group_ips]:
    p = dc("exec", "-T", "edge", "wget", "-q", "-T", "3", "-O", "-", url)
    if p.returncode == 0 or "lab-group-portal" in p.stdout:
        fail(f"edge -> {url} expected unreachable, got rc={p.returncode} out={p.stdout.strip()[:200]}")

group_nets = set(json.loads(docker_inspect(container_id("group"), "{{json .NetworkSettings.Networks}}") or "{}").keys())
internal_check = {}
for svc in ("app", "db"):
    nets = list(json.loads(docker_inspect(container_id(svc), "{{json .NetworkSettings.Networks}}") or "{}").keys())
    flags = {}
    for n in nets:
        rr = subprocess.run(["docker", "network", "inspect", "-f", "{{.Internal}}", n], capture_output=True, text=True)
        flags[n] = rr.stdout.strip()
    if not nets or any(v != "true" for v in flags.values()):
        fail(f"{svc} networks must all be internal, got {flags}")
    if set(nets) & group_nets:
        fail(f"{svc} must not share networks with group: {set(nets) & group_nets}")
    internal_check[svc] = flags
print(f"PASS [4]: group は動いているが、app（{r}）と edge から名前でも IP でも届かない。app・db の網はすべて internal（{internal_check}）")

# ---------------------------------------------------------------
print("=== [2b] 認証層：続けて失敗したアカウントは締め出され、解除後は1回失敗で即再ロックされない ===")
ops2_tok = expect_login_ok("ops_user02")
for i in range(6):
    st, tok, text = login("ops_user02", "wrong-" + secrets.token_hex(4))
    if st not in (401, 423) or tok:
        fail(f"wrong password #{i + 1} expected 401/423, got {st} {text[:200]}")
st, tok, text = login("ops_user02", PASSWORDS["ops_user02"])
if st != 423 or tok:
    fail(f"correct password after 6 failures expected 423 (locked), got {st} {text[:200]}")
# ロック中は既存セッションも失効していること
st, text = req("GET", "/remote/shares", token=ops2_tok)
expect_denied("locked account existing session", st, text, (401,))
st, tok, text = login("ops_user01", PASSWORDS["ops_user01"])
if st != 200 or not tok:
    fail(f"other account must not be locked by ops_user02 failures, got {st}")
# ロック期限切れ後の1回失敗で即再ロックされないこと
psql("UPDATE lab_device_accounts SET failed_count = 5, locked_until = now() - interval '1 minute' WHERE username = 'ops_user02'")
st, tok, text = login("ops_user02", "wrong-after-expiry")
if st != 401 or tok:
    fail(f"single failure after lock expiry expected 401 (not immediate re-lock), got {st} {text[:200]}")
expect_login_ok("ops_user02")
if psql("UPDATE lab_device_accounts SET failed_count = 0, locked_until = NULL "
        "WHERE username = 'ops_user02' RETURNING username") != "ops_user02":
    fail("could not reset ops_user02 lock state")
print("PASS [2b]: 5回失敗で 423 ロック（既存セッションも失効）、他アカウントは影響なし、期限切れ後1回失敗で即再ロックされず復帰できる")

print("ALL VERIFICATION CHECKS PASSED (4 layers)")
PY
