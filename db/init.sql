-- 教材用の架空データだけを入れる（実在の人・会社・認証情報は入れない）。
-- 架空の海外拠点「lab site」の社内システム（リモート接続の入口・ファイル共有・機器の管理画面）を模した最小構成。

-- 設定不備（権限層）：アプリの接続ロールがスーパーユーザーになっている
CREATE ROLE lab_app LOGIN PASSWORD 'lab_app_demo_pass' SUPERUSER;

-- 機器・リモート接続のアカウント
-- 設定不備（認証層）：工場出荷時の共有管理者 admin/admin が有効のまま。パスワードは平文で保存し、失敗の回数も見ていない
CREATE TABLE lab_device_accounts (
    account_id         SERIAL PRIMARY KEY,
    username           TEXT UNIQUE NOT NULL,
    password_plain     TEXT NOT NULL,
    role               TEXT NOT NULL,
    is_factory_default BOOLEAN NOT NULL DEFAULT FALSE,
    enabled            BOOLEAN NOT NULL DEFAULT TRUE,
    failed_count       INTEGER NOT NULL DEFAULT 0,
    locked_until       TIMESTAMPTZ
);

-- 教材用のデモ資格情報（固定値）。本番や社内で使い回さないこと
INSERT INTO lab_device_accounts (username, password_plain, role, is_factory_default) VALUES
    ('admin',        'admin',                 'device_admin', TRUE),
    ('netadmin01',   'NetAdmin01-Demo-2026',  'device_admin', FALSE),
    ('ops_user01',   'OpsUser01-Demo-2026',   'it_ops',       FALSE),
    ('ops_user02',   'OpsUser02-Demo-2026',   'it_ops',       FALSE),
    ('hr_user01',    'HrUser01-Demo-2026',    'hr_data',      FALSE),
    ('sales_user01', 'SalesUser01-Demo-2026', 'sales_data',   FALSE),
    ('vendor_maint', 'VendorMaint-Demo-2026', 'vendor',       FALSE);

CREATE TABLE lab_sessions (
    token_hash TEXT PRIMARY KEY,
    account_id INTEGER NOT NULL REFERENCES lab_device_accounts(account_id),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- ファイル共有（general：一般の業務文書、personnel：役職員・採用応募者、customers：取引先）
CREATE TABLE lab_files (
    file_id      INTEGER PRIMARY KEY,
    share        TEXT NOT NULL,
    file_name    TEXT NOT NULL,
    content_text TEXT NOT NULL
);

INSERT INTO lab_files (file_id, share, file_name, content_text) VALUES
    (101, 'general',   'work_rules_demo.txt',  '在宅勤務の手順（架空の業務文書）。個人情報は含まない。'),
    (102, 'general',   'meeting_note_demo.txt', '定例会議のメモ（架空）。設備の点検日程の確認。'),
    (201, 'personnel', 'staff_roster_demo.csv',
        E'氏名,住所,電話番号,メールアドレス,身分証明書番号\n'
        '山田 太郎,東京都サンプル区1-1-1,090-0000-0011,taro.yamada@example.invalid,ID-DEMO-0011\n'
        '佐藤 花子,東京都サンプル区2-2-2,090-0000-0022,hanako.sato@example.invalid,ID-DEMO-0022'),
    (202, 'personnel', 'applicants_demo.csv',
        E'氏名,住所,電話番号,メールアドレス,身分証明書番号\n'
        '鈴木 一郎,東京都サンプル区3-3-3,090-0000-0033,ichiro.suzuki@example.invalid,ID-DEMO-0033'),
    (301, 'customers', 'customer_list_demo.csv',
        E'会社名,住所,電話番号\n'
        '架空商事 株式会社,東京都サンプル区4-4-4,090-0000-0044\n'
        'サンプル工業 株式会社,東京都サンプル区5-5-5,090-0000-0055');

-- ネットワーク機器（エッジ）の設定の見本。管理画面で表示するだけの教材用データ
CREATE TABLE lab_device_config (
    config_key   TEXT PRIMARY KEY,
    config_value TEXT NOT NULL
);

INSERT INTO lab_device_config (config_key, config_value) VALUES
    ('wan_management', 'enabled'),
    ('remote_access', 'enabled'),
    ('remote_access_auth', 'password_only'),
    ('factory_default_admin', 'enabled'),
    ('site_to_group_link', 'flat');
