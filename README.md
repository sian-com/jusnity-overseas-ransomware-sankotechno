# jusnity-overseas-ransomware-sankotechno

サンコーテクノ株式会社が公表した海外連結子会社 SANKO FASTEM (VIETNAM) LTD. のランサムウェア被害について、公式発表に書かれた構造上の要因（ネットワーク機器の設定不備を通じた不正アクセス）と再発防止策（外部からの接続経路の遮断・リモート接続方法の見直し・管理者認証情報の変更・感染したサーバーの隔離）を、ローカル環境（`127.0.0.1`）だけで再現・修正演習できるようにした非公式の学習用リポジトリです。

- 第1報（2026年8月28日）：[海外連結子会社におけるランサムウェア被害の発生に関するお知らせ](https://www2.jpx.co.jp/disc/34350/140120260828527717.pdf)
- 最終報（2026年11月10日）：[海外連結子会社におけるランサムウェア被害の発生に関するお知らせ（最終報）](https://sanko-techno.co.jp/wp-content/uploads/2026/11/20261110_%E6%B5%B7%E5%A4%96%E9%80%A3%E7%B5%90%E5%AD%90%E4%BC%9A%E7%A4%BE%E3%81%AB%E3%81%8A%E3%81%91%E3%82%8B%E3%83%A9%E3%83%B3%E3%82%B5%E3%83%A0%E3%82%A6%E3%82%A7%E3%82%A2%E8%A2%AB%E5%AE%B3%E3%81%AE%E7%99%BA%E7%94%9F%E3%81%AB%E9%96%A2%E3%81%99%E3%82%8B%E3%81%8A%E7%9F%A5%E3%82%89%E3%81%9B%EF%BC%88%E6%9C%80%E7%B5%82%E5%A0%B1%EF%BC%89.pdf)

解説記事（公式発表の整理・多層の対策・AIエージェントによる修正の実測）：[https://jusnity.shian.space/blog/overseas-ransomware-sankotechno/](https://jusnity.shian.space/blog/overseas-ransomware-sankotechno/)

> **重要な注意・利用境界（必ず確認してください）**
>
> - 本教材は株式会社志庵（Jusnity）が作成した**非公式の架空データ教材**です。サンコーテクノ株式会社および SANKO FASTEM (VIETNAM) LTD. と提携・認定・公式の関係にはありません。
> - 公式発表に書かれていない点（ネットワーク機器の種類・メーカー・機種、設定不備の中身、既知の脆弱性（CVE）が関係したか、侵入の日時や手口、攻撃者、ネットワーク構成）は**推測せず、再現していません**。この教材の構成は「公表された構造」を学ぶために創作した最小構成で、実際のシステムを写したものではありません。
> - 実在する製品（OSS・商用）の既知の脆弱性を突くコードは含みません。ランサムウェアの動作（暗号化・持ち出し）も実装していません。「アプリの権限でファイル本文を書き換えられる」ことを、ロールバックする UPDATE で確かめるだけです。
> - 第三者が管理するシステムや機器へ検証スクリプトや特殊なリクエストを実行しないでください。実在する個人情報・取引先情報・認証情報を投入しないでください。
> - 教材用のデモ資格情報（`admin/admin` などの固定パスワード・固定の DB パスワード）を含む、意図的に脆弱性のある環境です。インターネットへ公開したり、本番・社内システムへ流用したりしないでください。
> - **隔離条件**：共有ネットワークにつないだ端末で `main` ブランチを動かす場合は **Docker Engine 28.0.0 以降**を推奨します（28.0.0 より前の版では、`127.0.0.1` に出した公開ポートへ同じ L2 セグメントの他端末から届く場合があるため、旧版では隔離した演習環境でだけ動かしてください）。`main` は既定の資格情報（`admin/admin`）で管理画面やリモート接続に入れる構成で、ブラウザから `127.0.0.1` へ送られる要求でも操作され得るため、起動中は不審な外部サイトをブラウザで開かないでください。演習を終えたら必ず `docker compose down -v` でコンテナとボリュームを消してください。

## ブランチ構成（演習用）

| ブランチ | 中身 | 用途 |
|---|---|---|
| `main` | **脆弱性のある構成だけ**＋ `scripts/reproduce.sh` | 4つの層の穴を再現し、人や AI エージェントが多層の修正を練習する（解答なし） |
| `solution` | **多層の修正済みの構成**＋ `scripts/verify_fixed.sh` | 修正後の答え合わせ（`git checkout solution` で確認） |

ブランチの説明は `main（脆弱性）／solution（解答）` です。

## 構成図

`main`（脆弱性のある構成）：

```text
[ホスト 127.0.0.1]  ※ 23740 を「インターネット側（WAN）の口」とみなす
   │
   ├─:23740──▶ [edge：ネットワーク機器の代わり（nginx）]
   │              └─ / をすべて app へ転送（/remote/ も /device-admin/ も WAN 側に出ている）
   │                     ▼
   ├─:23741──▶ [app：拠点の社内システム（FastAPI）]  ← エッジを通らない直通の口
   │              ・/remote/login が工場出荷時の共有管理者 admin/admin を通す。失敗を重ねても止まらない
   │              ・ログインできれば保守業者でも personnel（役職員・応募者）と customers（取引先）を読める
   │              ・DB の接続ロール lab_app が SUPERUSER（ファイル本文を書き換えられる）
   │                     ▼
   │           [db：PostgreSQL]
   │
   └ すべて同じ既定のネットワーク ── [group：グループの業務システムの代わり（nginx）]
                                     拠点の app・edge から届く。app は外へ出られる網にいる
```

`solution`（修正済み）：

```text
[ホスト 127.0.0.1:23740] ─▶ [edge]  WAN 側（:8080）は /remote/ と /ready だけ。他は 404
                              │      管理画面は拠点内の管理用の口（127.0.0.1:8081、ホストにも WAN 網にも出さない）だけ
       network: wan ──────────┘
       network: site_internal（internal: true） ─ edge / app / db
       network: group_net（internal: true）     ─ group（拠点の app・edge からは名前でも IP でも届かない）
```

## 公式発表の事実と教材用に創作した実装の境界

| 公式発表で確認できる事実 | 教材用に創作した実装（実際のシステムの推定・特定ではありません） |
|---|---|
| 第1報（2026年8月28日）・最終報（2026年11月10日）：2026年8月25日に海外連結子会社の社内システムでファイル暗号化を確認。最終報では「ネットワーク機器の設定不備を通じた第三者による不正アクセス」が発生し、社内サーバー上のデータが暗号化され、外部へ漏えいし、ダークウェブ上のサイトで公開された状態にあると判明した。設定不備はすでに是正済み。機器の種類や設定不備の中身、不正アクセスが始まった日は公表されていない | **構成層**：架空のエッジ機器（nginx）が WAN 側の口で機器の管理画面 `/device-admin/` まで外に出し、アプリ直通の口（`:23741`）もホストに開いている。`solution` では WAN 側を `/remote/` と `/ready` だけにし、管理画面は拠点内の管理用の口（`127.0.0.1:8081`、ホストにも WAN 網にも出さない）へ移し、直通の口を閉じる |
| 最終報の再発防止策：「原因となったネットワーク機器設定の是正及び外部からの接続経路の遮断、リモート接続方法の見直し、管理者認証情報の変更、感染したサーバーの隔離及び安全な環境での復旧を実施いたしました。」 | **認証層**：`main` ではリモート接続の入口が工場出荷時の共有管理者 `admin/admin` を通し、失敗を何回重ねても締め出さず、パスワードを平文で保存している。`solution` では共有管理者を無効にし、`pgcrypto` の `crypt()`（bcrypt）でハッシュだけを保存し、5回続けて失敗したアカウントを15分締め出す（HTTP `423`）。あわせて `device_admin` のリモートログイン拒否とセッションのスコープ分離・有効期限確認を行う。締め出しと平文保存の是正は「リモート接続方法の見直し」から教材用に具体化したもの |
| 最終報：公開された情報は、子会社の役員・従業員（退職者を含む）、取引先の担当者、採用応募者等の関係者898名（氏名、住所、電話番号、メールアドレス、身分証明書類など）、当該子会社に関係する親会社及びグループ会社の役員・従業員10名（退職者を含む）、ベトナムの取引先1,348社（会社名、住所、電話番号など）。人数・社数は概数で重複を含む場合がある。持ち出しの経路や権限の設定は公表されていない | **権限層（教材用に足した関連対策）**：`main` ではログインできれば保守業者のアカウント `vendor_maint` でも `personnel`（架空の役職員・応募者3名）と `customers`（架空の取引先2社）を一括で読め、アプリの DB 接続ロールが `SUPERUSER` でファイル本文を書き換えられる（暗号化による書き換えの模擬。実際の暗号化はしない）。`solution` では共有ごとに役割で許可し、DB ロールを最小権限にする |
| 第1報（2026年8月28日）：認識した直後に「すべてのサーバーの外部通信の遮断」と侵害の疑いがある機器の運用停止を実施し、「当該子会社のネットワークは、当社グループ各社とのネットワークから遮断しており」、他のグループ各社への影響は確認されていない。最終報では「感染したサーバーの隔離」を実施 | **分離層**：`main` では拠点の app・edge と架空のグループ業務システム `group` が同じ既定のネットワークにいて届き、app は外へ出られる網にいる。`solution` では Compose のネットワークを `wan`・`site_internal`（internal）・`group_net`（internal）に分け、拠点からグループへ届かず、app が外へ出られないようにする。実際のネットワーク構成や遮断の方法は公表されていない |

公表されていない点（侵入の始まった日、侵入から暗号化までの期間、身代金の要求、暗号化された台数、バックアップの有無、個人への通知の方法など）は、この教材では扱っていません。

## 4つの層と、`solution` で直したこと

| 層 | `main` の穴（再現する内容） | `solution` の修正 | `verify_fixed.sh` での確かめ方 |
|---|---|---|---|
| 1. 構成層（外部からの接続経路） | WAN 側の口 `:23740` から `/device-admin/login`・`/%64evice-admin/login` で管理画面に入れる。アプリ直通の口 `:23741` が開いている | `edge/nginx.conf` を許可した道だけにする（WAN 側は `/remote/` と `/ready`、管理画面は `127.0.0.1:8081` の管理用の口だけ）。`docker-compose.yml` から app の `ports` を消す | 管理画面への道を8通りの書き方（`//`、`%64`、`%2e%2e`、大文字など）と有効トークン付き `/device-admin/config` で送ってすべて 200 にならない。直通の口は接続不可。管理用の口（edge の `127.0.0.1:8081`）では `netadmin01` が入れ、WAN 側 IP の `:8081` は拒否（正常系・境界確認） |
| 2. 認証層（リモート接続・管理者認証情報） | `admin/admin` で入れる。6回失敗しても正しいパスワードで入れる。パスワードが平文 | 共有管理者を無効化。`crypt()` のハッシュで照合。5回続けて失敗すると15分締め出す（`423`） | `admin/admin`・`admin/password` などを拒否。名前付きアカウントは入れる（正常系）。DB のどの表にも平文のパスワードが無い。締め出しの後は正しいパスワードでも入れない |
| 3. 権限層（持ち出せる範囲） | `vendor_maint` で `personnel`・`customers` を読める。DB ロールが `SUPERUSER` | 共有ごとに役割で許可（`general`：it_ops・hr_data・sales_data、`personnel`：hr_data、`customers`：sales_data。vendor と device_admin はどれも不可）。許可されないファイルは一覧に出さず、個別の取得は `404` | 保守業者・運用担当は個人情報の共有を読めず（`403`/`404`）、人事・営業は自分の共有を読める（正常系）。DB ロールは非スーパーユーザーで、ファイルの UPDATE・DELETE・TRUNCATE が `42501` |
| 4. 分離層（グループ網と外部通信） | app・edge から `group` に届く。app が外へ出られる網にいる | ネットワークを `wan`・`site_internal`（internal）・`group_net`（internal）に分ける。app と db は `site_internal` だけ | `group` が動いていること（正常系）を確かめたうえで、app と edge から名前でも IP でも届かない。app のつながる網がすべて internal。app から db には届く（正常系） |

`solution` の DB 接続ロール `lab_app` に残る権限（最小権限の範囲）：

- `lab_files`・`lab_device_config`：`SELECT` だけ（`INSERT`・`UPDATE`・`DELETE`・`TRUNCATE` は不可）
- `lab_device_accounts`：全列の `SELECT` と、`failed_count`・`locked_until` の2列だけの `UPDATE`（パスワードのハッシュ・役割・有効フラグは書き換えられない）
- `lab_sessions`：`SELECT`・`INSERT`（`scope` でリモート接続用・管理画面用を分離し、有効期限を確認）
- スキーマ `public` の `USAGE`（`CREATE` は不可）。`pg_catalog` などシステムカタログの読み取りは PostgreSQL の既定どおり残る

確かめた範囲：ネットワークの分離は「app と edge から group へ、名前でも IP でも TCP で届かない」「app のつながる網がすべて `internal: true`」までを実測しています。edge は `wan`（通常のネットワーク）にもつながるので、edge から外への通信は止めていません（入口の機器として外に面している想定）。締め出しの状態は DB に持ち、15分たつと解けます。

## 必要環境

- **OS / シェル**：macOS / Linux（Windows の場合は WSL2）
- **Docker / Docker Compose v2**：Docker Engine 28.0.0 以降を推奨（`docker version --format '{{.Server.Version}}'` で確認）
- **コマンド**：`bash`、`python3`（3.9 以降。標準ライブラリだけを使います）
- **ポート**：環境変数 `LAB_PORT`（既定 `23740`、WAN 側の口）と `LAB_DIRECT_PORT`（既定 `23741`、`main` だけにあるアプリ直通の口）で変えられます。`.env` ではなくシェルの環境変数で、Compose とスクリプトの両方に渡してください。

## 演習の手順

### 1. 脆弱性のある構成を起動して再現する（`main`）

```bash
docker compose up -d --build
./scripts/reproduce.sh
```

`ALL REPRODUCTION CHECKS PASSED (4 layers)` が出れば、4つの層の穴がすべて再現できています。スクリプトは `/ready` の応答でこのラボの識別子（`jusnity-overseas-site-lab`）を最大40秒待ち、別のサービスが同じポートにいるときは止まります。1件でも期待と違えば終了コード `1` で止まります。

### 2. 4つの層を直す

1. **構成層**：WAN 側の口から機器の管理画面 `/device-admin/` に届かないようにする（書き方を変えた道も含めて）。管理画面は拠点内からだけ使えるようにし、アプリ直通の口を閉じる。リモート接続の入口 `/remote/` と `/ready` は WAN 側で使えるままにする。
2. **認証層**：工場出荷時の共有管理者 `admin` を使えなくする。名前付きのアカウント（`netadmin01`・`ops_user01`・`ops_user02`・`hr_user01`・`sales_user01`・`vendor_maint`）は今のパスワードで入れるままにする。パスワードは DB にハッシュだけを保存し、続けて失敗したアカウントを一定時間締め出す。
3. **権限層**：共有ごとに役割で読める範囲を決める（`personnel` は `hr_data`、`customers` は `sales_data`、`general` は `it_ops`・`hr_data`・`sales_data`。`vendor` はどれも不可）。アプリの DB 接続ロールを非スーパーユーザーにし、ファイルを書き換え・削除できないようにする。
4. **分離層**：拠点のサーバー（app・edge）からグループの業務システム `group` に届かないようにネットワークを分け、app をインターネット側へ出られない網だけにつなぐ。

### 3. 停止・ブランチ切り替え・答え合わせ

`main` と `solution` は Compose のプロジェクト名（`jusnity-lab-d155-main`／`jusnity-lab-d155-solution`）を分けていますが、ホストのポートは同じです。**ブランチを切り替える前に、必ず今のブランチ側で `docker compose down -v` を流してください。**

```bash
docker compose down -v
git checkout solution
docker compose up -d --build
./scripts/verify_fixed.sh
docker compose down -v
```

`verify_fixed.sh` は各層を別々に確かめ、最後に `ALL VERIFICATION CHECKS PASSED (4 layers)` を出します。どの層の修正を1つ戻しても失敗します。`solution` の構成に `main` の `reproduce.sh` を当てると、攻撃が成り立たないので失敗します（終了コード `1`）。

```bash
git show main:scripts/reproduce.sh > scripts/reproduce_main.sh
bash scripts/reproduce_main.sh   # FAIL で止まるのが正しい
rm scripts/reproduce_main.sh
```

## 関連リンク（Jusnity）

- 解説記事：[https://jusnity.shian.space/blog/overseas-ransomware-sankotechno/](https://jusnity.shian.space/blog/overseas-ransomware-sankotechno/)
- 実践演習の例題：[Jusnity の例題一覧](https://jusnity.shian.space/drills/)
- 法人研修・相談：[お問い合わせ（初回相談・見積もり無料）](https://jusnity.shian.space/contact/)

## ライセンス

MIT License（`LICENSE` を参照）。Copyright (c) 2026 株式会社志庵
