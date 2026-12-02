---
intent_id: INT-AYM-PRODUCT-20261106
owner: RNA4219
status: active
last_reviewed_at: 2026-11-28
next_review_due: 2026-12-28
---

# モニターを Google ログインで開く

## R-089　ログインを有効にする

`aym monitor serve --google-sso` で起動すると、モニター、判断の画面、システム構成図、案件受付の4画面と、同じサーバーのデータ API・配信ファイルにログインが必要になる。通常の `aym monitor serve` は引き続き Google の設定なしで使える。

SSO は自分の PC の `https://127.0.0.1` で利用する。ブラウザーで信頼できるサーバー証明書（IP SAN に `127.0.0.1` を含む）と対応する PEM 秘密鍵を用意する。同じホスト上の他のサービスも信頼できることが前提になる。ブラウザーの Cookie はポートだけでは分離されない。[証明書の指定方法](../PRODUCT-GUIDE.md#モニターのhttps起動)

### 1. クライアントと戻り先を登録する

1. モニター用の Python 環境に AYM の任意依存 `sso` を追加する。ソースから導入する場合は、リポジトリ直下で `python -m pip install ".[sso]"` を実行する。
2. Google Cloud の対象プロジェクトで認証対象のユーザーと同意画面を設定し、種類が「ウェブ アプリケーション」の OAuth クライアントを用意する。
3. 承認済みのリダイレクト URI に `https://127.0.0.1:8765/auth/google/callback` を登録する。以前の HTTP の戻り先を登録している場合は、Google Cloud でこの HTTPS URI に更新してから起動する。別のポートで使う場合は登録値と起動時の `--bind` のポートを合わせる。ホスト名、スキーム、末尾のスラッシュまで照合される。[Google の OpenID Connect 設定手順](https://developers.google.com/identity/openid-connect/openid-connect#settingup)・[リダイレクト URI の登録条件](https://developers.google.com/identity/protocols/oauth2/web-server#uri-validation)

### 2. 最初の利用者の識別子を確認する

利用者を個別に指定するときは、Google がアカウントごとに発行する `sub` を使う。メールアドレスを変更しても `sub` は変わらない。ドメイン単位で許可する場合は、この手順を省いて次の「利用者の許可範囲を選ぶ」へ進む。[Google の ID トークンの説明](https://developers.google.com/identity/openid-connect/openid-connect#obtainuserinfo)

管理している既存の Google ログインで署名・発行元・宛先を検証済みなら、そのアカウントの `sub` を使える。自分のアカウントを初めて登録する場合は、モニターの起動前に Google の OAuth 2.0 Playground でも確認できる。

1. Google 公式の Playground を開き、設定で OAuth endpoints を Google、Access type を Online にする。Playground の既定クライアントを使い、AYM 用のシークレットは手元に保管する。[Google OAuth 2.0 Playground](https://developers.google.com/oauthplayground/)
2. Step 1 のスコープ入力欄に `openid profile` を指定し、許可する本人のアカウントを選ぶ。Step 2 で認可コードをトークンに交換する。
3. Step 3 で `GET https://openidconnect.googleapis.com/v1/userinfo` を実行する。Google が返した JSON から `sub` の値だけを控える。認可コード・トークン・応答全文を設定や共有資料に貼り付ける必要はない。[Google の UserInfo 手順](https://developers.google.com/identity/openid-connect/openid-connect#obtaininguserprofileinformation)・[Google の公開エンドポイント一覧](https://accounts.google.com/.well-known/openid-configuration)

## R-090　利用者の許可範囲を選ぶ

モニターを起動する PowerShell で、次の3通りから1つを選んで実行する。

**個別のアカウントを許可する**　確認した `sub` をカンマで区切って入力する。メールに関する追加の同意は求められない。

```powershell
Remove-Item Env:AYM_GOOGLE_ALLOWED_EMAIL_DOMAINS -ErrorAction SilentlyContinue
$env:AYM_GOOGLE_ALLOWED_SUBJECTS = Read-Host '許可する Google sub（カンマ区切り）'
```

**ドメイン内の利用者を許可する**　次の例では `example.com` または `example.org` に所属すると確認できたアカウントでログインできる。個別アカウントのリストは環境変数ごと外す。

```powershell
Remove-Item Env:AYM_GOOGLE_ALLOWED_SUBJECTS -ErrorAction SilentlyContinue
$env:AYM_GOOGLE_ALLOWED_EMAIL_DOMAINS = 'example.com,example.org'
```

**ドメイン内の特定のアカウントだけを許可する**　両方の環境変数を設定する。許可された `sub` を持ち、かつ指定したドメインのいずれかに所属する利用者だけがログインできる。

```powershell
$env:AYM_GOOGLE_ALLOWED_SUBJECTS = Read-Host '許可する Google sub（カンマ区切り）'
$env:AYM_GOOGLE_ALLOWED_EMAIL_DOMAINS = 'example.com,example.org'
```

いずれのリストも未設定の場合、SSO は起動しない。使わない環境変数は削除する。空文字、末尾のカンマなどによる空項目、不正なドメインがあると、もう一方のリストを設定していてもエラーになる。

### ドメインの照合

ドメインは `example.com` のように、ドットで2つ以上の部分をつないだ ASCII の DNS 名で指定する。大文字と小文字は同一とし、名前全体が一致するものを許可する。`example.com` だけを指定した場合、`team.example.com` は対象外で、許可するにはその名前もリストに加える。ワイルドカード、先頭の `@`、末尾のドット、IP アドレスは指定できない。

Google Workspace では、Google が署名した ID トークンを検証したうえで、`email_verified` が真であり、メールアドレスのドメインと Google が示す所属ドメイン（`hd`）が同じ許可名に一致することを確かめる。ドメインの別名（エイリアス）は自動で同一視しない。たとえばメール側が `example.org`、`hd` が `example.com` なら、両方をリストに入れても通らない。Workspace に属さない外部メールの Google アカウントは、メール確認済みでもドメイン条件を満たさない。[Google による ID トークンの検証](https://developers.google.com/identity/gsi/web/guides/verify-google-id-token)

ドメインだけで `gmail.com` を許可すると、一般の Gmail 利用者全員が対象になる。個人用 Gmail を特定の人に限る場合は、その人の `sub` で絞る。Gmail でも `email_verified` が真であることを確認する。`hd` が付いている場合は `gmail.com` との一致も必要になる。

### 3. モニターを起動する

許可リストと通常のモニターの `AYM_WORKSPACE`、`AYM_TRUSTED_ROOT` を設定した PowerShell で、クライアントの情報を入力して起動する。[作業用ディレクトリの設定](../../README.md#起動)

```powershell
$env:AYM_MONITOR_TLS_CERT = Read-Host 'サーバー証明書 PEM のパス'
$env:AYM_MONITOR_TLS_KEY = Read-Host '対応する秘密鍵 PEM のパス'
$env:AYM_GOOGLE_CLIENT_ID = Read-Host 'Google クライアント ID'
$env:AYM_GOOGLE_CLIENT_SECRET = [System.Net.NetworkCredential]::new('', (Read-Host 'クライアント シークレット' -AsSecureString)).Password
aym monitor serve --bind 127.0.0.1:8765 --google-sso
```

ブラウザーで `https://127.0.0.1:8765/` を開いてログインする。たとえば `/decision?view=blue` から開いた場合、認証後は元の Blue 画面に戻り、その画面に適用される表示制限も維持される。許可リストを変更する場合はモニターを停止し、環境変数を更新してから起動し直す。

### メールで新規登録する

ログイン画面で「新規登録」を選び、使いたい Google アカウントのメールアドレスを入力する。「Google で新規登録」を押したら、入力したアドレスと同じアカウントを選ぶ。モニターは Google が確認したメールアドレスと、管理者が設定した利用者・ドメインの許可条件を照合する。拒否された場合は「別のメールアドレスで新規登録」から入力し直せる。

### 認証アプリを使う

管理者が追加認証を有効にするには、HTTPS と Google SSO を設定したうえで次の手順を実行する。

1. リポジトリで `python -m pip install -e '.[sso,mfa]'` を実行する。
2. モニターの作業領域と信頼領域の外に、サービス実行者だけが読み書きできるフォルダーを用意する。`AYM_MONITOR_MFA_DB` に、その中の SQLite ファイルの絶対パスを指定する。
3. 初回に Fernet 鍵を1個作成し、秘密管理先に保管する。起動時に同じ鍵を `AYM_MONITOR_MFA_KEY` に渡す。認証アプリの登録を引き継ぐには、この鍵とデータベースの両方が必要になる。
4. `aym monitor serve --bind 127.0.0.1:8765 --google-sso --mfa` で起動する。`--auth` も `--mfa` と同じ指定として使える。

利用者は初回の Google 認証後、認証アプリで QR コードを読み取るか、表示された設定キーを入力する。アプリの6桁のコードを入力して登録を完了し、表示された10個のリカバリーコードをテキストファイルで保存する。「保存して先へ進む」を選ぶと、最初に開いたモニターの画面に戻る。

次回は Google 認証の後に、アプリの6桁のコードを入力する。アプリを使えないときは「リカバリーコードで入力」から保存済みのコードを1個入力する。それぞれのリカバリーコードを使えるのは1回。入力を間違えた場合は、同じ画面でエラーの内容を確認して入力し直せる。

### ログアウトと再試行

最初の画面では、中央のカードにある「Google でログイン」を選ぶ。キーボードでは Tab キーでボタンに移り、Enter キーで開ける。ログインを完了できなかったときは、カードの見出しと案内で理由と次の操作を確認する。許可対象外なら許可された別のアカウントを選び、認証サービスを利用できないときは時間をおいて再試行する。

4画面の「ログアウト」を押すとモニターのセッションが終了する。ブラウザーの Google アカウントには引き続きログインしているため、再度入る際は選択したアカウントを確認する。Google の同意画面でキャンセルした場合や許可対象外のアカウントを選んだ場合は、モニターのログイン画面からやり直せる。

ログインを開始したブラウザーを確認する Cookie と、認証後のセッション Cookie は `Secure`、`HttpOnly`、`SameSite=Lax` 付きで発行する。ログインの開始からコールバックまでは5分以内に完了する。モニターのセッションはログインから最長1時間で、Google の ID トークンが先に失効する場合はその有効期限まで。サーバーを停止するとセッションは消える。

モニターが要求するスコープは、個別の `sub` のみなら `openid profile`、ドメインを指定した場合は `openid email`。認可コードの交換には PKCE（S256）を使う。開始したブラウザーとコールバックを `state` で照合し、ID トークンの署名、発行元、宛先、有効期限、ログイン要求に対応する `nonce` と設定した許可条件を確認してからセッションを発行する。[CLI・HTTP の契約](API-CONTRACTS.md#21-基本)

## T61〜T63　検証範囲

合成アカウントを用意し、CLI から起動したローカルモニターで4画面へのログイン、Blue の表示、ログアウトと期限切れ後の再認証を確認する。実際に Google 側で登録したクライアントと実アカウントでの同意は別の確認項目とする。[技術検収 T61](../acceptance/AC-20261127-04.md)

T62 では個別指定、ドメイン指定、両方の指定での許可と拒否を、署名済みの合成 ID トークンとモニターの画面から確認する。[ドメイン許可の技術検収 T62](../acceptance/AC-20261127-05.md)

T63 は HTTPS の起動条件、認証時の戻り先と Cookie、ログアウトや再認証を確認する。[HTTPS とセッションの技術検収 T63](../acceptance/AC-20261127-07.md)
