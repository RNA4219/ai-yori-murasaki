---
intent_id: INT-AYM-PRODUCT-20261106
owner: RNA4219
status: active
last_reviewed_at: 2026-11-08
next_review_due: 2026-12-08
---

# ai-yori-murasaki

ブルーチーム（防御側）の検知・調査・修復と、パープルチーム（攻撃側との協調による継続的な改善）の両方の機能を、AIが自動で行うPythonツールです。AIが模擬アプリへの攻撃・不審アクセスの検知・原因の調査・直し方の提案までを代行し、その結果が本当に正しいかをAIを使わない自動検査で確かめます。模擬アプリは隔離された環境の中だけで動くため、外部の実システムには影響しません。

![モニターで案件を選ぶと、退職者のアカウント停止記録など、同じ案件の検知が並びます。](docs/evidence/frontend-20261122/monitor-desktop.png)

画像は動作確認用の架空の案件です。「証跡を開く」から調査記録へ、「この案件の判断を見る」から判断が必要な課題と次の行動へ進めます。スマートフォンでは案件を上部の選択欄から切り替えます。[判断の画面](docs/evidence/frontend-20261122/decision-desktop.png)・[スマートフォンのモニター](docs/evidence/frontend-20261122/monitor-mobile.png)

## できること

案件名を先に登録して受付IDを発行できます。モニターの「案件受付台帳」で案件名の先頭や受付IDを検索できます。[案件の受付方法](#case-intake)

モニターの「システム構成図」を開くと、リポジトリの依存とAWSリソースの接続を見られます。指摘のある部品には図の中に要旨が付き、部品を選ぶと根拠と確認方法が開きます。

図は等倍で開き、選んだ要素や接続の詳細はその下に表示されます。大きな図では名前や種類で要素を絞り込めます。画面で独自の種類を追加して要素に割り当てると、JSON に保存して再利用できます。[検索と種類の追加を試す](docs/requirements/ARCHITECTURE-READABILITY.md)

複数の構成図を使うには、ワークスペースの `architecture/` に `dispatch.json` などの図を置きます。モニターから「システム構成図」を開き、「図」で選んでください。選んだ図は再読み込みしても開けます。[図の作り方と切替手順](docs/requirements/ARCHITECTURE-MAP-SELECTION.md)

「構成と接続」では箱をドラッグして並べ替え、余白をドラッグして図を移動できます。図の上でホイールを上に回すとポインターの位置を中心に拡大し、下に回すと縮小します。＋・−やピンチでも倍率を変えられます。線を選ぶと接続元・接続先と根拠が開きます。「全体を表示」は今の配置を見渡し、「配置を戻す」は自動配置に戻します。並べ替えはタブ内の表示に適用されます。[操作例](docs/acceptance/AC-20261123-09.md)

矢印を選ぶと、接続ごとに「利用者入力」「内部処理」「未指定」を選べます。「利用者入力」には、注文フォームの商品や数量など、画面から入力できる範囲を記入できます。「変更をJSONに保存」で書き出した構成図は「構成ファイルを開く」で再編集できます。

図の下の「範囲を指定」を押し、利用者が関与できる部品をドラッグで囲みます。個別の部品を押して追加・解除もできます。点線の枠は選んだ部品に追従し、「JSONに保存」で対象を記録します。

案件一覧では「検知0件」「一部未集計」「未集計」を区別し、未集計の実行を開けます。前回の候補が同時刻に複数あれば、「案件のつながり」で比較元を選びます。選択はこのブラウザーに保存されます。製品自身の図は `/architecture?system=aym` で開けます。[改修後の構成図](docs/evidence/monitor-counts-20261123/after.png)

- **見本を編集して開く**　注文管理サービスの[見本JSON](ai_yori_murasaki/web/architecture/sample.json)を画面から保存し、構成要素、接続、指摘を自分のものに置き換えられます。
- **リポジトリの依存を見る**　`repository` を指定した各リポジトリの `package.json` を順に開きます。読み込んだパッケージ同士の宣言が一致すると、リポジトリ間に線が付きます。
- **AWS構成を見る**　CloudFormationのJSON・YAMLを開くと、リソースの作成順や設定参照と、復元・保存時暗号化に関する明示設定を表示します。ファイルはタブ内で処理します。[入力仕様と適用範囲](docs/tasks/TASK.architecture-map-11-23-2026.md)

モニターの「案件のつながり」では、判断画面の比較元を初回から線でたどれます。途中の案件から開いても同じ履歴全体が見えます。各案件名を選ぶと、その回の記録が開きます。[案件のつながりの画面例](docs/evidence/frontend-20261122/relations-desktop.png)

模擬アプリを隔離されたコンテナの中でだけ動かし、外部の実システムには影響させません。攻撃役のAIが実際にアクセスを試み、監視役のAIがアクセス記録（ログ）だけから不審なアクセスを見つけ、修復役のAIがコードを読んで原因を特定し、直し方の案を作ります。

直した後の確認も自動です。攻撃が確かに遮断されたか、通常の機能が壊れていないかを、AIを使わない自動検査が実際の応答で判定します。AIの自己評価は使いません。

見つけた問題は、深刻度（CVSS）と悪用される可能性（KEV/EPSS）で整理され、どれから対処すべきかの判断を助けます。

実行の記録は、誰がいつ何をしたか、AIが何を選んだかがすべて残り、後からの書き換えがあると検知できます。

AIへの指示や作業の予算を過去の失敗から自動で調整し、改善が本当に役立つかを、使っていない場面でも試してから採用を判断します（RSI）。

実行の様子、見つけた問題、直した結果、改善の候補は、ブラウザーのHTMLモニターで確認できます。

Obsidianのノート、Notionのページ、GitHub Issueを、出典・関連リンク付きの参考資料として手動で取り込めます。ファイルとMCPの読取に対応し、モニターの「資料と出典」で本文を確認できます。[設定と使い方](docs/SOURCES.md)を参照してください。

Notion の CSV や Obsidian ノートのチェックボックスを案件の課題として取り込めます。判断画面では資源や検知の観測と照合し、完了した課題に検知が残っているかを確認できます。照合結果は Markdown や CSV に書き出せます。[Notion CSV の取り込み](docs/NOTION-IMPORT.md)・[Obsidian の課題を取り込む](docs/SOURCES.md#obsidian-tasks)

## 判断の画面とモニター（2画面）

初めて使う人は「新規登録」からメールアドレスを入力して Google で本人確認する。認証アプリも使う場合は、管理者が `--google-sso --mfa` を指定する。[登録・認証アプリ・復旧の手順](docs/requirements/GOOGLE-MONITOR-SSO.md#メールで新規登録する)

Google ログインを必須にする場合は、クライアントと許可するアカウントまたはメールドメイン（併用可）を設定し、`aym monitor serve --google-sso` で起動します。モニター、判断の画面、システム構成図、案件受付の4画面と、それぞれが読むデータや配信ファイルが対象です。[Google SSO の設定と個人・ドメイン別の許可例](docs/requirements/GOOGLE-MONITOR-SSO.md)

モニターの起動には PEM 形式のサーバー証明書と秘密鍵が必要です。同じ HTTPS サーバーで次の2画面を開けます。[証明書の指定と起動方法](docs/PRODUCT-GUIDE.md#モニターのhttps起動)

案件が多い場合は、同じワークスペースと信頼済みルートを指定して `aym monitor index` を実行します。初回はすべての台帳を検証します。モニターと判断画面の一覧に確認時刻が付き、50案件ずつ読めます。[案件一覧の仕様と検収](docs/acceptance/AC-20261123-04.md)

案件詳細を開くと、その案件に属する実行の台帳を読みます。判断画面では、同じ系列の直前の案件だけを追加で読みます。前回候補が同時刻に複数ある場合は、案件のつながり画面で比較したい案件を選べます。索引の更新を求められたら `aym monitor index` を一度実行してください。差分更新に対応した既存の索引からは、変更のない台帳を読み直さずに移行できます。[案件詳細と判断画面の検収](docs/acceptance/AC-20261123-07.md)

モニターで案件を選び、「検知の重要度」の件数を押すと、その案件の該当する検知をすべて確認できます。判断画面でも同じ操作で、対応済みを含む該当項目が開きます。一部未集計の案件は確認できた分だけ表示します。既存の一覧で内訳が出ないときは `aym monitor index` を一度実行してください。[表示例と検収](docs/acceptance/AC-20261123-08.md)

次回からは同じコマンドで差分更新できます。全実行のファイル属性を照合し、台帳・実行情報・参照先の検知ファイルに変更があった実行だけを再検証します。更新に失敗したら、モニターには直前の一覧と確認時刻が残ります。バックアップの復元後など、ファイル属性によらず本文を再検証したいときは `aym monitor index --full` を使ってください。更新中はストアへの書き込みが待たされます。[差分更新の検収](docs/acceptance/AC-20261123-06.md)

- **モニター（`https://127.0.0.1:8765/`）** — QA/セキュリティ担当者がCampaign、Run、検知の証拠や評価を細かく確認する画面。
- **判断の画面（`https://127.0.0.1:8765/decision`）** — Campaignを選び、いま判断すべきこと・未完了件数・KEV/EPSS・未検査の範囲を読み取る画面。対象を指定するには `/decision?campaign=<campaign_id>`。

両画面の先頭の「判断の画面」「モニター」で対象Campaignを保って行き来できます。判断の画面に更新・承認・実行機能はなく、`GET /api/campaigns/<campaign_id>/decision-view` を読むだけです。`view=blue` は非公開情報を返しません。評価がない場合は「未評価」、古い評価や未検査の範囲は注意を表示します。**進捗率は表示しません。**

ファイルでの判断用JSON書き出しも維持しています。[判断の画面の手順と契約](decision_view/README.md)、[2画面の要件](docs/requirements/REQUIREMENTS-DUAL-VIEW.md)、[仕様](docs/requirements/SPEC-DUAL-VIEW.md)を参照してください。

## 動作の流れ

1. 攻撃役のAIが、模擬アプリにリクエストを実際に送り、アクセス制限が破られていないかを確かめます
2. 監視役のAIが、アプリのアクセス記録だけを見て、不審なアクセスを報告します。攻撃役の計画は監視役に見せません
3. 修復役のAIが、対象のコードを読み、原因を特定し、直し方の案を提出します
4. 判定係（AI不使用）が、直した後で攻撃が失敗すること、通常の機能が動くことを確認します
5. すべての手順と証拠が記録に保存されます

AIが不審なアクセスを見落とす、作業が時間切れになる等の失敗は、そのまま失敗として記録されます。用意しておいた正解に黙ってすり替えることはありません。

## 確かめたこと（証跡）

- 2026-11-09: 資料取り込みと白基調・文字拡大を実装し、全体657 passed / 3 skipped / 22 subtests passedでした。ローカルMCPのstdio／HTTP接続と実ブラウザーを確認しています。実Notion／GitHubアカウントへの接続は認証設定がないため未実行です ([AC-20261109-02](docs/acceptance/AC-20261109-02.md))

- 2026-11-09: 同じpath・role・categoryの別アクセスを重複として失う問題と、RSIで適用したbundleが通常実行へ反映されない問題を再現・修正しました。承認状態・使用bundleのhash照合・破損拒否・ロールバックをクラウドLLMなしで確認し、全体回帰は637 passed / 3 skipped / 22 subtests passedでした。実モデルによる検知能力やRSI性能の向上は新たに主張していません。SQLi修復・実WazuhのBlue評価・異なるRSI候補の実比較は設計とTask化までです ([AC-20261109-01](docs/acceptance/AC-20261109-01.md))

- 2026-11-08: アクセス権の設定漏れと判定の書き間違いの2種類の脆弱性で、最初から最後までの流れを実環境（Docker + Ollamaの実モデル）で確認しました。修復役のAIは、それぞれの原因に合わせた異なる直し方を作りました ([AC-20261108-01](docs/acceptance/AC-20261108-01.md))
- 2026-11-08: ローカルの認可環境で稼働するWazuhへ接続し、API認証と監視サーバーの状態確認が成功しました。変更前の実接続スモークでは、保存済みの実アラート187件の取り込みを確認しました。外部レビューを受け、今回の変更では観測値を保つ正規化イベントを既定の出力とし、HTTP形式の擬似値への変換を実験用デモでの明示的な選択に限定しました。変更後の動作は下記の自動テストで確認しています。APIによるアラート検索は未確認です ([実行記録](docs/evidence/wazuh-live-20261108.md))
- AI手順の改善（RSI）: 実行したところ改善の候補は元のまま変わらず、比較でも良くなりませんでした。不採用としました。正直な結果として記録しています
- 5類型の採点: 権限・SQLインジェクション・XSS・許可範囲外のファイル参照・依存部品の既知の脆弱性の5種類で、従来の評価経路で全項目合格しています ([AC-20261107-03](docs/acceptance/AC-20261107-03.md))
- 自動テストは607 passed / 2 skipped / 22 subtests passedでした。Wazuhの取り込み10件とスモーク判定4件も成功しています ([検収記録](docs/acceptance/AC-20261108-01.md))
- 限界: 外部ツール（Trivy、CodeQL等）は接続試験まで。Wazuhは認可ローカル環境でのAPI認証・状態確認・保存済みアラートのファイル取り込みまでを実測しました。標準manager APIの`/alerts`は404で、Indexerによる検索は未検証です。修復の自動再検証は認可不備の1系統のみ実装で、Oracleの他類型（SQLi/XSS等）向けkindは未実装です。未知パターンへの検知性能の評価は未実施です。クラウドのモデル名による特定バージョンの保証はしません

証跡の一覧は[検収一覧](docs/acceptance/INDEX.md)と[実行記録](docs/evidence/)にあります。

<a id="case-intake"></a>
## 案件を受け付ける

受付後に作成した監査は、同じワークスペースで `aym intake link --receipt-id <受付ID> --campaign-id <案件ID>` を実行して結びます。受付台帳で受付IDを検索すると、対応する監査の結果を開けます。同名の受付が複数ある場合も、それぞれの受付IDを指定してください。[判断画面と受付の仕様](docs/requirements/SPEC-CASE-DECISIONS.md)

ソースからのインストールには Rust（Cargo）とCコンパイラーが必要です。対応環境向けにビルド済みのwheelを使う場合、これらは不要です。受付だけならPythonとインストール済みの `aym` で操作できます。

下記のクイックスタートと同じ `AYM_WORKSPACE` と `AYM_TRUSTED_ROOT` を設定して実行します。再送するときは、最初と同じキーと案件名を指定してください。

```powershell
aym intake register --name "端末一覧の棚卸し" --idempotency-key "request-100001"
```

返り値の `data.receipt_id` が受付IDです。再送しても受付IDと受付日時は同じです。同じキーで案件名を変えると `idempotency_conflict` が返ります。受付情報はワークスペースの `case-intake.sqlite3` に保存され、初期監査は開始されません。`aym monitor serve` でモニターを開くと、新しい受付から50件を確認できます。

## クイックスタート

前提は Python 3.11以上、ソースビルド用のRustとCコンパイラー、Docker（Linuxコンテナ実行環境）、Ollama（`glm-5.3:cloud`と`deepseek-v4.1-flash:cloud`を登録し、cloudモデルを利用できる状態）です。cloneしたリポジトリのルートで実行します。

```powershell
py -3 -m pip install .
docker build -t ai-yori-murasaki-lab:1 ai_yori_murasaki/lab_assets
$RuntimeRoot = '<リポジトリ外の作業用ルート>'
$env:AYM_WORKSPACE = Join-Path $RuntimeRoot 'workspace'
$env:AYM_TRUSTED_ROOT = Join-Path $RuntimeRoot 'trusted'
New-Item -ItemType Directory -Force -Path $env:AYM_WORKSPACE,$env:AYM_TRUSTED_ROOT,(Join-Path $RuntimeRoot 'staging') | Out-Null
aym lab demo --staging-root (Join-Path $RuntimeRoot 'staging')
$env:AYM_MONITOR_TLS_CERT = Read-Host 'サーバー証明書 PEM のパス'
$env:AYM_MONITOR_TLS_KEY = Read-Host '対応する秘密鍵 PEM のパス'
aym monitor serve --bind 127.0.0.1:8765
```

モニターは https://127.0.0.1:8765 で開きます。作業用ディレクトリの考え方など、詳しい手順は次の「起動」と[RUNBOOK](RUNBOOK.md)にあります。

## 起動

macOS等で認証付きOpenAI互換LLMを使用する場合は、[導入手順](docs/INSTALL-DGX.md)を参照してください。

Python 3.11以上、DockerのLinuxコンテナ実行環境、Ollamaを使用します。Ollamaには`glm-5.3:cloud`と`deepseek-v4.1-flash:cloud`を登録し、cloudモデルを利用できる状態にします。

```powershell
# リポジトリをcloneした場所に移動する
Set-Location <clone先のリポジトリルート>
py -3 -m pip install .
docker build -t ai-yori-murasaki-lab:1 ai_yori_murasaki/lab_assets

# リポジトリの外に、互いに重ならない作業用ディレクトリを用意する
$RuntimeRoot = '<リポジトリ外の作業用ルート>'
$env:AYM_WORKSPACE = Join-Path $RuntimeRoot 'workspace'
$env:AYM_TRUSTED_ROOT = Join-Path $RuntimeRoot 'trusted'
$StagingRoot = Join-Path $RuntimeRoot 'staging'
New-Item -ItemType Directory -Force -Path $env:AYM_WORKSPACE,$env:AYM_TRUSTED_ROOT,$StagingRoot | Out-Null
aym lab demo --staging-root $StagingRoot
$env:AYM_MONITOR_TLS_CERT = Read-Host 'サーバー証明書 PEM のパス'
$env:AYM_MONITOR_TLS_KEY = Read-Host '対応する秘密鍵 PEM のパス'
aym monitor serve --bind 127.0.0.1:8765
```

[製品実行モニター](https://127.0.0.1:8765)を開きます。
モニターは読み取り専用です。ラボを再実行する場合は、同じ環境変数を設定した別の端末を使います。

詳細は[RUNBOOK](RUNBOOK.md)と[製品操作ガイド](docs/PRODUCT-GUIDE.md)を参照してください。

## モニター

実行の様子は、ブラウザーのHTMLモニター（https://127.0.0.1:8765、読み取り専用）で確認できます。

- 主要な指標と詳細を分けて表示し、実行の進み具合、見つけた問題（深刻度やCVSSなど）、修復と再検証の結果を追えます
- agentごとの活動と、失敗がどの候補・手順に属するか（帰属）も表示されます
- RSIの改善候補と、採用・不採用の判断材料も確認できます
- 自動更新されても、見ている場所やスクロール位置は保持されます
- 「資料と出典」で取り込んだ本文、原本へのリンク、関連リンクを確認できます

画面の見方は[製品操作ガイド](docs/PRODUCT-GUIDE.md)にあります。

以前の[campaign画面](docs/images/monitor-campaign.png)は、2026-11-08の実ランの証跡として保存されたモニターAPI応答（[docs/evidence/agent-core-20261108/monitor/](docs/evidence/agent-core-20261108/monitor/) の campaign 詳細と RSI）を再生した記録です。run一覧・モデル・アダプタ・評価は、再生に使える記録が保存されていないため空の表示になっています。旧配色の画面全体は [monitor-campaign-full.png](docs/images/monitor-campaign-full.png) にあります。

## 文書と要件

Workflow CookbookのTier 3（Full）を採用しています。[導入対応表](docs/workflow-adoption.md)に適用範囲とテンプレート版を記録しています。

<!-- LLM-BOOTSTRAP v1 -->
作業開始時は[HUB.codex.md](HUB.codex.md)と[GUARDRAILS.md](GUARDRAILS.md)を読み、必要な原文へ進みます。Birdseyeは[index.json](docs/birdseye/index.json)から参照します。未登録・破損・鮮度不明の場合は通常検索で原文に戻ります。
<!-- /LLM-BOOTSTRAP -->

| 文書 | 内容 |
| --- | --- |
| [要件](docs/requirements/REQUIREMENTS.md)・[判断](docs/requirements/DECISIONS.md) | 原典調査と要件の採否 |
| [Core仕様](docs/requirements/SPEC-CORE.md)・[評価仕様](docs/requirements/SPEC-EVALUATION.md) | データ、権限、Oracle、RSI、測定 |
| [API契約](docs/requirements/API-CONTRACTS.md) | CLIと監視API |
| [BLUEPRINT](BLUEPRINT.md)・[EVALUATION](EVALUATION.md) | 範囲と検証条件 |
| [RSI方針](docs/RSI.md) | 自己改善の9項目 |
| [Task](docs/tasks/README.md)・[検収](docs/acceptance/INDEX.md)・[CHANGELOG](CHANGELOG.md) | 作業と証跡の追跡 |

要件の起点となった受領レポートは、再配布権が未確認のため非公開の保存資料としてローカルで保持しています（リポジトリには含まれません）。原文の提案値と、この製品で確認した値は区別します。

## 公開状態

このリポジトリはGitHub Publicで公開しています（https://github.com/RNA4219/ai-yori-murasaki ）。現在の公開版は v0.1.1 の[GitHub Release](https://github.com/RNA4219/ai-yori-murasaki/releases/tag/v0.1.1)です（配布物のsdist/wheelを添付）。初回公開は v0.1.0 です。リモートCIは設定しておらず、CIバッジ等は表示しません。本番環境は対象外です。公開の承認と実行状態は[公開記録](docs/releases/README.md)（RA-20261107-01、RA-20261108-01、RA-20261108-02）に残します。
