---
intent_id: INT-AYM-WORKFLOW-20261106
owner: RNA4219
status: active
last_reviewed_at: 2026-11-06
next_review_due: 2026-12-06
---

# Changelog

Keep a Changelog の区分で管理する。記録には既存最大番号 +1 の4桁通番を付け、Task / Acceptance を追跡の正本にする。

## [Unreleased]

### Changed

- 0065 — 2026-12-03。ログイン、新規登録、追加認証で製品名の横に表示する「紫」の印を、モニターと同じ濃紫地・白文字の30px角に揃えた。[Task 20261128-04](docs/tasks/TASK.monitor-login-screen-11-28-2026.md)・[表示の照合](docs/acceptance/AC-20261128-04.md#認証画面の製品アイコン)

- 0064 — 2026-12-03。案件索引の起動時に読み込むスキーマとWindowsで取得するファイル属性を絞り、全件再構築と差分更新の所要時間を短縮した。[Task 20261123-06](docs/tasks/TASK.incremental-monitor-11-23-2026.md)・[検収](docs/acceptance/AC-20261123-06.md#起動とファイル属性取得の短縮)

- 0063 — 2026-12-03。案件索引の構築で重複するパス検査と実行IDの並べ直しを省いた。1,000案件の全件再構築と差分更新を旧版と比較した。[Task 20261123-06](docs/tasks/TASK.incremental-monitor-11-23-2026.md)・[検収](docs/acceptance/AC-20261123-06.md#索引構築の所要時間)

- 0062 — 2026-12-03。案件一覧の索引作成と差分更新をRustへ移した。既存の索引を引き継ぎ、案件を追加・更新した後も運用者とBlueの件数・表示項目が一致することを確認した。[Task 20261123-06](docs/tasks/TASK.incremental-monitor-11-23-2026.md)・[検収](docs/acceptance/AC-20261123-06.md#rust移行後の案件一覧)

- 0061 — 2026-12-03。案件一覧のJSON整形をRustへ移した。運用者とBlueの表示項目と件数を、索引の有無を含めて照合した。[Task 20261123-04](docs/tasks/TASK.monitor-index-11-23-2026.md)・[検収](docs/acceptance/AC-20261123-04.md#案件一覧のjson整形)

- 0060 — 2026-12-03。モニターの案件一覧と詳細が使う索引読み取りをRustに移した。末尾に近いページは索引の末尾側から取得する。[Task 20261123-04](docs/tasks/TASK.monitor-index-11-23-2026.md)・[検収](docs/acceptance/AC-20261123-04.md)

- 0059 — 2026-12-03。モニターのメール登録と追加認証をRustに移した。既存の認証アプリ・復旧コードとSQLiteの保存形式を引き継ぐ。[Task 20261202-01](docs/tasks/TASK.monitor-registration-12-02-2026.md)・[検収](docs/acceptance/AC-20261202-01.md)

- 0058 — 2026-12-03。ローカルのテスト用アカウント選択画面で、5件のアカウントにはメールアドレスを表示し、「キャンセル」と「一時エラー」は専用の操作欄に分けた。[Task 20261202-01](docs/tasks/TASK.monitor-registration-12-02-2026.md)・[検収](docs/acceptance/AC-20261202-01.md)

- 0057 — 2026-12-02。モニターにメールアドレスから始める新規登録を追加した。管理者が追加認証を有効にすると、Google での本人確認後に認証アプリを登録できる。復旧コードは10個をまとめて保存できる。[Task 20261202-01](docs/tasks/TASK.monitor-registration-12-02-2026.md)・[検収](docs/acceptance/AC-20261202-01.md)

- 0056 — 2026-11-28。モニターの Google ログイン画面で、ログインできるアカウントの案内と操作ボタンを中央のカードにまとめた。キャンセルや許可対象外の場合も同じボタンからやり直せる。[Task 20261128-04](docs/tasks/TASK.monitor-login-screen-11-28-2026.md)・[検収](docs/acceptance/AC-20261128-04.md)

- 0055 — 2026-11-28。案件資料の取り込み、画面表示、書き出し、受付名の検索に現在の秘密設定を適用する。評価の出典や台帳の封印を照合できない場合は判定を保留する。技術検収12件に合格した。[Task 20261128-03](docs/tasks/TASK.followup-security-review-11-28-2026.md)・[検収結果](docs/acceptance/AC-20261128-03.md)

- 0054 — 2026-11-28。保存済みの資料や課題にも現在の秘密設定を適用し、過去の案件索引を通常更新すると Blue に表示する件数を再集計する。ローカルファイルの読み取りとモニターの接続にも制限を設けた。[Task 20261128-02](docs/tasks/TASK.offline-security-boundaries-11-28-2026.md)・[検収条件](docs/acceptance/AC-20261128-02.md)

- 0053 — 2026-11-28。Obsidian のチェックボックスを案件の課題に登録し、Notion CSV の課題と併せて判断画面や照合レポートで確認できるようにした。出典リンクと Blue の公開範囲を含む技術検収7件に合格した。[Task 20261128-01](docs/tasks/TASK.obsidian-issues-11-28-2026.md)・[検収](docs/acceptance/AC-20261128-01.md)・[PR #26](https://github.com/RNA4219/ai-yori-murasaki/pull/26)

- 0052 — 2026-11-27。モニターは証明書・秘密鍵を使い HTTPS で起動する。Google ログインの戻り先も HTTPS に変更し、認証用 Cookie に `Secure` を付与する。非 SSO のローカル確認では HTTP を明示的に選べる。再診断では Blue 表示からの資料・履歴取得、LLM 応答の受信上限、案件受付台帳の SQLite・PyO3 依存を修正した。Obsidian の設定フォルダーは大小文字を区別せず除外し、整合しない実行台帳のイベントは配信しない。Windows では台帳の初回登録が重なっても同じ受付を返す。技術検収13件に合格した。[Task 20261127-07](docs/tasks/TASK.monitor-https-11-27-2026.md)・[検収](docs/acceptance/AC-20261127-07.md)・[PR #25](https://github.com/RNA4219/ai-yori-murasaki/pull/25)

- 0051 — 2026-11-27。Wazuh 接続確認でサーバー証明書を検証し、チェックポイント発行時に台帳の所属案件を照合する。モニターで検証当時の台帳末尾と履歴の過去ページを確認できる。合成証明書と台帳を使った技術検収8件に合格した。[Task 20261127-06](docs/tasks/TASK.verification-evidence-11-27-2026.md)・[検収](docs/acceptance/AC-20261127-06.md)

- 0050 — 2026-11-27。モニターの Google ログインでメールドメインを指定できるようにした。個別の `sub` も併用すると、そのドメインの登録利用者だけがログインできる。合成アカウントでの技術検収8件に合格した。[Task 20261127-05](docs/tasks/TASK.google-sso-email-domains-11-27-2026.md)・[検収](docs/acceptance/AC-20261127-05.md)

- 0049 — 2026-11-27。ローカルモニターを `--google-sso` で起動すると、4画面とその配信データの閲覧に、登録済みの Google アカウントでのログインが必要になる。合成アカウントでの技術検収8件に合格した。[Task 20261127-04](docs/tasks/TASK.google-monitor-sso-11-27-2026.md)・[検収](docs/acceptance/AC-20261127-04.md)

- 0048 — 2026-11-27。構成図を等倍で開き、表示中の要素を検索して図の下の詳細を読めるようにした。図ごとに種類を定義し、割り当てを含む JSON を保存できる。幅375 px・1440 pxの表示と保存を含む技術検収7件に合格した。[Task 20261127-03](docs/tasks/TASK.architecture-readability-11-27-2026.md)・[検収](docs/acceptance/AC-20261127-03.md)

- 0047 — 2026-11-27。構成図画面でワークスペースの図を選び、同じ URL から開き直せるようにした。切替時の編集保護と Blue の公開範囲を含む T58 の技術検収7件に合格した。[Task 20261127-02](docs/tasks/TASK.architecture-switch-11-27-2026.md)・[検収](docs/acceptance/AC-20261127-02.md)

- 0046 — 2026-11-27。再検証の失敗、前回との差、観測の取込待ち、5類型の検証範囲を表示する。受付IDを既存の監査に結び、その結果を受付台帳から開ける。[Task 20261127-01](docs/tasks/TASK.case-decisions-11-27-2026.md)・[検収](docs/acceptance/AC-20261127-01.md)

- 0045 — 2026-11-26。課題ごとに検査を絞り、使用したルールと除外した資源の件数を確認できる。資源の種類と収集範囲を指定し、同じ ID の検知の混同や、対象外の資源を不在とする判定を防ぐ。T49〜T52 と旧形式の技術検収に合格した。[設定例](docs/NOTION-IMPORT.md)・[Task 20261126-02](docs/tasks/TASK.tracker-evidence-11-26-2026.md)・[検収結果](docs/acceptance/AC-20261126-02.md)

- 0044 — 2026-11-26。Notion の課題 CSV とローカルの資源・検知一覧を取り込み、判断画面や CLI で照合できるようにした。[操作例](docs/NOTION-IMPORT.md)・[Task 20261126-01](docs/tasks/TASK.offline-tracker-drift-11-26-2026.md)・[検収](docs/acceptance/AC-20261126-01.md)

- 0043 — 2026-11-24。構成図の通常保存でダウンロードを拒否されても、利用者が保存を確認するまで未保存の編集を保護する。[Task 20261124-01](docs/tasks/TASK.frontend-workspace-11-24-2026.md)・[技術検収](docs/acceptance/AC-20261124-01.md)

- 0042 — 2026-11-24。Blueの補助リンク、モニターの最終取得時刻と再取得失敗の表示、図を切り替えるときの未保存編集の保護を修正。敵対的検証13件を再実行した。[Task 20261124-01](docs/tasks/TASK.frontend-workspace-11-24-2026.md)・[技術検収](docs/acceptance/AC-20261124-01.md)

- 0041 — 2026-11-24。4画面の移動先を上部に統一し、モニターと判断画面の重要度色を構成図に合わせた。構成図の選択枠と詳細欄、案件台帳の行、受付検索の表示を整理した。[Task 20261124-01](docs/tasks/TASK.frontend-workspace-11-24-2026.md)・[技術検収](docs/acceptance/AC-20261124-01.md)

- 0040 — 2026-11-23。構成図でカードを動かすと背景の区画と見出しが消える不具合を修正した。[Task 20261123-09](docs/tasks/TASK.architecture-canvas-11-23-2026.md)・[技術検収](docs/acceptance/AC-20261123-09.md)

- 0039 — 2026-11-23。利用者の関与範囲を構成図の枠で示し、ドラッグや部品の選択で範囲を変更し、JSONに保存できる。[Task 20261123-09](docs/tasks/TASK.architecture-canvas-11-23-2026.md)・[技術検収](docs/acceptance/AC-20261123-09.md)

- 0038 — 2026-11-23。利用者入力の送信元カードに人型のコマと「利用者」のラベルを表示し、人から操作画面への向きを矢印で示す。[Task 20261123-09](docs/tasks/TASK.architecture-canvas-11-23-2026.md)・[技術検収](docs/acceptance/AC-20261123-09.md)

- 0037 — 2026-11-23。構成図の矢印から、利用者が画面で入力できる範囲を指定してJSONに保存できる。利用者入力・内部処理・未指定を線の見た目で区別する。[Task 20261123-09](docs/tasks/TASK.architecture-canvas-11-23-2026.md)・[技術検収](docs/acceptance/AC-20261123-09.md)

- 0036 — 2026-11-23。構成図の各カードに重大度別の指摘件数を表示する。Criticalは黒、Highは赤、Mediumは黄、Lowは緑とし、詳細欄の各指摘にも同じ配色を使う。[Task 20261123-09](docs/tasks/TASK.architecture-canvas-11-23-2026.md)・[技術検収](docs/acceptance/AC-20261123-09.md)

- 0035 — 2026-11-23。構成図の表示切替・倍率・配置操作を1行にまとめた。製品の図は「ai-yori-murasaki の構成図」と表示し、操作説明・検証報告・集計部品の説明文を外した。[Task 20261123-09](docs/tasks/TASK.architecture-canvas-11-23-2026.md)・[技術検収](docs/acceptance/AC-20261123-09.md)

- 0034 — 2026-11-23。「構成と接続」の図の上で、ホイールを回すだけでポインター位置を中心に拡大・縮小できる。[Task 20261123-09](docs/tasks/TASK.architecture-canvas-11-23-2026.md)・[技術検収](docs/acceptance/AC-20261123-09.md)

- 0033 — 2026-11-23。「構成と接続」で箱をドラッグし、拡大・移動しながら線の根拠を読める。タッチ操作、キーボード、重なる線の選択にも対応。[Task 20261123-09](docs/tasks/TASK.architecture-canvas-11-23-2026.md)・[技術検収](docs/acceptance/AC-20261123-09.md)

- 0032 — 2026-11-23。案件を選ぶと重要度ごとの検知件数が分かり、件数を押すと同じ案件の該当する検知を開ける。一部未集計では確認済み分を明示する。[Task 20261123-08](docs/tasks/TASK.case-severity-11-23-2026.md)・[技術検収](docs/acceptance/AC-20261123-08.md)

- 0031 — 2026-11-23。案件詳細は選んだ案件、判断画面はその案件と比較元だけの台帳を読む。同時刻に前回候補が複数ある場合は、選んだ候補を比較する。[Task 20261123-07](docs/tasks/TASK.indexed-case-detail-11-23-2026.md)・[技術検収](docs/acceptance/AC-20261123-07.md)

- 0030 — 2026-11-23。モニター索引の2回目以降の更新で、変化した実行の台帳だけを再検証する。確認時刻と一覧は一緒に公開し、`--full` で全件を再検証できる。[Task 20261123-06](docs/tasks/TASK.incremental-monitor-11-23-2026.md)・[技術検収](docs/acceptance/AC-20261123-06.md)
- 0028 — 2026-11-23。モニターの台帳イベント検証にRust製のスキーマ検証器を導入した。既存台帳から案件の索引を作成でき、モニターと判断画面の一覧を50件ずつ開ける。[Task 20261123-04](docs/tasks/TASK.monitor-index-11-23-2026.md)・[検収と計測値](docs/acceptance/AC-20261123-04.md)

- 0027 — 2026-11-23。索引設定、RSI方針、製品ガイドの要約を原文に合わせ、LLM接続の検収計画に管理項目と証跡への参照を補った。[Task 20261123-03](docs/tasks/TASK.document-consistency-11-23-2026.md)・[文書検査](docs/acceptance/AC-20261123-03.md)
- 0024 — 2026-11-22。モニターの入口で案件を選ぶと検知名と重大度を読めるようにした。「案件のつながり」では初回から各回を線で結び、分岐と選択中の案件を表示する。各回からその記録を開ける。判断画面には判断が必要な課題、次の行動、未検査の範囲を表示する。非公開となった記録の表示も修正した。[Task 20261122-01](docs/tasks/TASK.frontend-review-11-22-2026.md) / [AC-20261122-01](docs/acceptance/AC-20261122-01.md)

### Added

- 0029 — 2026-11-23。案件名と再送キーで受け付ける `aym intake register` を追加した。登録時にRustで受付索引を更新し、モニターから受付IDと案件名を検索できる。[Task 20261123-05](docs/tasks/TASK.case-intake-11-23-2026.md)・[技術検収](docs/acceptance/AC-20261123-05.md)
- 0026 — 2026-11-23。未集計と検知0件を区別し、同時刻の前回候補を選択式にした。案件一覧は各台帳を1回だけ読んで集計する。[Task 20261123-02](docs/tasks/TASK.monitor-counts-11-23-2026.md)・[技術検収](docs/acceptance/AC-20261123-02.md)
- 0025 — 2026-11-23。「システム構成図」でリポジトリ同士とAWSリソースの関係をたどり、指摘のある部品・根拠・対応を確認できる。架空の見本とローカル構成ファイルの読み込みに対応した。[Task 20261123-01](docs/tasks/TASK.architecture-map-11-23-2026.md)・[技術検収](docs/acceptance/AC-20261123-01.md)

- 0023 — 2026-11-16: 非技術者・意思決定者向けの読み取り専用「判断の画面」を `decision_view/` へ独立追加。Campaignのfindingと前回差分をJSON化し、優先度・期限・KEV/EPSS・状態をHTMLで表示。既存モニター、server API、CLIルーティングを変更しない。添付ZIPを元にURL・日付検証を補強。Python 13 passed、Node 13 passed（単体検証）。リポジトリ全体回帰・ブラウザー実測・実Campaign連携は未実行で技術検収保留。
  [Task 20261116-01](docs/tasks/TASK.decision-view-11-16-2026.md) / [AC-20261116-01](docs/acceptance/AC-20261116-01.md) / [使用方法](decision_view/README.md)。

- 0018 — 2026-11-09: Obsidianのノート、NotionとGitHub Issueの読取資料を手動CLIで取り込む機能を追加した。MCPは追加依存の公式SDK2.3.0を使い、許可した読取ツール、stdio／Streamable HTTP、環境変数参照の認証に対応する。資料の出典・関連リンク・CAS更新履歴を保存し、operator専用の「資料と出典」で表示する。モニターを白基調、本文18px・補助16px以上・見出し24pxに変更した。全体657 passed / 3 skipped / 22 subtests passed、最終HTML関連24 passed。実ブラウザーの1440px／390px幅とaxe-core違反0件を確認した。実サービス認証、OAuthログイン画面、自動同期、エージェントへの資料入力は含まない。
  [Task 20261109-05](docs/tasks/TASK.sources-light-ui-11-09-2026.md) / [AC-20261109-02](docs/acceptance/AC-20261109-02.md) / [使い方](docs/SOURCES.md) / [証跡](docs/evidence/sources-light-ui-20261109/README.md)。

### Fixed

- 0022 — 2026-11-12: RSIのpath-traversal-readでread-onlyコンテナ起動時に書き込んで落ちる問題を修正。4問のsurfaceに公開HTTP入口と正常応答例を記載し、失敗したRed/Blue/PurpleのLLM呼び出し数をRSI outcomeへ反映。回帰テストを追加したが、GitHub連携環境でpytest・Docker実行は未了のため検収保留。既存のRSI計測結果との同一条件比較はできず、新freezeでの再評価が必要。
  [Task 20261112-01](docs/tasks/TASK.rsi-scenarios-11-12-2026.md) / [AC-20261112-01](docs/acceptance/AC-20261112-01.md)。

- 0021 — 2026-11-11: Agentの`read_target_file`がファイル行数より広い範囲指定を拒否する問題を修正。要求幅ではなく実際の読取範囲を200行・32KiBに切り詰め、未読の続きは`next_start_line`で返す。空ファイルや境界値の回帰テストを追加。GitHub連携環境からのPython回帰実行は未実施のため検収保留。
  [Task 20261111-03](docs/tasks/TASK.read-target-range-11-11-2026.md) / [AC-20261111-03](docs/acceptance/AC-20261111-03.md)。

- 0020 — 2026-11-11: Red Runを偽造せず、明示的なCASログ入力からBlind Blue Runを作成できる入口を追加。入力のCAS参照をmanifest・Run・監査イベントへ固定し、クラッシュ再開でも維持する。通常BlueのRed封印条件とOracleの独立評価条件は維持。CLIに`--imported-logs-file`／`--imported-logs-ref`と`oracle evaluate --evaluated-run-id`を追加。macOS標準TMPDIRの`/var` symlinkに対応してpytestの一時ルートを実パス化し、Store本体の拒否条件は変更しない。回帰テストを追加したが、GitHub連携環境からのPython実行とmacOS実機確認は未実施のため検収保留。自動検知処理や実データの性能検証は含まない。
  [Task 20261111-02](docs/tasks/TASK.ops-imported-blue-11-11-2026.md) / [AC-20261111-02](docs/acceptance/AC-20261111-02.md)。

- 0019 — 2026-11-11: agent RSIでcandidateとbaselineのdigestが一致する場合、評価実行とholdoutアクセスを事前に拒否。モデル固定の自己申告ではなく、freezeで指定したOllama digestとtrain／validation／holdoutのモデル観測を照合する。DGX等のOpenAI互換接続や検証不能な別名は探索扱い。fixture回帰6件を追加したが、GitHub連携環境でのPythonテストと実LLM評価は未実施のため検収は保留。
  [Task 20261111-01](docs/tasks/TASK.agent-rsi-pin-11-11-2026.md) / [AC-20261111-01](docs/acceptance/AC-20261111-01.md)。



- 0017 — 2026-11-09: Blue findingの重複キーとIDにmethod／evidence_refを含め、別事象の証拠消失を修正した。OracleとKPIの照合規則、CAS検査、検知・見逃し・誤検知の単位を揃えた。製品agent RSIのtrusted activationを通常lab実行へ接続し、明示指定優先、承認・比較の照合、使用bundle証跡、破損拒否、rollbackを実装した。CLI状態機械と通常実行・復旧を偽LLM／偽Dockerで確認し、全体回帰は637 passed / 3 skipped / 22 subtests passed（124.39秒）。実モデルの性能改善や実候補の昇格は主張しない。P2の3課題は設計・Task化のみ。
  [Task 20261109-01](docs/tasks/TASK.quality-integration-11-09-2026.md) / [AC-20261109-01](docs/acceptance/AC-20261109-01.md) / [証跡](docs/evidence/quality-integration-20261109/README.md)。

## [0.1.1] - 2026-11-08

### Added

- 0016 — 2026-11-08: v0.1.1 リリース（ユーザーの実施指示による）。pyproject.toml と ai_yori_murasaki/__init__.py の版を 0.1.0 から 0.1.1 へ上げ、配布物（sdist/wheel）を再ビルドして GitHub Release v0.1.1 に添付した。v0.1.0 の配布物（2026-11-07 ビルド）以降の主な変更は、エージェント実行基盤・RSI・Wazuh 意味保持（0010–0012、[0.1.0] 節に記録）と README・モニター整備（0013–0015）。成果物の hash と検証結果は RA-20261108-02 と AC-20261108-03 に記録する。Birdseye は生成00027へ再生成し、鮮度検査（--require-reviewed）を通過した。
  [Task 20261108-03](docs/tasks/TASK.version-011-11-08-2026.md) / [AC-20261108-03](docs/acceptance/AC-20261108-03.md)。

- 0015 — 2026-11-08: モニターのスクリーンショットを README 冒頭へ配置した（ユーザーの指示による）。従来はモニター節の中だけにあった画像を、冒頭の製品説明の直後にも置き、モニター節の画像は重複を避けて出典説明のみに整理した。Birdseye は生成00026へ再生成した。
  [Task 20261108-02](docs/tasks/TASK.readme-release-11-08-2026.md) / [AC-20261108-02](docs/acceptance/AC-20261108-02.md)。

- 0014 — 2026-11-08: 製品モニターのスクリーンショットを README へ追加し、Birdseye を再生成した（Task 20261108-02 の追補）。実ラボの実行はこの作業環境に Docker と Ollama が無いため行わず、2026-11-08 の実ランの証跡として保存されたモニター API 応答（campaign 詳細・RSI、[docs/evidence/agent-core-20261108/monitor/](docs/evidence/agent-core-20261108/monitor/)）をローカルで再生し、製品モニター（ai_yori_murasaki/web/index.html）の実画面を撮影した。run 一覧・モデル・アダプタ・評価は再生に使える記録が無く空表示で、その旨を README のキャプションに明記した。撮影は Chrome（headless）で実施し、接続エラー表示のない画面であることを目視で確認した。Birdseye は導入元の Codemap で再生成し、変更・新規ファイルの要約確認と review 更新を行い、鮮度検査（--require-reviewed）を通過した。
  [Task 20261108-02](docs/tasks/TASK.readme-release-11-08-2026.md) / [AC-20261108-02](docs/acceptance/AC-20261108-02.md)。

## [0.1.0] - 2026-11-08

### Added

- 0013 — 2026-11-08: README整備とv0.1.0まわりの文書整合（ユーザーの実施指示による）。READMEにクイックスタート節とモニター節を追加し、「公開状態」にReleaseへの参照を追記した。CHANGELOGの[Unreleased]蓄積分（0001–0012）を[0.1.0] - 2026-11-08として確定し、空の[Unreleased]を新設した。タグv0.1.0とGitHub Releaseは初回公開時（2026-11-07、RA-20261107-01の実行、タグ対象commit 8f38777）に作成済みだったため新規作成はせず、Releaseノートの本文だけを整備した。経緯は公開記録RA-20261108-01と検収AC-20261108-02に残した。製品コード・テストは変更していない。モニターのスクリーンショットは実データ（state.json）がリポジトリに無いため付けていない。Birdseyeカプセルの再生成は生成基盤が本環境に無く未実施。
  [Task 20261108-02](docs/tasks/TASK.readme-release-11-08-2026.md) / [AC-20261108-02](docs/acceptance/AC-20261108-02.md)。

- 0012 — 2026-11-08: Wazuh取り込みの意味保持（外部レビュー対応）。`wazuh_ingest.ingest_alerts_file`の既定出力を、正規化イベント（`kind`/`stable_id`/`timestamp`/`rule_id`/`rule_level`/`agent_id`/`agent_name`/`data`）をそのまま残すJSONLへ変更した（R-008「正規化event」）。従来の5項目telemetry行（`rule_level>=3→200`、`agent_id→role`）は実測HTTPではない擬似観測値のため、`compat_rows=True`かつ`out_compat_jsonl`指定のオプトインへ格下げし、labデモのリプレイ専用と明記した。読み戻しは意味保持側`normalized_events_from_jsonl`（`kind=wazuh_alert`でない行、`method`/`path`/`status`/`role`を搬入する行を拒否）とlab互換側`rows_from_jsonl`（5フィールド外を拒否）へ分離し、相互に誤流用できないことをテストで固定した。スモークは既定で意味保持取り込みを行い、`--compat-rows --compat-out-jsonl`でのみ擬似行を出す。テストは実行済み（2026-11-08 10:42–10:44 JST、関連14 passed in 0.24s、全体607 passed / 2 skipped / 22 subtests in 79.79s、従来の604件に回帰なし）。実WazuhデータでのBlue検知性能の測定は今回の範囲外で未実施のまま。[docs/evidence/wazuh-live-20261108.md](docs/evidence/wazuh-live-20261108.md)
  [Task 20261108-01](docs/tasks/TASK.agent-core-11-08-2026.md) / [AC-20261108-01](docs/acceptance/AC-20261108-01.md)。Wazuh専用イベント型のBlue入力schema新設と未知パターン検知評価は含まない（別課題）。

- 0011 — 2026-11-08: P1/P2軽量拡張とWazuh実接続。BlueツールへSigma draft rule生成・Advisory検索（クエリ秘匿）を追加し、ATT&CKマッピングをfindingへ接続、シナリオを8本（権限3類型＋SQLi/XSS/Path Traversal/依存CVE＋benign）へ拡張した。エージェントRSIのExperience Memoryはtrain完了カードの検証を通る形状へ修正し trusted memory への追記を確認。Wazuh追補では`_request()`へリトライ処理を統一し、クエリの`limit`を検証する。`wazuh_ingest.py`はJSONLから5項目のsanitized telemetry行を生成し、全行不正なら例外とする。初回テストで見つかった空リスト判定を修正後、取り込み7件とスモーク判定4件が成功し、全体は604 passed / 2 skipped / 22 subtests passed（80.70秒）。認可ローカルラボのmanager 4.9.2で認証と状態取得が成功し、ローテーション済み実アラート187件の取り込みを確認した。標準manager APIの`/alerts`は404のためスモークでは`skipped`と記録し、Indexer検索は未検証。製品側は例外を返し、フォールバックは追加していない。[実行記録](docs/evidence/wazuh-live-20261108.md)
  [Task 20261108-01](docs/tasks/TASK.agent-core-11-08-2026.md) / [AC-20261108-01](docs/acceptance/AC-20261108-01.md)。Indexer側運用・本番接続・新規タグ・Release・配備は含まない。ユーザー承認済みのソース更新としてcommit・pushを行う。

- 0010 — 2026-11-08: エージェント実行基盤とエージェントRSIの中核機能を実装。`aym lab demo`の通常経路で、Redが観測からプローブを決定し、BlueがBlindでtelemetryのみから検知を報告し、Purpleが対象コードの原因特定から修正案を生成し、非LLM Oracleが攻撃不成立と正常系回帰を再検証する閉ループを実Docker・実モデルで確認した。policy bundle（プロンプト・権限・予算）を改善対象とするRSI（freeze/train/compare/ready/review/apply）を接続し、train 2campaign・比較4campaignの実行と不採用判断（gain 0、未pinモデルは探索扱い）を記録した。モニターにagent活動・帰属・RSI候補の表示を追加した。pytest 593件緑。
  [Task 20261108-01](docs/tasks/TASK.agent-core-11-08-2026.md) / [AC-20261108-01](docs/acceptance/AC-20261108-01.md)。5類型のうち4類型へのエージェント拡張、Experience Memoryのagent経路接続、promotion-ready・反映、Birdseye同期は含まない。

- 0005 — 2026-11-07: 3段階の要件・仕様レビューを経て、ローカルDockerラボ、証跡・独立Oracle、RSI、P2、HTMLモニター、MITのwheelを実装。GLMが画面設計とレビュー、DeepSeekが実装を担当。
  [Task 20261106-06](docs/tasks/TASK.product-completion-11-06-2026.md) / [AC-20261106-06](docs/acceptance/AC-20261106-06.md)。外部公開・本番変更は含まない。

- 0004 — 2026-11-06: 最適化済み security-audit をプロジェクトの `.agents/skills/` に配置し、診断の入口、運用条件、導入元とファイル hash を記録。
  [Task 20261106-05](docs/tasks/TASK.security-audit-skill-11-06-2026.md) / [AC-20261106-05](docs/acceptance/AC-20261106-05.md)。実製品への診断・外部サービス接続は未実施。

- 0001 — 2026-11-06: Workflow Cookbook Tier 3 の文書・作業追跡・Birdseye を導入。RUNBOOK に Imozuru と Yomiyasu の使用手順を追加。
  [Task 20261106-01](docs/tasks/TASK.workflow-adoption-11-06-2026.md) / [AC-20261106-01](docs/acceptance/AC-20261106-01.md)。製品の実装・実証・公開は含まない。

- 0002 — 2026-11-06: RSI の9項目を収録し、事前固定、旧版との比較、未見課題、任意の経験メモリ、採用と反映の分離を設計・運用・評価契約へ接続。
  [Task 20261106-02](docs/tasks/TASK.rsi-policy-11-06-2026.md) / [AC-20261106-02](docs/acceptance/AC-20261106-02.md)。RSI 機能の実装・性能実証は未実施。

### Changed

- 0009 — 2026-11-07: 5類型評価、分類と修復・再検証の接続、CVSS・業務影響、KEV/EPSS、HTML表示を実装。15runの正式採点で全splitが合格し評価identityを凍結、sdist/wheelビルドと秘密情報検査（186ファイル0件）を実施。未使用seed 20261115のholdout追補3run全pass、実ラボ画面の最終確認（実campaignでB-01〜B-04全pass）、配布物と現行コードの一致を確認（旧dist-outのREADME陳腐化を検出したため`dist-finished-20261107`へ再ビルドし、新配布物でコード/assets・収録文書/metadata比較とも不一致0件）し、AC-20261107-03の技術検収を合格、Task 20261107-03を完了した。実利用者試験は撤回維持、RSI候補の反映と公開承認は含まない。
  [Task 20261107-03](docs/tasks/TASK.product-clarity-11-07-2026.md) / [AC-20261107-03](docs/acceptance/AC-20261107-03.md)。

- 0008 — 2026-11-07: CVSS・業務影響、最低5類型、実利用者試験の追加をユーザーが承認。追加要件と評価仕様を作成し、GLMレビューを経てDeepSeek実装を開始。製品検収は未完了。
  [Task 20261107-03](docs/tasks/TASK.product-clarity-11-07-2026.md) / [AC-20261107-03](docs/acceptance/AC-20261107-03.md)。

- 0007 — 2026-11-07: 外部レビューを原文保存し、Sankaiで条件付き整理と追加提案の必要性評価を作成。製品完成の判定を撤回し、既存の個別試験証跡を保持した。追加提案は採否未決定。
  [Task 20261107-02](docs/tasks/TASK.review-intake-11-07-2026.md) / [AC-20261107-02](docs/acceptance/AC-20261107-02.md)。

- 0006 — 2026-11-07: LinearとVercelの画面を参考に、モニターの配置と配色を再設計。主要4指標と詳細を分け、自動更新時は表示・フォーカス・スクロールを保持する。GLMが設計とレビュー、DeepSeekが主要実装を担当。
  [Task 20261107-01](docs/tasks/TASK.monitor-redesign-11-07-2026.md) / [AC-20261107-01](docs/acceptance/AC-20261107-01.md)。

- 0003 — 2026-11-06: RSI 文書と記録から特定の参照元名を削除。名称を含む絶対パスを資料 ID・相対名へ変更し、9項目と資料 hash を保持。
  [Task 20261106-03](docs/tasks/TASK.rsi-naming-11-06-2026.md) / [AC-20261106-03](docs/acceptance/AC-20261106-03.md)。
