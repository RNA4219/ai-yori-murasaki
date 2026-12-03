---
task_id: 20261123-06
intent_id: INT-AYM-PRODUCT-20261106
owner: RNA4219
status: done
last_reviewed_at: 2026-12-03
next_review_due: 2026-12-23
---

# モニター索引の差分更新

既存の `aym monitor index` に変更検出を加える。旧索引は最初の更新で移行する。実行が移籍・削除されたときは旧所属も再集計する。読み取りは単一世代を参照し、更新完了前の失敗では確認時刻も一覧も維持する。

異なる10万案件のうち1件に検知を追加し、台帳本文を開いた回数と一覧の全行を確認する。全件再構築と同一の内容・順序が得られ、公開直前の失敗後も元の一覧を参照できることが受入条件。[評価条件](../evaluation-manifests/EV-20261123-06.json)・[技術検収](../acceptance/AC-20261123-06.md)

Rustへの移行では、現行版の索引を引き継ぎ、変更のあった実行とその所属案件だけを更新する。初回作成後と案件の追加・更新後に、運用者とBlueの一覧件数・表示項目を移行前と照合する。[評価条件](../evaluation-manifests/EV-20261203-monitor-build.json)・[検収結果](../acceptance/AC-20261123-06.md#rust移行後の案件一覧)

索引構築の処理時間を短縮する。1,000案件のうち1案件を更新し、CLIの起動から終了までを、旧Python版・修正前Rust版・修正版で同じ順序配分で比較する。[評価条件](../evaluation-manifests/EV-20261203-monitor-index-perf.json)・[検収結果](../acceptance/AC-20261123-06.md#索引構築の所要時間)

汎用のスキーマ検証器の読み込みとWindowsの階層検査にかかる時間を減らす。前回の修正版を同じ試行列で再測定し、全件再構築と差分更新の中央値を比較する。[評価条件](../evaluation-manifests/EV-20261203-monitor-index-perf2.json)・[技術検収](../acceptance/AC-20261123-06.md#起動とファイル属性取得の短縮)
