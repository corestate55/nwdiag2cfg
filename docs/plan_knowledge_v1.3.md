# ナレッジ v1.3 対応（nwdiag2cfg 0.3.0）

- 作成日: 2026-11-29
- 対象ナレッジ: `図からコンフィグ変換ナレッジ.md` v1.3（corestate55/nwdiag2cfg_samples）

## 1. ナレッジの変更点（v1.2.1 → v1.3）

| # | 変更 | ツールへの影響 |
|---|---|---|
| 1 | 6.6 に設計原則 G-4「集約 VLAN の trunk は範囲全体を通し、設定のシンプルさと管理の容易さを優先する」を追加 | 払い出し単位があっても trunk を絞らない |
| 2 | 5.4: 単位ごとの `<TBD>` は access ポートだけ。v1.2.1 までの「単位の機器へのリンクは TBD」は、プロジェクト既定値で「払い出し単位で絞る」を指定したときの扱い | 既定値ファイルに切り替えを追加 |
| 3 | 5.4: 払い出し単位の注記が無いことは指摘しない | INFO（V-05「払い出し単位（注記）が見つからない」）を削除 |
| 4 | 1.1 のプロジェクト既定値に「集約 VLAN の trunk」 | `aggregate_trunk` を追加し、「既定値を使った項目」に出す |
| 5 | 1.2 の出力フォルダ構成（`configs/` 配下に `.cfg`） | 変更なし（0.1.0 から `configs/` に出力している） |

## 2. 実装

| ファイル | 変更 |
|---|---|
| `project.py` | 既定値 `aggregate_trunk`（`full` / `unit`、既定 `full`）を追加 |
| `render.py` | `port_vlan_items`: trunk は範囲全体。`unit_token`（`<TBD:…@機器名>`）は access のときと `aggregate_trunk = "unit"` のときだけ使う。根拠のメモを access 用と unit 用に分けた |
| `build.py` | 払い出し単位が見つからないときの INFO を削除（単位の推定自体は access のプレースホルダと configs.md のセグメント台帳に使うので残す） |
| `report.py` | ナレッジの版表記を v1.3 に |
| `tests/test_samples.py` | フロア trunk が範囲全体、端末ポートが TBD、注記なしの指摘が出ない、`unit` 指定で従来の挙動、の4件を追加 |

## 3. 結果（書籍の図、物理・論理合成図_4C）

- フロアSW 向けの trunk（tk1-core01/02 Te0/7、os1-core01 Te0/5、os1-core02 Gi0/1）と、フロアSW の Po1・アップリンクが `9,300-399` になった。端末ポート・AP ポートは `<TBD:OFFICE_Fn_VLAN@…>` のまま。
- 指摘: ERROR 5 / WARN 37 / INFO 15 → INFO 14（APx_DEV の「払い出し単位が見つからない」が消えた）。
- 未確定値: 132 → 112 箇所。
- ChatGPT（ナレッジ v1.3）の出力とフロア trunk の allowed が一致した（`9,300-399`）。
