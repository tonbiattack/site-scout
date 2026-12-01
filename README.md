# site-scout

地域・業種・キーワードから Web サイトの候補を集め、まとめて診断して、改善余地を一覧で確認するためのローカルツールです。
有料 API・API キー・外部 AI は不要で、データは手元の SQLite にだけ保存されます。

- **キー不要**: 収集も診断も、無料で公開されている仕組みだけで動きます。
- **ローカルファースト**: サーバーは `127.0.0.1` で待ち受け、DB は 1 ファイルです。
- **根拠が見える**: スコアは「どの項目が何点で、なぜ減点されたか」まで画面とエクスポートに残します。
- **取得失敗と診断不合格を区別**: つながらなかったサイトは採点せず「取得失敗」として扱います。

## クイックスタート

```powershell
go build -o bin\site-scout.exe ./cmd/site-scout
.\bin\site-scout.exe serve -db data\site-scout.db
```

`http://127.0.0.1:8080/` を開きます。DB は初回起動時に自動で作られます。

### まず試す

1. 「インポート」で URL を貼り付けて登録する（1 行 1 件、または CSV）。
2. 「サイト」で対象を選び「選択したサイトを診断」。
3. 「診断」で進捗を確認し、サイト名から結果の詳細へ。
4. 「CSV」「JSON」「Markdown」で書き出す。

## 収集手段（スクレイピングに依存しません）

このツールは **HTML をスクレイピングして候補を増やすことはしません**。相手サイトのマークアップが変わると静かに壊れるためです。
候補は次の 4 つのどれかで用意します。

| 取得元 | 内容 | 必要なもの |
| --- | --- | --- |
| URL 直接入力 | 1 行 1 件で貼り付け | なし |
| CSV 取り込み | `url,name` 形式（ヘッダー無しは 1 列目を URL） | なし |
| OpenStreetMap | 地域 × 業種（またはキーワード）で施設を検索し、`website` タグを拾う | なし（Overpass API） |
| SearXNG | 自前の SearXNG の**JSON API** で検索 | インスタンス URL（`settings.yml` で `search.formats` に `json` を追加） |

診断時に、対象サイトのトップページを 1 回取得します。これは診断そのもの（HTTP ステータス・title・見出しの確認）であり、
リンク切れ確認ではページ内リンクを最大 `-max-links` 件まで HEAD/GET します。取得は次の制約の下で行います。

- ホストごとに 1 秒以上の間隔（`PerHostDelay`）、同時実行はリンク確認で 3 並列まで
- 1 リクエスト 10 秒でタイムアウト、本文は 2 MiB で打ち切り
- 429 / 502 / 503 / 504 は指数バックオフで最大 2 回再試行（`Retry-After` を尊重）
- 同一 URL の GET は 10 分キャッシュ（診断のやり直しでは明示的に無効化）

## スコアの算出根拠

診断項目はカテゴリに分かれ、それぞれに重みがあります。

| カテゴリ | 重み |
| --- | --- |
| 到達性（HTTP ステータス・HTTPS・応答時間） | 30 |
| コンテンツ（title・description・h1・viewport など） | 25 |
| セキュリティ（TLS・HSTS・CSP など） | 15 |
| アクセシビリティ（lang・alt・iframe title など） | 10 |
| リンク（リンク切れ） | 5 |
| パフォーマンス（Lighthouse がある場合のみ） | 15 |

1. 各項目は **合格 = 満点 / 要確認 = 半分 / 不合格 = 0 点**。
2. カテゴリスコア = `100 × (合格の重み + 0.5 × 要確認の重み) / (合格 + 要確認 + 不合格の重み)`。
3. 総合スコア = 実行されたカテゴリのスコアを、そのカテゴリの重みで平均した値。
4. **ツール未導入などで判定できなかった項目（skip）と取得エラー（error）は分母から除外**します。
5. **ページを取得できなかったサイトはスコアを出しません**（状態は「取得失敗」）。HTTP 404/500 が返った場合は取得自体は成功しているので、到達性の減点として扱います。

評価は A（90 以上）/ B（80 以上）/ C（70 以上）/ D（60 以上）/ F（60 未満）です。
この説明はレポート（Markdown・JSON）にも自動で埋め込まれます。

## 診断項目

- **到達性**: HTTP ステータス、HTTPS 配信、応答時間（TTFB）、リダイレクト、本文サイズ
- **セキュリティ**: 証明書の有効性と残日数、HSTS、CSP、X-Frame-Options、X-Content-Type-Options、Referrer-Policy、Server ヘッダ
- **コンテンツ**: title、meta description、h1、viewport、lang、robots、canonical、OGP、構造化データ、見出しの順序、本文量
- **アクセシビリティ**: lang、画像の alt、iframe の title、リンクテキスト、拡大禁止（user-scalable=no）
- **リンク**: ページ内リンクの応答（403/429 は「壊れている」と断定しません）
- **パフォーマンス**: Lighthouse の performance / seo / accessibility / best-practices（導入時のみ）

## 取得元ごとの規約と法的リスク

公開情報の収集には、相手の規約と法律の両方が関わります。**利用者の責任で**、次の点を確認してください。

- **OpenStreetMap**: データは ODbL です。Overpass API は共有資源なので、大量のリクエストや営利目的の一括取得は避けてください。
  診断結果に OSM 由来の名称を含める場合は ODbL の表示義務に注意してください（本ツールは `SourceRef` に出典 ID を残します）。
- **SearXNG**: 本体は AGPL です。公開インスタンスは運営者の規約・レート制限に従ってください。自前インスタンスの利用を推奨します。
- **診断対象のサイト**: 取得は 1 ページ + リンク確認に限っていますが、相手の `robots.txt` や利用規約を確認し、
  アクセス制限・認証の回避は行わないでください。本ツールに回避機能はありません。
- **個人情報**: 電話番号やメールアドレスなどは収集しません。取得するのは公開 URL とサイト名だけです。
- **営業目的の一斉送信**は対象外です。本ツールはメール送信機能を持ちません。

## SSRF 対策とローカル検証

診断対象の URL は利用者が指定しますが、リダイレクトや DNS でプライベート IP に誘導される可能性があります。
そのため、外向き通信はすべて `internal/safehttp` を通し、次の宛先を拒否します。

- ループバック（127.0.0.0/8, ::1）、プライベート（10/8, 172.16/12, 192.168/16, fc00::/7）、リンクローカル、マルチキャスト、0.0.0.0
- リダイレクトは 1 ホップごとに検証（最大 5 回）
- 名前解決した IP に直接接続するため、DNS リバインディングの影響を受けにくい設計

ローカルのフィクスチャや開発サーバーを診断したい場合だけ、`-allow-private` を付けてください。
**本番のサイトを診断するときは付けないでください。**

```powershell
.\bin\site-scout.exe serve -allow-private -db data\dev.db
```

## CLI

```powershell
site-scout serve     # Web UI を起動（既定）
site-scout collect   # 候補を集めて表示・保存
site-scout import    # CSV を登録
site-scout diagnose  # 一括診断（UI なし）
site-scout export    # CSV / JSON / Markdown 出力
site-scout version
```

共通フラグ: `-db`（既定 `site-scout.db`）、`-allow-private`、`-timeout`（既定 10s）、`-ua`。

```powershell
# 収集してそのまま登録
site-scout collect -provider osm -region 東京都渋谷区 -industry カフェ -limit 30 -save

# CSV を取り込み
site-scout import -file testdata\sites.csv

# 全部診断して表に出す
site-scout diagnose -all -workers 4

# Markdown レポート
site-scout export -format md -out report.md
```

`serve` の追加フラグ: `-addr`（既定 `127.0.0.1:8080`）、`-workers`（既定 4）、`-max-links`（既定 12）、
`-lighthouse`（`auto` / `on` / `off`、既定 `auto`）。

## エクスポート

- **CSV**: Excel で開けるよう UTF-8 BOM + CRLF。1 行 1 サイト、カテゴリ別スコアと要修正件数を含みます。
- **JSON**: スコアの算出根拠（`score_model`）と、サイトごとの findings（重み・根拠）を含みます。
- **Markdown**: 人が読むレポート。サマリ・サイト詳細・リンク切れ・スコアの算出根拠。

## Lighthouse（任意）

`lighthouse` が PATH にあれば、`-lighthouse auto`（既定）でパフォーマンスも採点します。
無い場合はスキップし、**スコアの分母に入れません**（ツール未導入で減点しないため）。
`npx` などによる自動ダウンロードは行いません。

## 開発

```powershell
go build ./...
go vet ./...
go test ./...
```

テストは `httptest` のフィクスチャだけで完結し、外部ネットワークへは接続しません。

```
cmd/site-scout/     CLI エントリ
internal/app/       依存の組み立て（store・HTTP・診断・収集・Web）
internal/collect/   候補の収集（manual / csv / osm / searxng）
internal/diagnose/  診断と採点
internal/export/    CSV / JSON / Markdown
internal/fetch/     HTML 取得と解析
internal/lighthouse/ Lighthouse の実行（任意）
internal/model/     ドメイン型
internal/normalize/ URL の正規化
internal/safehttp/  SSRF 対策・レート制限・再試行・キャッシュ付き HTTP
internal/store/     SQLite
internal/web/       HTTP ハンドラ・テンプレート・静的ファイル
testdata/           テスト用フィクスチャ
```

HTMX は `internal/web/static/htmx.min.js` に同梱しており、実行時に CDN へは接続しません。

## ライセンス

MIT。[LICENSE](LICENSE) を参照してください。
