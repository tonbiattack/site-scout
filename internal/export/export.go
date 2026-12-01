// Package export renders collected sites and their diagnosis results as CSV,
// JSON or Markdown. Every finding carries its weight and evidence so a reader
// can retrace why a score came out the way it did.
package export

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/tonbiattack/site-scout/internal/model"
	"github.com/tonbiattack/site-scout/internal/store"
)

// Format is an output format.
type Format string

// Supported formats.
const (
	FormatCSV      Format = "csv"
	FormatJSON     Format = "json"
	FormatMarkdown Format = "md"
)

// ParseFormat validates a user supplied format name.
func ParseFormat(s string) (Format, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "csv":
		return FormatCSV, nil
	case "json":
		return FormatJSON, nil
	case "md", "markdown":
		return FormatMarkdown, nil
	}
	return "", fmt.Errorf("未対応の形式です: %q（csv / json / md）", s)
}

// Extension returns the file extension for the format.
func Extension(f Format) string {
	if f == FormatMarkdown {
		return ".md"
	}
	return "." + string(f)
}

// ContentType returns the MIME type for the format.
func ContentType(f Format) string {
	switch f {
	case FormatJSON:
		return "application/json; charset=utf-8"
	case FormatMarkdown:
		return "text/markdown; charset=utf-8"
	default:
		return "text/csv; charset=utf-8"
	}
}

// Meta describes the report as a whole.
type Meta struct {
	GeneratedAt time.Time
	Version     string
	Filter      string
}

// Report is the input to Write.
type Report struct {
	Meta Meta
	Rows []store.ExportRow
}

// Write renders the report in the requested format.
func Write(w io.Writer, format Format, rep Report) error {
	if rep.Meta.GeneratedAt.IsZero() {
		rep.Meta.GeneratedAt = time.Now()
	}
	switch format {
	case FormatCSV:
		return writeCSV(w, rep)
	case FormatJSON:
		return writeJSON(w, rep)
	case FormatMarkdown:
		return writeMarkdown(w, rep)
	}
	return fmt.Errorf("未対応の形式です: %q", format)
}

// ---------------------------------------------------------------- CSV

var csvHeader = []string{
	"URL", "ホスト", "名称", "取得元", "状態", "スコア", "評価",
	"HTTP", "最終URL", "応答時間(ms)", "診断日時", "証明書期限",
	"到達性", "セキュリティ", "コンテンツ", "パフォーマンス", "アクセシビリティ", "リンク",
	"要修正", "要確認", "主な問題", "エラー",
}

func writeCSV(w io.Writer, rep Report) error {
	// A UTF-8 BOM keeps Excel (Japanese locale) from mojibaking the Japanese
	// headers; every other consumer ignores it.
	if _, err := io.WriteString(w, "\ufeff"); err != nil {
		return err
	}
	cw := csv.NewWriter(w)
	cw.UseCRLF = true // Excel で開いたときに改行が崩れないようにする
	if err := cw.Write(csvHeader); err != nil {
		return err
	}
	for _, row := range rep.Rows {
		s := row.Site
		r := row.Run
		rec := make([]string, len(csvHeader))
		rec[0] = s.URL
		rec[1] = s.Host
		rec[2] = s.Name
		rec[3] = s.Source
		rec[5] = "-"
		if r == nil {
			rec[4] = "未診断"
			if err := cw.Write(rec); err != nil {
				return err
			}
			continue
		}
		rec[4] = r.Status.Label()
		rec[5] = scoreText(r.Score)
		rec[6] = r.Grade
		rec[7] = strconv.Itoa(r.HTTPStatus)
		rec[8] = r.FinalURL
		rec[9] = strconv.FormatInt(r.ElapsedMS, 10)
		rec[10] = r.StartedAt.Local().Format("2006-01-02 15:04")
		rec[11] = certText(r.TLSExpiresAt)
		for i, cat := range model.CategoryOrder {
			rec[12+i] = categoryScore(r.Findings, cat)
		}
		fails, warns := 0, 0
		for _, f := range r.Findings {
			switch f.Status {
			case model.FindingFail:
				fails++
			case model.FindingWarn:
				warns++
			}
		}
		rec[18] = strconv.Itoa(fails)
		rec[19] = strconv.Itoa(warns)
		rec[20] = topIssues(r.Findings, 5)
		rec[21] = r.Error
		if err := cw.Write(rec); err != nil {
			return err
		}
	}
	cw.Flush()
	return cw.Error()
}

func scoreText(s *int) string {
	if s == nil {
		return "-"
	}
	return strconv.Itoa(*s)
}

func certText(t *time.Time) string {
	if t == nil {
		return ""
	}
	return t.Local().Format("2006-01-02")
}

// categoryScore returns "82" or "" when the category did not run.
func categoryScore(findings []model.Finding, cat model.Category) string {
	for _, f := range findings {
		if f.Category == cat {
			v, _ := categoryScores(findings)
			if s, ok := v[cat]; ok {
				return strconv.Itoa(round(s))
			}
			return ""
		}
	}
	return ""
}

func categoryScores(findings []model.Finding) (map[model.Category]float64, map[model.Category]int) {
	got := map[model.Category]float64{}
	total := map[model.Category]int{}
	for _, f := range findings {
		if f.Weight <= 0 {
			continue
		}
		if f.Status != model.FindingPass && f.Status != model.FindingWarn && f.Status != model.FindingFail {
			continue
		}
		total[f.Category] += f.Weight
		switch f.Status {
		case model.FindingPass:
			got[f.Category] += float64(f.Weight)
		case model.FindingWarn:
			got[f.Category] += float64(f.Weight) / 2
		}
	}
	out := map[model.Category]float64{}
	for cat, t := range total {
		out[cat] = 100 * got[cat] / float64(t)
	}
	return out, total
}

// topIssues lists the highest severity failing findings as one line.
func topIssues(findings []model.Finding, n int) string {
	var fail []model.Finding
	for _, f := range findings {
		if f.Status == model.FindingFail || f.Status == model.FindingWarn {
			fail = append(fail, f)
		}
	}
	sort.SliceStable(fail, func(i, j int) bool {
		if fail[i].Status != fail[j].Status {
			return fail[i].Status == model.FindingFail
		}
		if fail[i].Severity != fail[j].Severity {
			return model.SeverityRank(fail[i].Severity) < model.SeverityRank(fail[j].Severity)
		}
		return fail[i].Weight > fail[j].Weight
	})
	var parts []string
	for i, f := range fail {
		if i >= n {
			break
		}
		parts = append(parts, f.Title)
	}
	return strings.Join(parts, "; ")
}

// ---------------------------------------------------------------- JSON

type jsonReport struct {
	Tool        jsonTool        `json:"tool"`
	GeneratedAt string          `json:"generated_at"`
	Filter      string          `json:"filter,omitempty"`
	ScoreModel  jsonScoreModel  `json:"score_model"`
	Sites       []jsonSite      `json:"sites"`
}

type jsonTool struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

type jsonScoreModel struct {
	Categories []jsonCategory `json:"categories"`
	Notes      string         `json:"notes"`
}

type jsonCategory struct {
	Code   string `json:"code"`
	Label  string `json:"label"`
	Weight int    `json:"weight"`
}

type jsonSite struct {
	URL         string         `json:"url"`
	Host        string         `json:"host"`
	Name        string         `json:"name,omitempty"`
	Source      string         `json:"source"`
	SourceRef   string         `json:"source_ref,omitempty"`
	CollectedAt string         `json:"collected_at,omitempty"`
	FirstSeenAt string         `json:"first_seen_at,omitempty"`
	Run         *jsonRun       `json:"run"`
}

type jsonRun struct {
	ID            int64            `json:"id"`
	StartedAt     string           `json:"started_at"`
	FinishedAt    string           `json:"finished_at,omitempty"`
	Status        string           `json:"status"`
	StatusLabel   string           `json:"status_label"`
	Score         *int             `json:"score"`
	Grade         string           `json:"grade,omitempty"`
	HTTPStatus    int              `json:"http_status,omitempty"`
	FinalURL      string           `json:"final_url,omitempty"`
	ElapsedMS     int64            `json:"elapsed_ms"`
	TLSExpiresAt  string           `json:"tls_expires_at,omitempty"`
	Mode          string           `json:"mode,omitempty"`
	Error         string           `json:"error,omitempty"`
	CategoryScore []jsonCatScore   `json:"category_scores"`
	Findings      []jsonFinding    `json:"findings"`
	Links         []jsonLinkCheck  `json:"links,omitempty"`
}

type jsonCatScore struct {
	Code  string  `json:"code"`
	Label string  `json:"label"`
	Score float64 `json:"score"`
}

type jsonFinding struct {
	Category string `json:"category"`
	Code     string `json:"code"`
	Title    string `json:"title"`
	Status   string `json:"status"`
	Severity string `json:"severity"`
	Weight   int    `json:"weight"`
	Message  string `json:"message"`
	Evidence string `json:"evidence,omitempty"`
}

type jsonLinkCheck struct {
	URL    string `json:"url"`
	Status int    `json:"status"`
	OK     bool   `json:"ok"`
	Note   string `json:"note,omitempty"`
}

func writeJSON(w io.Writer, rep Report) error {
	out := jsonReport{
		Tool:        jsonTool{Name: "site-scout", Version: rep.Meta.Version},
		GeneratedAt: rep.Meta.GeneratedAt.UTC().Format(time.RFC3339),
		Filter:      rep.Meta.Filter,
		ScoreModel:  jsonScoreModel{Notes: ScoreModelNotes},
	}
	for _, c := range model.CategoryOrder {
		out.ScoreModel.Categories = append(out.ScoreModel.Categories, jsonCategory{
			Code: string(c), Label: model.CategoryLabel[c], Weight: model.CategoryWeight[c],
		})
	}
	for _, row := range rep.Rows {
		js := jsonSite{
			URL:       row.Site.URL,
			Host:      row.Site.Host,
			Name:      row.Site.Name,
			Source:    row.Site.Source,
			SourceRef: row.Site.SourceRef,
		}
		if !row.Site.CollectedAt.IsZero() {
			js.CollectedAt = row.Site.CollectedAt.UTC().Format(time.RFC3339)
		}
		if !row.Site.FirstSeenAt.IsZero() {
			js.FirstSeenAt = row.Site.FirstSeenAt.UTC().Format(time.RFC3339)
		}
		if r := row.Run; r != nil {
			jr := &jsonRun{
				ID:          r.ID,
				StartedAt:   r.StartedAt.UTC().Format(time.RFC3339),
				Status:      string(r.Status),
				StatusLabel: r.Status.Label(),
				Score:       r.Score,
				Grade:       r.Grade,
				HTTPStatus:  r.HTTPStatus,
				FinalURL:    r.FinalURL,
				ElapsedMS:   r.ElapsedMS,
				Mode:        r.Mode,
				Error:       r.Error,
			}
			if !r.FinishedAt.IsZero() {
				jr.FinishedAt = r.FinishedAt.UTC().Format(time.RFC3339)
			}
			if r.TLSExpiresAt != nil {
				jr.TLSExpiresAt = r.TLSExpiresAt.UTC().Format(time.RFC3339)
			}
			cats, total := categoryScores(r.Findings)
			for _, c := range model.CategoryOrder {
				if _, ok := total[c]; ok {
					jr.CategoryScore = append(jr.CategoryScore, jsonCatScore{
						Code: string(c), Label: model.CategoryLabel[c], Score: roundFloat(cats[c]),
					})
				}
			}
			for _, f := range r.Findings {
				jr.Findings = append(jr.Findings, jsonFinding{
					Category: string(f.Category), Code: f.Code, Title: f.Title,
					Status: string(f.Status), Severity: string(f.Severity), Weight: f.Weight,
					Message: f.Message, Evidence: f.Evidence,
				})
			}
			for _, l := range r.Links {
				jr.Links = append(jr.Links, jsonLinkCheck{URL: l.URL, Status: l.Status, OK: l.OK, Note: l.Note})
			}
			js.Run = jr
		}
		out.Sites = append(out.Sites, js)
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	return enc.Encode(out)
}

// ---------------------------------------------------------------- Markdown

// ScoreModelNotes explains how the score is computed; it is embedded in the
// JSON and Markdown exports so a report is self-describing.
const ScoreModelNotes = "スコアはカテゴリごとに「合格=満点・要確認=半分・不合格=0点」を重みの合計で割って算出します。ツール未導入などで判定できなかった項目（skip）と取得エラー（error）は分母から除外します。総合スコアは、実行されたカテゴリのスコアをカテゴリ重みで平均した値です。取得自体に失敗したサイトはスコアを算出せず「取得失敗」として区別します。"

func writeMarkdown(w io.Writer, rep Report) error {
	var b strings.Builder
	fmt.Fprintf(&b, "# site-scout レポート\n\n")
	fmt.Fprintf(&b, "- 生成: %s\n", rep.Meta.GeneratedAt.Local().Format("2006-01-02 15:04"))
	fmt.Fprintf(&b, "- 対象: %d サイト\n", len(rep.Rows))
	if rep.Meta.Filter != "" {
		fmt.Fprintf(&b, "- 抽出条件: %s\n", rep.Meta.Filter)
	}
	if rep.Meta.Version != "" {
		fmt.Fprintf(&b, "- バージョン: %s\n", rep.Meta.Version)
	}
	b.WriteString("\n## サマリ\n\n")
	b.WriteString("| # | サイト | スコア | 評価 | 状態 | HTTP | 応答(ms) | 不合格 | 要確認 |\n")
	b.WriteString("| --- | --- | --- | --- | --- | --- | --- | --- | --- |\n")
	for i, row := range rep.Rows {
		name := row.Site.Name
		if name == "" {
			name = row.Site.Host
		}
		score, grade, status, http, elapsed := "-", "-", "未診断", "-", "-"
		var fails, warns int
		if r := row.Run; r != nil {
			score = scoreText(r.Score)
			grade = dash(r.Grade)
			status = r.Status.Label()
			if r.HTTPStatus > 0 {
				http = strconv.Itoa(r.HTTPStatus)
			}
			if r.ElapsedMS > 0 {
				elapsed = strconv.FormatInt(r.ElapsedMS, 10)
			}
			for _, f := range r.Findings {
				switch f.Status {
				case model.FindingFail:
					fails++
				case model.FindingWarn:
					warns++
				}
			}
		}
		fmt.Fprintf(&b, "| %d | [%s](%s) | %s | %s | %s | %s | %s | %d | %d |\n",
			i+1, mdCell(name), row.Site.URL, score, grade, status, http, elapsed, fails, warns)
	}
	b.WriteString("\n## 詳細\n")
	for i, row := range rep.Rows {
		s := row.Site
		fmt.Fprintf(&b, "\n### %d. %s\n\n", i+1, mdCell(dash(s.Name)))
		fmt.Fprintf(&b, "- URL: <%s>\n", s.URL)
		fmt.Fprintf(&b, "- 取得元: %s", dash(s.Source))
		if s.SourceRef != "" {
			fmt.Fprintf(&b, "（%s）", s.SourceRef)
		}
		b.WriteString("\n")
		if !s.CollectedAt.IsZero() {
			fmt.Fprintf(&b, "- 収集日時: %s\n", s.CollectedAt.Local().Format("2006-01-02 15:04"))
		}
		r := row.Run
		if r == nil {
			b.WriteString("- 診断: 未実施\n")
			continue
		}
		fmt.Fprintf(&b, "- 診断日時: %s\n", r.StartedAt.Local().Format("2006-01-02 15:04"))
		fmt.Fprintf(&b, "- 状態: %s\n", r.Status.Label())
		if r.Score != nil {
			fmt.Fprintf(&b, "- スコア: **%d**（評価 %s）\n", *r.Score, dash(r.Grade))
		} else {
			b.WriteString("- スコア: 算出なし（取得に失敗したため診断していません）\n")
		}
		if r.Error != "" {
			fmt.Fprintf(&b, "- エラー: %s\n", mdCell(r.Error))
		}
		if r.HTTPStatus > 0 {
			fmt.Fprintf(&b, "- HTTP: %d / 応答 %d ms", r.HTTPStatus, r.ElapsedMS)
			if r.FinalURL != "" && r.FinalURL != s.URL {
				fmt.Fprintf(&b, " / 最終URL %s", r.FinalURL)
			}
			b.WriteString("\n")
			if r.TLSExpiresAt != nil {
				fmt.Fprintf(&b, "- 証明書期限: %s\n", r.TLSExpiresAt.Local().Format("2006-01-02"))
			}
		}
		if cats, total := categoryScores(r.Findings); len(total) > 0 {
			b.WriteString("- カテゴリ別: ")
			var parts []string
			for _, c := range model.CategoryOrder {
				if _, ok := total[c]; ok {
					parts = append(parts, fmt.Sprintf("%s %d", model.CategoryLabel[c], round(cats[c])))
				}
			}
			b.WriteString(strings.Join(parts, " / "))
			b.WriteString("\n")
		}
		if len(r.Findings) > 0 {
			b.WriteString("\n| カテゴリ | 項目 | 状態 | 重要度 | 重み | 根拠 |\n")
			b.WriteString("| --- | --- | --- | --- | --- | --- |\n")
			for _, f := range r.Findings {
				fmt.Fprintf(&b, "| %s | %s | %s | %s | %d | %s |\n",
					model.CategoryLabel[f.Category], mdCell(f.Title), f.Status.Label(),
					string(f.Severity), f.Weight, mdCell(f.Evidence))
			}
		}
		if len(r.Links) > 0 {
			b.WriteString("\nリンク切れ確認:\n\n")
			for _, l := range r.Links {
				mark := "OK"
				if !l.OK {
					mark = "NG"
				}
				fmt.Fprintf(&b, "- %s %s（%d）%s\n", mark, l.URL, l.Status, mdCell(l.Note))
			}
		}
	}
	b.WriteString("\n---\n\n")
	fmt.Fprintf(&b, "## スコアの算出根拠\n\n%s\n\n", ScoreModelNotes)
	b.WriteString("カテゴリの重み: ")
	var ws []string
	for _, c := range model.CategoryOrder {
		ws = append(ws, fmt.Sprintf("%s %d", model.CategoryLabel[c], model.CategoryWeight[c]))
	}
	b.WriteString(strings.Join(ws, " / "))
	b.WriteString("\n\n---\n\n")
	b.WriteString("収集元のデータは各提供元の規約に従います。OpenStreetMap 由来のデータは © OpenStreetMap contributors（ODbL）です。\n")
	_, err := io.WriteString(w, b.String())
	return err
}

func dash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

// mdCell keeps a value inside a single Markdown table cell.
func mdCell(s string) string {
	s = strings.ReplaceAll(s, "|", "\\|")
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.TrimSpace(s)
	if len([]rune(s)) > 160 {
		r := []rune(s)
		s = string(r[:160]) + "…"
	}
	if s == "" {
		return "-"
	}
	return s
}

func round(f float64) int {
	if f < 0 {
		return 0
	}
	return int(f + 0.5)
}

func roundFloat(f float64) float64 {
	return float64(int(f*10+0.5)) / 10
}
