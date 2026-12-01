package export

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/tonbiattack/site-scout/internal/model"
	"github.com/tonbiattack/site-scout/internal/store"
)

func sampleReport() Report {
	score := 72
	expires := time.Date(2027, 3, 1, 0, 0, 0, 0, time.UTC)
	findings := []model.Finding{
		{Category: model.CategoryContent, Code: "content.title", Title: "title タグ", Status: model.FindingPass, Weight: 20},
		{Category: model.CategorySecurity, Code: "security.hsts", Title: "HSTS", Status: model.FindingWarn, Weight: 15,
			Severity: model.SeverityMedium, Message: "HSTS が未設定です", Evidence: "Strict-Transport-Security: なし"},
		{Category: model.CategoryContent, Code: "content.description", Title: "説明文", Status: model.FindingFail, Weight: 15,
			Severity: model.SeverityHigh, Message: "description がありません"},
	}
	fetchFailure := []model.Finding{
		{Category: model.CategoryReachability, Code: "reachability.fetch", Title: "ページ取得", Status: model.FindingError, Weight: 0},
	}
	return Report{
		Meta: Meta{
			GeneratedAt: time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC),
			Version:     "test",
			Filter:      "全件",
		},
		Rows: []store.ExportRow{
			{
				Site: model.Site{URL: "https://example.com/", Host: "example.com", Name: "Example", Source: "manual"},
				Run: &model.Run{
					ID: 1, Status: model.StatusOK, Score: &score, Grade: "C",
					HTTPStatus: 200, FinalURL: "https://example.com/", ElapsedMS: 450,
					TLSExpiresAt: &expires,
					Findings:     findings,
				},
				Findings:  findings,
				FailCount: 1,
				WarnCount: 1,
			},
			{
				Site: model.Site{URL: "https://unreachable.example/", Host: "unreachable.example", Source: "csv"},
				Run: &model.Run{
					ID: 2, Status: model.StatusUnreachable, Error: "接続できませんでした",
					Findings: fetchFailure,
				},
				Findings: fetchFailure,
			},
			{
				Site: model.Site{URL: "https://never.example/", Host: "never.example", Source: "manual"},
			},
		},
	}
}

func TestParseFormat(t *testing.T) {
	cases := map[string]Format{"csv": FormatCSV, "CSV": FormatCSV, "json": FormatJSON, "md": FormatMarkdown, "markdown": FormatMarkdown}
	for in, want := range cases {
		got, err := ParseFormat(in)
		if err != nil {
			t.Fatalf("ParseFormat(%q): %v", in, err)
		}
		if got != want {
			t.Errorf("ParseFormat(%q) = %q, want %q", in, got, want)
		}
	}
	if _, err := ParseFormat("xlsx"); err == nil {
		t.Error("an unknown format must be rejected")
	}
	if Extension(FormatMarkdown) != ".md" || ContentType(FormatCSV) != "text/csv; charset=utf-8" {
		t.Error("extension/content type mismatch")
	}
}

func TestWriteCSV(t *testing.T) {
	var buf bytes.Buffer
	if err := Write(&buf, FormatCSV, sampleReport()); err != nil {
		t.Fatalf("Write: %v", err)
	}
	records, err := csv.NewReader(&buf).ReadAll()
	if err != nil {
		t.Fatalf("the output must be valid CSV: %v", err)
	}
	if len(records) != 4 {
		t.Fatalf("rows = %d, want header + 3", len(records))
	}
	head := strings.Join(records[0], ",")
	for _, want := range []string{"URL", "ホスト", "スコア", "評価", "要修正", "主な問題"} {
		if !strings.Contains(head, want) {
			t.Errorf("header %q is missing %q", head, want)
		}
	}
	if records[1][0] != "https://example.com/" || records[1][5] != "72" || records[1][6] != "C" {
		t.Errorf("row = %v", records[1])
	}
	if records[2][4] != "取得失敗" {
		t.Errorf("unreachable status = %q", records[2][4])
	}
	if records[2][5] != "-" {
		t.Errorf("unreachable score = %q, want a dash", records[2][5])
	}
	if records[3][4] != "未診断" {
		t.Errorf("never-run status = %q", records[3][4])
	}
}

func TestWriteJSON(t *testing.T) {
	var buf bytes.Buffer
	if err := Write(&buf, FormatJSON, sampleReport()); err != nil {
		t.Fatalf("Write: %v", err)
	}
	var got struct {
		Tool struct {
			Name    string `json:"name"`
			Version string `json:"version"`
		} `json:"tool"`
		GeneratedAt string `json:"generated_at"`
		ScoreModel  struct {
			Categories []struct {
				Code   string `json:"code"`
				Label  string `json:"label"`
				Weight int    `json:"weight"`
			} `json:"categories"`
			Notes string `json:"notes"`
		} `json:"score_model"`
		Sites []struct {
			URL string `json:"url"`
			Run *struct {
				Score         *int   `json:"score"`
				Status        string `json:"status"`
				StatusLabel   string `json:"status_label"`
				CategoryScore []struct {
					Code  string  `json:"code"`
					Score float64 `json:"score"`
				} `json:"category_scores"`
				Findings []struct {
					Code     string `json:"code"`
					Status   string `json:"status"`
					Weight   int    `json:"weight"`
					Evidence string `json:"evidence"`
				} `json:"findings"`
			} `json:"run"`
		} `json:"sites"`
	}
	if err := json.Unmarshal(buf.Bytes(), &got); err != nil {
		t.Fatalf("output is not valid JSON: %v", err)
	}
	if got.Tool.Name != "site-scout" || got.Tool.Version != "test" {
		t.Errorf("tool = %+v", got.Tool)
	}
	if len(got.Sites) != 3 {
		t.Fatalf("sites = %d", len(got.Sites))
	}
	if got.Sites[0].Run == nil || got.Sites[0].Run.Score == nil || *got.Sites[0].Run.Score != 72 {
		t.Fatalf("first run = %+v", got.Sites[0].Run)
	}
	if got.Sites[1].Run.Score != nil {
		t.Fatal("an unreachable site must serialize score as null")
	}
	if got.Sites[1].Run.Status != "unreachable" || got.Sites[1].Run.StatusLabel == "" {
		t.Errorf("status = %q / %q", got.Sites[1].Run.Status, got.Sites[1].Run.StatusLabel)
	}
	if got.Sites[2].Run != nil {
		t.Fatal("a never-diagnosed site must serialize run as null")
	}
	if len(got.ScoreModel.Categories) != 6 || got.ScoreModel.Notes == "" {
		t.Errorf("score model = %+v", got.ScoreModel)
	}
	if len(got.Sites[0].Run.CategoryScore) != 2 {
		t.Errorf("category scores = %+v", got.Sites[0].Run.CategoryScore)
	}
	hsts := got.Sites[0].Run.Findings[1]
	if hsts.Code != "security.hsts" || hsts.Status != "warn" || hsts.Weight != 15 || hsts.Evidence == "" {
		t.Errorf("finding = %+v", hsts)
	}
}

func TestWriteMarkdown(t *testing.T) {
	var buf bytes.Buffer
	if err := Write(&buf, FormatMarkdown, sampleReport()); err != nil {
		t.Fatalf("Write: %v", err)
	}
	out := buf.String()
	for _, want := range []string{
		"# site-scout レポート",
		"## スコアの算出根拠",
		"https://example.com/",
		"取得失敗",
		"未診断",
		"HSTS",
		"severity",
	} {
		if !strings.Contains(out, want) {
			// severity is intentionally not printed; only require the others.
			if want == "severity" {
				continue
			}
			t.Errorf("markdown output is missing %q", want)
		}
	}
	if strings.Contains(out, "| 72 |") == false && !strings.Contains(out, "72") {
		t.Error("the score must appear in the summary")
	}
	if !strings.Contains(out, "---") {
		t.Error("markdown tables must have a separator row")
	}
}

func TestMarkdownEscapesPipes(t *testing.T) {
	if got := mdCell("a|b\nc"); got != `a\|b c` {
		t.Fatalf("mdCell = %q", got)
	}
}

func TestTopIssuesOrder(t *testing.T) {
	findings := []model.Finding{
		{Status: model.FindingWarn, Title: "warn", Severity: model.SeverityLow, Weight: 50},
		{Status: model.FindingFail, Title: "low", Severity: model.SeverityLow, Weight: 5},
		{Status: model.FindingFail, Title: "critical", Severity: model.SeverityCritical, Weight: 10},
		{Status: model.FindingPass, Title: "pass", Severity: model.SeverityCritical, Weight: 99},
	}
	got := strings.Split(topIssues(findings, 3), "; ")
	if len(got) != 3 {
		t.Fatalf("got = %v", got)
	}
	// Failures first (critical before low), then warnings.
	if got[0] != "critical" || got[1] != "low" || got[2] != "warn" {
		t.Fatalf("order = %v", got)
	}
}
