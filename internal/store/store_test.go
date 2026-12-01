package store

import (
	"context"
	"testing"
	"time"

	"github.com/tonbiattack/site-scout/internal/model"
)

func openTest(t *testing.T) *Store {
	t.Helper()
	st, err := Open(":memory:")
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { st.Close() })
	return st
}

func addSite(t *testing.T, st *Store, url, name string) model.Site {
	t.Helper()
	site, inserted, err := st.UpsertSite(context.Background(), model.Site{
		URL: url, Host: "example.com", Name: name, Source: "manual",
	})
	if err != nil {
		t.Fatalf("UpsertSite: %v", err)
	}
	if !inserted {
		t.Fatalf("%s already existed", url)
	}
	return site
}

func finishRun(t *testing.T, st *Store, site model.Site, score int, status model.RunStatus) *model.Run {
	t.Helper()
	run := &model.Run{
		SiteID:    site.ID,
		StartedAt: time.Now().UTC(),
		Status:    status,
		Mode:      "http",
		HTTPStatus: 200,
	}
	if status == model.StatusOK {
		run.Score = &score
		run.Grade = model.GradeFromScore(score)
		run.Findings = []model.Finding{
			{Category: model.CategoryContent, Code: "content.title", Title: "title", Status: model.FindingPass, Weight: 20},
			{Category: model.CategorySecurity, Code: "security.hsts", Title: "hsts", Status: model.FindingWarn, Weight: 15},
		}
		run.Links = []model.LinkCheck{{URL: "https://example.com/a", Status: 404}}
	} else {
		run.Error = "connection refused"
		run.Findings = []model.Finding{
			{Category: model.CategoryReachability, Code: "reachability.fetch", Title: "取得", Status: model.FindingError},
		}
	}
	run.FinishedAt = time.Now().UTC()
	if err := st.CreateRun(context.Background(), run); err != nil {
		t.Fatalf("CreateRun: %v", err)
	}
	if err := st.FinishRun(context.Background(), run); err != nil {
		t.Fatalf("FinishRun: %v", err)
	}
	return run
}

func TestUpsertSiteIsIdempotent(t *testing.T) {
	st := openTest(t)
	site := addSite(t, st, "https://example.com/", "Example")

	same, inserted, err := st.UpsertSite(context.Background(), model.Site{URL: "https://example.com/", Name: "別名"})
	if err != nil {
		t.Fatalf("UpsertSite: %v", err)
	}
	if inserted {
		t.Fatal("a duplicate URL must not be inserted again")
	}
	if same.ID != site.ID {
		t.Fatalf("id = %d, want %d", same.ID, site.ID)
	}
	if same.Name != "Example" {
		t.Fatalf("the existing name must be kept, got %q", same.Name)
	}
}

func TestFinishRunPersistsFindingsAndLinks(t *testing.T) {
	st := openTest(t)
	site := addSite(t, st, "https://example.com/", "Example")
	run := finishRun(t, st, site, 82, model.StatusOK)

	got, err := st.GetRun(context.Background(), run.ID)
	if err != nil {
		t.Fatalf("GetRun: %v", err)
	}
	if got.Score == nil || *got.Score != 82 || got.Grade != "B" {
		t.Fatalf("run = %+v", got)
	}
	if len(got.Findings) != 2 {
		t.Fatalf("findings = %d, want 2", len(got.Findings))
	}
	if len(got.Links) != 1 || got.Links[0].Status != 404 || got.Links[0].OK {
		t.Fatalf("links = %+v", got.Links)
	}

	latest, err := st.LatestRun(context.Background(), site.ID)
	if err != nil {
		t.Fatalf("LatestRun: %v", err)
	}
	if latest.ID != run.ID {
		t.Fatalf("latest = %d, want %d", latest.ID, run.ID)
	}
}

func TestUnreachableRunHasNoScore(t *testing.T) {
	st := openTest(t)
	site := addSite(t, st, "https://unreachable.example/", "")
	finishRun(t, st, site, 0, model.StatusUnreachable)

	latest, err := st.LatestRun(context.Background(), site.ID)
	if err != nil {
		t.Fatalf("LatestRun: %v", err)
	}
	if latest.Score != nil {
		t.Fatalf("score = %d, want nil", *latest.Score)
	}
	if latest.Grade != "" {
		t.Fatalf("grade = %q", latest.Grade)
	}
}

func TestListRunsKeepsHistory(t *testing.T) {
	st := openTest(t)
	site := addSite(t, st, "https://example.com/", "")
	first := finishRun(t, st, site, 60, model.StatusOK)
	time.Sleep(2 * time.Millisecond)
	second := finishRun(t, st, site, 90, model.StatusOK)

	runs, err := st.ListRuns(context.Background(), site.ID, 10)
	if err != nil {
		t.Fatalf("ListRuns: %v", err)
	}
	if len(runs) != 2 {
		t.Fatalf("runs = %d, want 2", len(runs))
	}
	if runs[0].ID != second.ID || runs[1].ID != first.ID {
		t.Fatalf("history order = %d,%d", runs[0].ID, runs[1].ID)
	}
}

func TestListSitesFilterAndSort(t *testing.T) {
	st := openTest(t)
	a := addSite(t, st, "https://a.example/", "A")
	b := addSite(t, st, "https://b.example/", "B")
	addSite(t, st, "https://c.example/", "C") // never diagnosed
	finishRun(t, st, a, 40, model.StatusOK)
	finishRun(t, st, b, 95, model.StatusOK)

	all, total, err := st.ListSites(context.Background(), Filter{})
	if err != nil {
		t.Fatalf("ListSites: %v", err)
	}
	if total != 3 || len(all) != 3 {
		t.Fatalf("total=%d len=%d", total, len(all))
	}

	okRows, total, err := st.ListSites(context.Background(), Filter{Status: "ok"})
	if err != nil {
		t.Fatalf("ListSites: %v", err)
	}
	if total != 2 || len(okRows) != 2 {
		t.Fatalf("ok total = %d len = %d", total, len(okRows))
	}

	never, total, _ := st.ListSites(context.Background(), Filter{Status: "none"})
	if total != 1 || never[0].Site.URL != "https://c.example/" {
		t.Fatalf("never total=%d rows=%+v", total, never)
	}

	byScore, _, _ := st.ListSites(context.Background(), Filter{Sort: "score"})
	if byScore[0].Site.ID != b.ID {
		t.Fatalf("score sort head = %s", byScore[0].Site.URL)
	}

	searched, total, _ := st.ListSites(context.Background(), Filter{Query: "b.example"})
	if total != 1 || searched[0].Site.ID != b.ID {
		t.Fatalf("search total=%d", total)
	}

	low, total, _ := st.ListSites(context.Background(), Filter{MinScore: intPtr(90)})
	if total != 1 || low[0].Site.ID != b.ID {
		t.Fatalf("min score total=%d", total)
	}

	page, total, _ := st.ListSites(context.Background(), Filter{Limit: 2, Offset: 2})
	if total != 3 || len(page) != 1 {
		t.Fatalf("paging total=%d len=%d", total, len(page))
	}
}

func TestGetStats(t *testing.T) {
	st := openTest(t)
	a := addSite(t, st, "https://a.example/", "A")
	b := addSite(t, st, "https://b.example/", "B")
	finishRun(t, st, a, 80, model.StatusOK)
	finishRun(t, st, b, 0, model.StatusUnreachable)

	stats, err := st.GetStats(context.Background())
	if err != nil {
		t.Fatalf("GetStats: %v", err)
	}
	if stats.TotalSites != 2 || stats.Diagnosed != 1 || stats.Unreachable != 1 {
		t.Fatalf("stats = %+v", stats)
	}
	if stats.AvgScore != 80 {
		t.Fatalf("avg = %v", stats.AvgScore)
	}
	if stats.TotalRuns != 2 {
		t.Fatalf("runs = %d", stats.TotalRuns)
	}
}

func TestDeleteSitesCascades(t *testing.T) {
	st := openTest(t)
	a := addSite(t, st, "https://a.example/", "A")
	finishRun(t, st, a, 70, model.StatusOK)

	n, err := st.DeleteSites(context.Background(), []int64{a.ID})
	if err != nil {
		t.Fatalf("DeleteSites: %v", err)
	}
	if n != 1 {
		t.Fatalf("deleted = %d", n)
	}
	if _, err := st.GetSite(context.Background(), a.ID); err != ErrNotFound {
		t.Fatalf("GetSite err = %v, want ErrNotFound", err)
	}
	stats, _ := st.GetStats(context.Background())
	if stats.TotalSites != 0 || stats.TotalRuns != 0 {
		t.Fatalf("runs survived the delete: %+v", stats)
	}
}

func TestExportRows(t *testing.T) {
	st := openTest(t)
	a := addSite(t, st, "https://a.example/", "A")
	finishRun(t, st, a, 70, model.StatusOK)

	rows, err := st.ExportRows(context.Background(), Filter{})
	if err != nil {
		t.Fatalf("ExportRows: %v", err)
	}
	if len(rows) != 1 {
		t.Fatalf("rows = %d", len(rows))
	}
	if rows[0].Run == nil || len(rows[0].Findings) != 2 {
		t.Fatalf("row = %+v", rows[0])
	}
	if rows[0].FailCount != 0 || rows[0].WarnCount != 1 {
		t.Fatalf("counts = %d/%d", rows[0].FailCount, rows[0].WarnCount)
	}
}

func intPtr(v int) *int { return &v }
