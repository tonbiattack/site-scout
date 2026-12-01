package web

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/tonbiattack/site-scout/internal/collect"
	"github.com/tonbiattack/site-scout/internal/diagnose"
	"github.com/tonbiattack/site-scout/internal/export"
	"github.com/tonbiattack/site-scout/internal/model"
	"github.com/tonbiattack/site-scout/internal/normalize"
	"github.com/tonbiattack/site-scout/internal/store"
)

// ------------------------------------------------------------------ view models

type siteRow struct {
	model.SiteSummary
	RunStatusLabel string
	RunStatusClass string
	ScoreText      string
	Grade          string
	ElapsedText    string
	Updated        time.Time
}

func newSiteRow(sum model.SiteSummary) siteRow {
	row := siteRow{
		SiteSummary:    sum,
		RunStatusLabel: "未診断",
		RunStatusClass: "st-none",
		ScoreText:      "—",
		ElapsedText:    "—",
	}
	if r := sum.Run; r != nil {
		row.RunStatusLabel = r.Status.Label()
		row.RunStatusClass = statusClass(string(r.Status))
		row.ScoreText = scoreText(r.Score)
		row.Grade = r.Grade
		row.ElapsedText = fmtDuration(r.ElapsedMS)
		row.Updated = r.StartedAt
	}
	return row
}

func newSiteRows(sums []model.SiteSummary) []siteRow {
	out := make([]siteRow, 0, len(sums))
	for _, s := range sums {
		out = append(out, newSiteRow(s))
	}
	return out
}

type dashboardData struct {
	base
	Stats     *store.Stats
	Recent    []siteRow
	JobList   jobListData
	Providers []collect.Provider
}

type filterForm struct {
	Query  string
	Status string
	Source string
	Min    string
	Max    string
	Sort   string
	Order  string
}

func formFromValues(v url.Values) filterForm {
	return filterForm{
		Query:  v.Get("q"),
		Status: v.Get("status"),
		Source: v.Get("source"),
		Min:    v.Get("min"),
		Max:    v.Get("max"),
		Sort:   v.Get("sort"),
		Order:  v.Get("order"),
	}
}

type sitesData struct {
	base
	Form      filterForm
	Filter    store.Filter
	Rows      []siteRow
	Total     int
	Page      int
	Pages     int
	Sources   []string
	PrevURL   string
	NextURL   string
	ExportCSV string
	ExportJSON string
	ExportMD  string
}

type catScore struct {
	Code  string
	Label string
	Score int
}

type findingGroup struct {
	Category model.Category
	Label    string
	Findings []model.Finding
	Fails    int
	Warns    int
}

type siteData struct {
	base
	Site       model.Site
	Run        *model.Run
	Runs       []model.Run
	Categories []catScore
	Groups     []findingGroup
	Links      []model.LinkCheck
	Selected   int64
}

type jobListData struct {
	Jobs   []JobView
	Active int
	Empty  bool
}

type jobsData struct {
	base
	List jobListData
}

type providerView struct {
	Name        string
	Label       string
	Description string
	Notice      string
	Fields      []string
	Current     bool
}

func (p providerView) Has(field string) bool {
	for _, f := range p.Fields {
		if f == field {
			return true
		}
	}
	return false
}

type collectData struct {
	base
	Providers  []providerView
	Current    providerView
	Values     map[string]string
	Token      string
	Candidates []collect.Candidate
	Err        string
}

type importData struct {
	base
	URLText string
	Result  string
	Added   int
	Skipped int
	Failed  []string
}

// ------------------------------------------------------------------ dashboard

func (s *Server) handleDashboard(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	stats, err := s.store.GetStats(ctx)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	recent, _, err := s.store.ListSites(ctx, store.Filter{Limit: 8})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.render(w, r, http.StatusOK, "dashboard", "概要", "dashboard", dashboardData{
		base:  s.newBase("概要", "dashboard", r),
		Stats: stats,
		Recent: newSiteRows(recent),
		JobList: jobListData{Jobs: s.jobs.Snapshot(6), Active: s.jobs.Active()},
		Providers: s.registry.All(),
	})
}

// ------------------------------------------------------------------ sites

func (s *Server) handleSites(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	f := decodeFilter(r.URL.Query())
	rows, total, err := s.store.ListSites(ctx, f)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	stats, err := s.store.GetStats(ctx)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	var sources []string
	for _, sc := range stats.Sources {
		sources = append(sources, sc.Source)
	}
	page := f.Offset/pageSize + 1
	pages := (total + pageSize - 1) / pageSize
	if pages < 1 {
		pages = 1
	}
	q := r.URL.Query()
	data := sitesData{
		base:       s.newBase("サイト一覧", "sites", r),
		Form:       formFromValues(q),
		Filter:     f,
		Rows:       newSiteRows(rows),
		Total:      total,
		Page:       page,
		Pages:      pages,
		Sources:    sources,
		ExportCSV:  s.exportURL(f, "csv"),
		ExportJSON: s.exportURL(f, "json"),
		ExportMD:   s.exportURL(f, "md"),
	}
	if page > 1 {
		data.PrevURL = pageURL(q, page-1)
	}
	if page < pages {
		data.NextURL = pageURL(q, page+1)
	}
	s.render(w, r, http.StatusOK, "sites", "サイト一覧", "sites", data)
}

func (s *Server) handleDeleteSites(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		s.fail(w, r, err)
		return
	}
	ids := parseIDs(r.Form["site_id"])
	if len(ids) == 0 {
		s.redirect(w, r, "/sites", "warn", "削除するサイトを選択してください")
		return
	}
	n, err := s.store.DeleteSites(r.Context(), ids)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.redirect(w, r, "/sites", "ok", fmt.Sprintf("%d 件のサイトを削除しました", n))
}

// ------------------------------------------------------------------ one site

func (s *Server) handleSite(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	site, err := s.store.GetSite(ctx, id)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			http.NotFound(w, r)
			return
		}
		s.fail(w, r, err)
		return
	}
	runs, err := s.store.ListRuns(ctx, id, 20)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	var run *model.Run
	var selected int64
	if ridStr := r.URL.Query().Get("run"); ridStr != "" {
		if rid, err := strconv.ParseInt(ridStr, 10, 64); err == nil {
			if got, err := s.store.GetRun(ctx, rid); err == nil && got.SiteID == id {
				run = got
				selected = rid
			}
		}
	}
	if run == nil {
		run, err = s.store.LatestRun(ctx, id)
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			s.fail(w, r, err)
			return
		}
	}
	data := siteData{
		base:     s.newBase("サイト詳細", "sites", r),
		Site:     *site,
		Run:      run,
		Runs:     runs,
		Selected: selected,
	}
	if run != nil {
		_, cats := diagnose.ComputeScore(run.Findings)
		for _, c := range model.CategoryOrder {
			if v, ok := cats[c]; ok {
				data.Categories = append(data.Categories, catScore{Code: string(c), Label: model.CategoryLabel[c], Score: v})
			}
		}
		data.Groups = groupFindings(run.Findings)
		data.Links = run.Links
	}
	s.render(w, r, http.StatusOK, "site", scanTitle(site), "sites", data)
}

func scanTitle(site *model.Site) string {
	if site.Name != "" {
		return site.Name
	}
	return site.Host
}

func groupFindings(findings []model.Finding) []findingGroup {
	byCat := map[model.Category]*findingGroup{}
	for _, f := range findings {
		g, ok := byCat[f.Category]
		if !ok {
			g = &findingGroup{Category: f.Category, Label: model.CategoryLabel[f.Category]}
			byCat[f.Category] = g
		}
		g.Findings = append(g.Findings, f)
		switch f.Status {
		case model.FindingFail:
			g.Fails++
		case model.FindingWarn:
			g.Warns++
		}
	}
	out := make([]findingGroup, 0, len(byCat))
	for _, c := range model.CategoryOrder {
		if g, ok := byCat[c]; ok {
			out = append(out, *g)
		}
	}
	return out
}

// ------------------------------------------------------------------ diagnosis

func (s *Server) handleDiagnoseSite(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	site, err := s.store.GetSite(ctx, id)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			http.NotFound(w, r)
			return
		}
		s.fail(w, r, err)
		return
	}
	s.jobs.Enqueue(ctx, []model.Site{*site})
	s.redirect(w, r, fmt.Sprintf("/sites/%d", id), "ok", "診断を開始しました。結果は数十秒で反映されます。")
}

func (s *Server) handleDiagnoseSelection(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	if err := r.ParseForm(); err != nil {
		s.fail(w, r, err)
		return
	}
	var sites []model.Site
	if ids := parseIDs(r.Form["site_id"]); len(ids) > 0 {
		got, err := s.store.SitesByIDs(ctx, ids)
		if err != nil {
			s.fail(w, r, err)
			return
		}
		sites = got
	} else {
		switch r.Form.Get("scope") {
		case "all":
			all, err := s.store.AllSites(ctx)
			if err != nil {
				s.fail(w, r, err)
				return
			}
			sites = all
		case "filter":
			f := decodeFilter(url.Values(r.Form))
			f.Limit = 500
			f.Offset = 0
			rows, _, err := s.store.ListSites(ctx, f)
			if err != nil {
				s.fail(w, r, err)
				return
			}
			for _, row := range rows {
				sites = append(sites, row.Site)
			}
		}
	}
	if len(sites) == 0 {
		s.redirect(w, r, "/sites", "warn", "診断するサイトを選択してください")
		return
	}
	s.jobs.Enqueue(ctx, sites)
	s.redirect(w, r, "/jobs", "ok", fmt.Sprintf("%d 件の診断を開始しました", len(sites)))
}

// ------------------------------------------------------------------ jobs

func (s *Server) handleJobs(w http.ResponseWriter, r *http.Request) {
	jobs := s.jobs.Snapshot(100)
	s.render(w, r, http.StatusOK, "jobs", "診断ジョブ", "jobs", jobsData{
		base: s.newBase("診断ジョブ", "jobs", r),
		List: jobListData{Jobs: jobs, Active: s.jobs.Active(), Empty: len(jobs) == 0},
	})
}

func (s *Server) handleJobsFragment(w http.ResponseWriter, r *http.Request) {
	jobs := s.jobs.Snapshot(100)
	s.renderFragment(w, "job_list", jobListData{Jobs: jobs, Active: s.jobs.Active(), Empty: len(jobs) == 0})
}

func (s *Server) handleCancelJob(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	if s.jobs.Cancel(id) {
		s.redirect(w, r, "/jobs", "ok", "ジョブをキャンセルしました")
		return
	}
	s.redirect(w, r, "/jobs", "warn", "そのジョブはすでに終了しています")
}

func (s *Server) handleCancelJobs(w http.ResponseWriter, r *http.Request) {
	n := s.jobs.CancelAll()
	if n == 0 {
		s.redirect(w, r, "/jobs", "warn", "実行中のジョブはありません")
		return
	}
	s.redirect(w, r, "/jobs", "ok", fmt.Sprintf("%d 件のジョブをキャンセルしました", n))
}

// ------------------------------------------------------------------ collect

func (s *Server) handleCollectForm(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("p")
	if name == "" {
		name = "osm"
	}
	prov, ok := s.registry.Get(name)
	if !ok {
		if all := s.registry.All(); len(all) > 0 {
			prov = all[0]
		} else {
			s.fail(w, r, errors.New("利用できる取得元がありません"))
			return
		}
	}
	s.render(w, r, http.StatusOK, "collect", "候補を集める", "collect", s.collectDataFor(prov, nil, "", ""))
}

func (s *Server) collectDataFor(prov collect.Provider, values map[string]string, token, errMsg string) collectData {
	if values == nil {
		values = map[string]string{"limit": "50"}
	}
	var views []providerView
	for _, p := range s.registry.All() {
		views = append(views, providerView{
			Name:        p.Name(),
			Label:       p.Label(),
			Description: p.Description(),
			Notice:      p.Notice(),
			Fields:      p.Fields(),
			Current:     p.Name() == prov.Name(),
		})
	}
	cur := providerView{
		Name:        prov.Name(),
		Label:       prov.Label(),
		Description: prov.Description(),
		Notice:      prov.Notice(),
		Fields:      prov.Fields(),
		Current:     true,
	}
	return collectData{
		Values:    values,
		Providers: views,
		Current:   cur,
		Token:     token,
		Err:       errMsg,
	}
}

func (s *Server) handleCollectRun(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		s.fail(w, r, err)
		return
	}
	name := r.Form.Get("provider")
	prov, ok := s.registry.Get(name)
	if !ok {
		s.redirect(w, r, "/collect", "warn", "取得元を選択してください")
		return
	}
	values := map[string]string{
		"region":   strings.TrimSpace(r.Form.Get("region")),
		"industry": strings.TrimSpace(r.Form.Get("industry")),
		"keyword":  strings.TrimSpace(r.Form.Get("keyword")),
		"limit":    strings.TrimSpace(r.Form.Get("limit")),
		"urls":     r.Form.Get("urls"),
		"instance": strings.TrimSpace(r.Form.Get("instance")),
	}
	if values["limit"] == "" {
		values["limit"] = "50"
	}
	q := collect.Query{
		Region:   values["region"],
		Industry: values["industry"],
		Keyword:  values["keyword"],
		Instance: values["instance"],
	}
	q.Limit, _ = strconv.Atoi(values["limit"])
	q.URLs = splitLines(values["urls"])

	ctx, cancel := context.WithTimeout(r.Context(), 120*time.Second)
	defer cancel()
	cands, err := prov.Collect(ctx, q)
	if err != nil {
		data := s.collectDataFor(prov, values, "", err.Error())
		data.base = s.newBase("候補を集める", "collect", r)
		s.render(w, r, http.StatusOK, "collect", "候補を集める", "collect", data)
		return
	}
	token := s.previews.put(cands)
	data := s.collectDataFor(prov, values, token, "")
	data.base = s.newBase("候補を集める", "collect", r)
	data.Candidates = cands
	s.render(w, r, http.StatusOK, "collect", "候補を集める", "collect", data)
}

func (s *Server) handleCollectImport(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		s.fail(w, r, err)
		return
	}
	token := r.Form.Get("token")
	cands, ok := s.previews.get(token)
	if !ok {
		s.redirect(w, r, "/collect", "warn", "候補の有効期限が切れました。もう一度取得してください。")
		return
	}
	picked := map[int]bool{}
	for _, v := range r.Form["pick"] {
		if n, err := strconv.Atoi(v); err == nil && n >= 0 && n < len(cands) {
			picked[n] = true
		}
	}
	if len(picked) == 0 {
		s.redirect(w, r, "/collect", "warn", "取り込む候補を選択してください")
		return
	}
	added, skipped, failed := s.importCandidates(r, cands, picked)
	msg := fmt.Sprintf("%d 件を取り込みました（既存 %d 件）", added, skipped)
	if len(failed) > 0 {
		msg += fmt.Sprintf("、%d 件は URL が不正なため除外しました", len(failed))
	}
	s.redirect(w, r, "/sites", "ok", msg)
}

// importCandidates stores the picked candidates and returns the counts.
func (s *Server) importCandidates(r *http.Request, cands []collect.Candidate, picked map[int]bool) (added, skipped int, failed []string) {
	ctx := r.Context()
	for i, c := range cands {
		if !picked[i] {
			continue
		}
		u, err := normalize.URL(c.URL)
		if err != nil {
			failed = append(failed, c.URL)
			continue
		}
		site := model.Site{
			URL:         u,
			Host:        normalize.Host(u),
			Name:        strings.TrimSpace(c.Name),
			Source:      c.Source,
			SourceRef:   c.SourceRef,
			CollectedAt: time.Now().UTC(),
		}
		_, inserted, err := s.store.UpsertSite(ctx, site)
		if err != nil {
			failed = append(failed, c.URL)
			continue
		}
		if inserted {
			added++
		} else {
			skipped++
		}
	}
	return added, skipped, failed
}

// ------------------------------------------------------------------ import

func (s *Server) handleImportForm(w http.ResponseWriter, r *http.Request) {
	s.render(w, r, http.StatusOK, "import", "インポート", "import", importData{
		base: s.newBase("インポート", "import", r),
	})
}

func (s *Server) handleImport(w http.ResponseWriter, r *http.Request) {
	// 8 MiB is far more than a URL list needs and keeps memory bounded.
	_ = r.ParseMultipartForm(8 << 20)
	text := r.FormValue("urls")
	var cands []collect.Candidate

	var failed []string
	if file, hdr, err := r.FormFile("csv"); err == nil {
		defer file.Close()
		data, rerr := io.ReadAll(io.LimitReader(file, 8<<20))
		if rerr != nil {
			s.fail(w, r, rerr)
			return
		}
		if strings.HasSuffix(strings.ToLower(hdr.Filename), ".csv") || looksLikeCSV(data) {
			parsed, perr := collect.ParseCSV(data)
			if perr != nil {
				s.renderImport(w, r, text, "", 0, 0, []string{"CSV を解析できません: " + perr.Error()})
				return
			}
			cands = append(cands, parsed...)
		} else {
			for _, line := range strings.Split(string(data), "\n") {
				if u := strings.TrimSpace(line); u != "" {
					cands = append(cands, collect.Candidate{URL: u, Source: "csv"})
				}
			}
		}
	}
	for _, line := range splitLines(text) {
		cands = append(cands, collect.Candidate{URL: line, Source: "manual"})
	}
	if len(cands) == 0 {
		s.renderImport(w, r, text, "", 0, 0, nil)
		return
	}
	picked := map[int]bool{}
	for i := range cands {
		picked[i] = true
	}
	added, skipped, bad := s.importCandidates(r, cands, picked)
	failed = append(failed, bad...)
	msg := fmt.Sprintf("%d 件を追加しました（既存 %d 件）", added, skipped)
	if len(failed) > 0 {
		msg += fmt.Sprintf("。%d 件は URL として解釈できませんでした", len(failed))
	}
	s.renderImport(w, r, "", msg, added, skipped, failed)
}

func (s *Server) renderImport(w http.ResponseWriter, r *http.Request, text, msg string, added, skipped int, failed []string) {
	s.render(w, r, http.StatusOK, "import", "インポート", "import", importData{
		base:    s.newBase("インポート", "import", r),
		URLText: text,
		Result:  msg,
		Added:   added,
		Skipped: skipped,
		Failed:  failed,
	})
}

func looksLikeCSV(data []byte) bool {
	head := strings.ToLower(string(data))
	if i := strings.IndexByte(head, '\n'); i >= 0 {
		head = head[:i]
	}
	return strings.Contains(head, ",")
}

// ------------------------------------------------------------------ export

func (s *Server) handleExport(w http.ResponseWriter, r *http.Request) {
	format, err := export.ParseFormat(r.URL.Query().Get("format"))
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	f := decodeFilter(r.URL.Query())
	f.Limit = 0
	f.Offset = 0
	rows, err := s.store.ExportRows(r.Context(), f)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	name := fmt.Sprintf("site-scout-%s%s", time.Now().Format("20060102-1504"), export.Extension(format))
	w.Header().Set("Content-Type", export.ContentType(format))
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", name))
	if err := export.Write(w, format, export.Report{
		Meta: export.Meta{
			GeneratedAt: time.Now(),
			Version:     s.version,
			Filter:      filterLabel(f),
		},
		Rows: rows,
	}); err != nil {
		s.log.Error("export failed", "format", format, "err", err)
	}
}

// ------------------------------------------------------------------ helpers

func (s *Server) fail(w http.ResponseWriter, r *http.Request, err error) {
	s.log.Error("request failed", "path", r.URL.Path, "err", err)
	if r.Header.Get("HX-Request") != "" {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = io.WriteString(w, "エラー: "+err.Error())
		return
	}
	http.Error(w, "エラー: "+err.Error(), http.StatusInternalServerError)
}

func parseIDs(values []string) []int64 {
	seen := map[int64]bool{}
	var out []int64
	for _, v := range values {
		id, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64)
		if err != nil || id <= 0 || seen[id] {
			continue
		}
		seen[id] = true
		out = append(out, id)
	}
	return out
}

func splitLines(s string) []string {
	var out []string
	for _, line := range strings.Split(strings.ReplaceAll(s, "\r\n", "\n"), "\n") {
		line = strings.TrimSpace(strings.Trim(line, "\ufeff"))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		out = append(out, line)
	}
	return out
}
