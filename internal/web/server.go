// Package web serves the local UI: a server-rendered dashboard over the
// SQLite store with a small amount of HTMX for job polling.
package web

import (
	"embed"
	"errors"
	"fmt"
	"html/template"
	"io/fs"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/tonbiattack/site-scout/internal/collect"
	"github.com/tonbiattack/site-scout/internal/diagnose"
	"github.com/tonbiattack/site-scout/internal/model"
	"github.com/tonbiattack/site-scout/internal/store"
)

//go:embed templates/*.html
var templateFS embed.FS

//go:embed static
var staticFS embed.FS

// Config wires the server to its dependencies.
type Config struct {
	Store        *store.Store
	Engine       *diagnose.Engine
	Registry     *collect.Registry
	Jobs         *Manager
	Version      string
	AllowPrivate bool
	Logger       *slog.Logger
}

// Server serves the UI and the JSON/CSV exporters.
type Server struct {
	store        *store.Store
	engine       *diagnose.Engine
	registry     *collect.Registry
	jobs         *Manager
	version      string
	allowPrivate bool
	log          *slog.Logger

	pages   map[string]*template.Template
	frag    *template.Template
	statics http.Handler
	handler http.Handler

	previews *previewCache
}

// New builds the server and its routes.
func New(cfg Config) (*Server, error) {
	if cfg.Store == nil || cfg.Engine == nil || cfg.Registry == nil || cfg.Jobs == nil {
		return nil, errors.New("web: store, engine, registry and jobs are required")
	}
	s := &Server{
		store:        cfg.Store,
		engine:       cfg.Engine,
		registry:     cfg.Registry,
		jobs:         cfg.Jobs,
		version:      cfg.Version,
		allowPrivate: cfg.AllowPrivate,
		log:          cfg.Logger,
		previews:     newPreviewCache(45 * time.Minute),
	}
	if s.log == nil {
		s.log = slog.Default()
	}
	if err := s.parseTemplates(); err != nil {
		return nil, err
	}
	sub, err := fs.Sub(staticFS, "static")
	if err != nil {
		return nil, err
	}
	s.statics = http.FileServer(http.FS(sub))
	s.handler = s.routes()
	return s, nil
}

// Handler returns the HTTP handler.
func (s *Server) Handler() http.Handler { return s.handler }

func (s *Server) parseTemplates() error {
	funcs := template.FuncMap{
		"score":       scoreText,
		"gradeClass":  gradeClass,
		"statusClass": statusClass,
		"runClass":    runClass,
		"sevClass":    sevClass,
		"catLabel":    func(c model.Category) string { return model.CategoryLabel[c] },
		"catOrder":    func() []model.Category { return model.CategoryOrder },
		"fmtTime":     func(t time.Time) string { return fmtTime(t) },
		"dur":         func(ms int64) string { return fmtDuration(ms) },
		"pct":         func(n, total int) int { return percent(n, total) },
		"add":         func(a, b int) int { return a + b },
		"sub":         func(a, b int) int { return a - b },
		"exportURL":   s.exportURL,
		"hasFlag":     func(b bool) string { return strconv.FormatBool(b) },
	}
	pageNames := []string{"dashboard", "sites", "site", "collect", "import", "jobs"}
	s.pages = map[string]*template.Template{}
	for _, name := range pageNames {
		t, err := template.New(name).Funcs(funcs).ParseFS(templateFS,
			"templates/layout.html", "templates/fragments.html", "templates/"+name+".html")
		if err != nil {
			return fmt.Errorf("web: parse %s template: %w", name, err)
		}
		s.pages[name] = t
	}
	frag, err := template.New("frag").Funcs(funcs).ParseFS(templateFS, "templates/fragments.html")
	if err != nil {
		return fmt.Errorf("web: parse fragments: %w", err)
	}
	s.frag = frag
	return nil
}

func (s *Server) routes() http.Handler {
	mux := http.NewServeMux()

	mux.Handle("GET /static/", http.StripPrefix("/static/", s.statics))

	mux.HandleFunc("GET /{$}", s.handleDashboard)
	mux.HandleFunc("GET /healthz", s.handleHealth)

	mux.HandleFunc("GET /sites", s.handleSites)
	mux.HandleFunc("POST /sites/delete", s.handleDeleteSites)
	mux.HandleFunc("POST /sites/diagnose", s.handleDiagnoseSelection)
	mux.HandleFunc("GET /sites/{id}", s.handleSite)
	mux.HandleFunc("POST /sites/{id}/diagnose", s.handleDiagnoseSite)

	mux.HandleFunc("GET /jobs", s.handleJobs)
	mux.HandleFunc("GET /jobs/list", s.handleJobsFragment)
	mux.HandleFunc("POST /jobs/cancel", s.handleCancelJobs)
	mux.HandleFunc("POST /jobs/{id}/cancel", s.handleCancelJob)

	mux.HandleFunc("GET /collect", s.handleCollectForm)
	mux.HandleFunc("POST /collect", s.handleCollectRun)
	mux.HandleFunc("POST /collect/import", s.handleCollectImport)

	mux.HandleFunc("GET /import", s.handleImportForm)
	mux.HandleFunc("POST /import", s.handleImport)

	mux.HandleFunc("GET /export", s.handleExport)

	mux.HandleFunc("GET /favicon.ico", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})

	return s.withMiddleware(mux)
}

// withMiddleware adds panic recovery, a request logger and basic hardening
// headers. The UI is bound to localhost, so there is no CORS surface.
func (s *Server) withMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("X-Frame-Options", "DENY")
		defer func() {
			if rec := recover(); rec != nil {
				s.log.Error("panic in handler", "path", r.URL.Path, "panic", rec)
				http.Error(w, "内部エラーが発生しました", http.StatusInternalServerError)
			}
			s.log.Debug("request", "method", r.Method, "path", r.URL.Path, "dur", time.Since(start))
		}()
		next.ServeHTTP(w, r)
	})
}

// ------------------------------------------------------------------ rendering

// base is embedded in every page model so the layout can render the shell.
type base struct {
	Title        string
	Active       string
	Version      string
	AllowPrivate bool
	Running      int
	Flash        string
	FlashKind    string
}

func (s *Server) newBase(title, active string, r *http.Request) base {
	return base{
		Title:        title,
		Active:       active,
		Version:      s.version,
		AllowPrivate: s.allowPrivate,
		Running:      s.jobs.Active(),
		Flash:        strings.TrimSpace(r.URL.Query().Get("msg")),
		FlashKind:    flashKind(r.URL.Query().Get("kind")),
	}
}

func flashKind(k string) string {
	switch k {
	case "error":
		return "error"
	case "warn":
		return "warn"
	default:
		return "ok"
	}
}

func (s *Server) render(w http.ResponseWriter, r *http.Request, status int, page, title, active string, data any) {
	t, ok := s.pages[page]
	if !ok {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	if err := t.ExecuteTemplate(w, "layout", data); err != nil {
		s.log.Error("render failed", "page", page, "err", err)
	}
}

func (s *Server) renderFragment(w http.ResponseWriter, name string, data any) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := s.frag.ExecuteTemplate(w, name, data); err != nil {
		s.log.Error("render fragment failed", "fragment", name, "err", err)
	}
}

// redirect sends the browser back with a flash message.
func (s *Server) redirect(w http.ResponseWriter, r *http.Request, to, kind, msg string) {
	if to == "" {
		to = "/"
	}
	sep := "?"
	if strings.Contains(to, "?") {
		sep = "&"
	}
	if msg != "" {
		to = to + sep + "msg=" + urlQueryEscape(msg)
		if kind != "" {
			to += "&kind=" + kind
		}
	}
	http.Redirect(w, r, to, http.StatusSeeOther)
}

func (s *Server) exportURL(f store.Filter, format string) string {
	v := encodeFilter(f)
	v.Set("format", format)
	return "/export?" + v.Encode()
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_, _ = fmt.Fprintf(w, `{"status":"ok","version":%q,"jobs":%d}`, s.version, s.jobs.Active())
}

// ------------------------------------------------------------------ helpers

func scoreText(s *int) string {
	if s == nil {
		return "—"
	}
	return strconv.Itoa(*s)
}

func gradeClass(g string) string {
	if g == "" {
		return "grade-none"
	}
	return "grade-" + strings.ToLower(g)
}

func statusClass(s string) string {
	switch s {
	case "":
		return "none"
	case string(model.StatusOK):
		return "ok"
	case string(model.StatusUnreachable):
		return "unreachable"
	case string(model.StatusCanceled):
		return "canceled"
	default:
		return "error"
	}
}

// runClass is the template-facing alias for a diagnosis status.
func runClass(s model.RunStatus) string { return statusClass(string(s)) }

func sevClass(s model.Severity) string {
	return "sev-" + string(s)
}

func fmtTime(t time.Time) string {
	if t.IsZero() {
		return "—"
	}
	return t.Local().Format("2006-01-02 15:04")
}

func fmtDuration(ms int64) string {
	if ms <= 0 {
		return "—"
	}
	if ms < 1000 {
		return strconv.FormatInt(ms, 10) + " ms"
	}
	return strconv.FormatFloat(float64(ms)/1000, 'f', 1, 64) + " s"
}

func percent(n, total int) int {
	if total <= 0 {
		return 0
	}
	return n * 100 / total
}
