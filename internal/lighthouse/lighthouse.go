// Package lighthouse optionally shells out to a locally installed
// Lighthouse CLI. Nothing is downloaded at runtime: when the binary is not
// present the diagnosis records a skip instead of failing.
package lighthouse

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"
)

// ErrUnavailable means no lighthouse executable was found.
var ErrUnavailable = errors.New("lighthouse が見つかりません")

// Result holds the category scores (0-100) reported by Lighthouse.
type Result struct {
	Performance   *int
	SEO           *int
	Accessibility *int
	BestPractices *int
	Version       string
	Duration      time.Duration
}

// Runner executes the Lighthouse CLI. It is safe for concurrent use: runs are
// serialized because a headless Chrome per run is expensive.
type Runner struct {
	cmd     string
	timeout time.Duration
	mu      sync.Mutex
}

// New returns a Runner. cmd may be empty, in which case "lighthouse" is
// looked up on PATH.
func New(cmd string, timeout time.Duration) *Runner {
	if timeout <= 0 {
		timeout = 3 * time.Minute
	}
	return &Runner{cmd: cmd, timeout: timeout}
}

// Command returns the resolved executable path and whether it exists.
func (r *Runner) Command() (string, bool) {
	if r == nil {
		return "", false
	}
	name := r.cmd
	if name == "" {
		name = "lighthouse"
	}
	p, err := exec.LookPath(name)
	if err != nil {
		return "", false
	}
	return p, true
}

// Available reports whether Lighthouse can be executed.
func (r *Runner) Available() bool {
	_, ok := r.Command()
	return ok
}

// Run analyzes rawURL and returns the category scores.
func (r *Runner) Run(ctx context.Context, rawURL string) (*Result, error) {
	path, ok := r.Command()
	if !ok {
		return nil, ErrUnavailable
	}
	r.mu.Lock()
	defer r.mu.Unlock()

	dir, err := os.MkdirTemp("", "site-scout-lighthouse-*")
	if err != nil {
		return nil, err
	}
	defer func() { _ = os.RemoveAll(dir) }()
	out := filepath.Join(dir, "report.json")

	args := []string{
		rawURL,
		"--output=json",
		"--output-path=" + out,
		"--quiet",
		"--chrome-flags=--headless=new --no-sandbox --disable-gpu --disable-dev-shm-usage",
		"--only-categories=performance,seo,accessibility,best-practices",
		"--max-wait-for-load=45000",
	}
	cctx, cancel := context.WithTimeout(ctx, r.timeout)
	defer cancel()

	var cmd *exec.Cmd
	if runtime.GOOS == "windows" && isScript(path) {
		cmd = exec.CommandContext(cctx, "cmd.exe", append([]string{"/c", path}, args...)...)
	} else {
		cmd = exec.CommandContext(cctx, path, args...)
	}
	started := time.Now()
	combined, err := cmd.CombinedOutput()
	if err != nil {
		if cctx.Err() != nil {
			return nil, fmt.Errorf("lighthouse がタイムアウトしました（%s）", r.timeout)
		}
		tail := strings.TrimSpace(string(combined))
		if len(tail) > 600 {
			tail = tail[len(tail)-600:]
		}
		return nil, fmt.Errorf("lighthouse の実行に失敗: %v: %s", err, tail)
	}
	raw, err := os.ReadFile(out)
	if err != nil {
		return nil, fmt.Errorf("lighthouse のレポートを読めません: %w", err)
	}
	var report struct {
		LighthouseVersion string `json:"lighthouseVersion"`
		Categories        map[string]struct {
			Score *float64 `json:"score"`
		} `json:"categories"`
	}
	if err := json.Unmarshal(raw, &report); err != nil {
		return nil, fmt.Errorf("lighthouse のレポートを解析できません: %w", err)
	}
	res := &Result{Version: report.LighthouseVersion, Duration: time.Since(started)}
	pick := func(key string) *int {
		c, ok := report.Categories[key]
		if !ok || c.Score == nil {
			return nil
		}
		v := int(*c.Score*100 + 0.5)
		return &v
	}
	res.Performance = pick("performance")
	res.SEO = pick("seo")
	res.Accessibility = pick("accessibility")
	res.BestPractices = pick("best-practices")
	return res, nil
}

func isScript(path string) bool {
	p := strings.ToLower(path)
	return strings.HasSuffix(p, ".cmd") || strings.HasSuffix(p, ".bat")
}
