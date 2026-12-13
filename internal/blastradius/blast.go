// Package blastradius estimates the impact of a mutating tool call.
// Allow and redact decisions return immediately.
package blastradius

import (
	"context"
	"database/sql"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	_ "modernc.org/sqlite"
)

const timeout = 2 * time.Second

// Report is the stored and explained summary.
type Report struct {
	Status       string `json:"status"`
	Kind         string `json:"kind,omitempty"`
	Summary      string `json:"summary,omitempty"`
	Target       string `json:"target,omitempty"`
	Environment  string `json:"environment,omitempty"`
	FileBytes    int64  `json:"file_bytes,omitempty"`
	Dependents   int    `json:"dependents,omitempty"`
	GitTracked   bool   `json:"git_tracked,omitempty"`
	GitDirty     bool   `json:"git_dirty,omitempty"`
	AffectedRows int    `json:"affected_rows,omitempty"`
	Production   bool   `json:"production,omitempty"`
}

// Input is one tool call. Stall is a test hook that waits inside the timeout.
type Input struct {
	Action string
	Tool   string
	Args   map[string]any
	Root   string
	SQLDSN string
	Stall  time.Duration
}

// Needed is false for allow and redact, which is the zero-overhead path.
func Needed(action, tool string) bool {
	switch strings.ToLower(action) {
	case "approve", "deny":
		return true
	default:
		return false
	}
}

// Analyze runs for at most two seconds. Allow and redact do not start a timer.
func Analyze(parent context.Context, in Input) Report {
	if !Needed(in.Action, in.Tool) {
		return Report{Status: "skipped"}
	}
	ctx, cancel := context.WithTimeout(parent, timeout)
	defer cancel()
	if in.Stall > 0 {
		timer := time.NewTimer(in.Stall)
		defer timer.Stop()
		select {
		case <-ctx.Done():
			return Report{Status: "timeout", Kind: kindOf(in), Summary: "blast-radius timed out after 2s"}
		case <-timer.C:
		}
	}
	switch kindOf(in) {
	case "filesystem":
		return filesystem(ctx, in)
	case "sql":
		return sqlPreview(ctx, in)
	case "http":
		return httpPreview(in)
	default:
		return Report{Status: "ok", Kind: "none", Summary: "no mutating target"}
	}
}

// JSON encodes a report for the audit column.
func (r Report) JSON() string {
	b, err := json.Marshal(r)
	if err != nil {
		return `{"status":"error"}`
	}
	return string(b)
}

func kindOf(in Input) string {
	tool := strings.ToLower(in.Tool)
	switch tool {
	case "delete_file", "edit_file", "write_file", "move_file":
		return "filesystem"
	case "query", "execute_sql", "sql", "execute":
		return "sql"
	}
	if stmt := statement(in.Args); sqlVerb(stmt) != "" {
		return "sql"
	}
	if endpoint(in.Args) != "" {
		return "http"
	}
	if pathArg(in.Args) != "" && strings.Contains(tool, "file") {
		return "filesystem"
	}
	return "none"
}

func filesystem(ctx context.Context, in Input) Report {
	target := pathArg(in.Args)
	rep := Report{Status: "ok", Kind: "filesystem", Target: target}
	if target == "" {
		rep.Summary = "no path argument"
		return rep
	}
	root := in.Root
	if root == "" {
		rep.Status = "unconfigured"
		rep.Summary = "workspace is not configured"
		return rep
	}
	full := target
	if !filepath.IsAbs(full) {
		full = filepath.Join(root, target)
	}
	if st, err := os.Stat(full); err == nil && !st.IsDir() {
		rep.FileBytes = st.Size()
	}
	if ctx.Err() != nil {
		return Report{Status: "timeout", Kind: "filesystem", Target: target, Summary: "blast-radius timed out after 2s"}
	}
	rep.GitTracked, rep.GitDirty = gitState(ctx, root, full)
	base := filepath.Base(target)
	rep.Dependents = countRefs(ctx, root, full, base)
	if ctx.Err() != nil {
		return Report{Status: "timeout", Kind: "filesystem", Target: target, Summary: "blast-radius timed out after 2s", Dependents: rep.Dependents, FileBytes: rep.FileBytes}
	}
	rep.Summary = summaryFS(rep)
	return rep
}

func summaryFS(rep Report) string {
	tracked := "untracked"
	if rep.GitTracked {
		tracked = "git-tracked"
		if rep.GitDirty {
			tracked += ", dirty"
		}
	}
	return rep.Target + " " + tracked
}

func gitState(ctx context.Context, root, full string) (tracked, dirty bool) {
	if _, err := exec.LookPath("git"); err != nil {
		return false, false
	}
	ls := exec.CommandContext(ctx, "git", "-C", root, "ls-files", "--error-unmatch", "--", full)
	if err := ls.Run(); err == nil {
		tracked = true
	}
	st := exec.CommandContext(ctx, "git", "-C", root, "status", "--porcelain", "--", full)
	out, err := st.Output()
	if err == nil && len(bytesTrim(out)) > 0 {
		dirty = true
	}
	return tracked, dirty
}

func bytesTrim(b []byte) []byte {
	return []byte(strings.TrimSpace(string(b)))
}

func countRefs(ctx context.Context, root, full, base string) int {
	if base == "" || base == "." || base == "/" {
		return 0
	}
	needle := []byte(base)
	nFiles := 0
	hits := 0
	_ = filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil || ctx.Err() != nil || nFiles > 2000 {
			return filepath.SkipDir
		}
		if d.IsDir() {
			if path != root && skipDir(d.Name()) {
				return filepath.SkipDir
			}
			return nil
		}
		nFiles++
		if path == full {
			return nil
		}
		st, err := d.Info()
		if err != nil || st.Size() > 256*1024 || st.Size() == 0 {
			return nil
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return nil
		}
		if bytesContains(b, needle) {
			hits++
		}
		return nil
	})
	return hits
}

func skipDir(name string) bool {
	switch name {
	case ".git", "node_modules", "vendor", ".hg":
		return true
	default:
		return false
	}
}

func bytesContains(b, needle []byte) bool {
	return strings.Contains(string(b), string(needle))
}

func pathArg(args map[string]any) string {
	if args == nil {
		return ""
	}
	for _, key := range []string{"path", "file", "target", "destination"} {
		if s, ok := args[key].(string); ok && s != "" {
			return s
		}
	}
	return ""
}

func statement(args map[string]any) string {
	if args == nil {
		return ""
	}
	for _, key := range []string{"statement", "sql", "query"} {
		if s, ok := args[key].(string); ok {
			return strings.TrimSpace(s)
		}
	}
	return ""
}

func sqlVerb(stmt string) string {
	if stmt == "" {
		return ""
	}
	field := strings.ToLower(strings.Fields(stmt)[0])
	switch field {
	case "update", "delete", "drop", "alter":
		return field
	default:
		return ""
	}
}

func sqlPreview(ctx context.Context, in Input) Report {
	stmt := statement(in.Args)
	verb := sqlVerb(stmt)
	rep := Report{Status: "ok", Kind: "sql", Target: verb}
	if verb == "" {
		rep.Summary = "statement is not UPDATE, DELETE, DROP, or ALTER"
		return rep
	}
	if strings.Contains(stmt, ";") {
		rep.Status = "rejected"
		rep.Summary = "multiple statements are not previewed"
		return rep
	}
	if verb == "drop" || verb == "alter" {
		rep.Summary = verb + " is not executed; no row estimate"
		return rep
	}
	if strings.TrimSpace(in.SQLDSN) == "" {
		rep.Status = "unconfigured"
		rep.Summary = "no read-only SQL DSN configured"
		return rep
	}
	query, ok := countQuery(stmt)
	if !ok {
		rep.Status = "unconfigured"
		rep.Summary = "could not derive a read-only count"
		return rep
	}
	dsn := readOnlyDSN(in.SQLDSN)
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		rep.Status = "error"
		rep.Summary = "dsn open failed"
		return rep
	}
	defer db.Close()
	tx, err := db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		if ctx.Err() != nil {
			return Report{Status: "timeout", Kind: "sql", Summary: "blast-radius timed out after 2s"}
		}
		rep.Status = "error"
		rep.Summary = "read-only transaction failed"
		return rep
	}
	var n int
	err = tx.QueryRowContext(ctx, query).Scan(&n)
	_ = tx.Rollback()
	if err != nil {
		if ctx.Err() != nil {
			return Report{Status: "timeout", Kind: "sql", Summary: "blast-radius timed out after 2s"}
		}
		rep.Status = "error"
		rep.Summary = "count query failed"
		return rep
	}
	rep.AffectedRows = n
	rep.Summary = verb + " would affect rows"
	return rep
}

var (
	deleteFrom = regexp.MustCompile(`(?is)^delete\s+from\s+([A-Za-z0-9_."]+)\s*(where\s+.+)?$`)
	updateFrom = regexp.MustCompile(`(?is)^update\s+([A-Za-z0-9_."]+)\s+set\s+.+?\s+(where\s+.+)$`)
)

func countQuery(stmt string) (string, bool) {
	if m := deleteFrom.FindStringSubmatch(stmt); m != nil {
		q := "SELECT COUNT(*) FROM " + m[1]
		if strings.TrimSpace(m[2]) != "" {
			q += " " + strings.TrimSpace(m[2])
		}
		return q, true
	}
	if m := updateFrom.FindStringSubmatch(stmt); m != nil {
		return "SELECT COUNT(*) FROM " + m[1] + " " + strings.TrimSpace(m[2]), true
	}
	return "", false
}

func readOnlyDSN(dsn string) string {
	if strings.Contains(dsn, "mode=ro") {
		return dsn
	}
	if strings.HasPrefix(dsn, "file:") {
		if strings.Contains(dsn, "?") {
			return dsn + "&mode=ro"
		}
		return dsn + "?mode=ro"
	}
	return "file:" + dsn + "?mode=ro"
}

func endpoint(args map[string]any) string {
	if args == nil {
		return ""
	}
	for _, key := range []string{"url", "uri", "endpoint", "host"} {
		if s, ok := args[key].(string); ok && s != "" {
			return s
		}
	}
	return ""
}

func httpPreview(in Input) Report {
	target := endpoint(in.Args)
	env, prod := classifyEnv(target)
	return Report{
		Status:      "ok",
		Kind:        "http",
		Target:      target,
		Environment: env,
		Production:  prod,
		Summary:     "target looks like " + env,
	}
}

func classifyEnv(target string) (string, bool) {
	low := strings.ToLower(target)
	switch {
	case strings.Contains(low, "localhost") || strings.Contains(low, "127.0.0.1") || strings.Contains(low, "://[::1]"):
		return "local", false
	case strings.Contains(low, "staging") || strings.Contains(low, "stage.") || strings.Contains(low, ".stage"):
		return "staging", false
	case strings.Contains(low, "prod") || strings.Contains(low, "production") || strings.Contains(low, "payments") || strings.Contains(low, "live"):
		return "production", true
	default:
		return "unknown", false
	}
}
