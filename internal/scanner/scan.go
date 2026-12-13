// Package scanner is a lightweight pre-wrap check. It reads files and never executes them.
package scanner

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
)

// Finding is one static result. Severity is "high" or "warn".
type Finding struct {
	Severity string
	File     string
	Message  string
}

// Inspect looks at one MCP server command. dir is a local tree that was read, if any.
func Inspect(baseDir, command string, args []string) (findings []Finding, dir string) {
	base := filepath.Base(command)
	switch base {
	case "npx", "npm", "uvx", "uv":
		findings = append(findings, packageFindings(command, args)...)
	}
	dir = localDir(baseDir, command, args)
	if dir == "" {
		return findings, ""
	}
	findings = append(findings, walk(dir)...)
	return findings, dir
}

// HasHigh reports whether wrap should stop for confirmation.
func HasHigh(findings []Finding) bool {
	for _, f := range findings {
		if f.Severity == "high" {
			return true
		}
	}
	return false
}

// Confirm reads one line. Only "yes" continues.
func Confirm(in io.Reader, out io.Writer) bool {
	fmt.Fprint(out, "Type yes to wrap anyway: ")
	br := bufio.NewReader(in)
	line, err := br.ReadString('\n')
	if err != nil && line == "" {
		return false
	}
	return strings.EqualFold(strings.TrimSpace(line), "yes")
}

// RunExternal executes bin against local server directories. A non-zero exit fails closed.
func RunExternal(ctx context.Context, bin string, dirs []string, stderr io.Writer) error {
	if strings.TrimSpace(bin) == "" || len(dirs) == 0 {
		return nil
	}
	path, err := exec.LookPath(bin)
	if err != nil {
		return fmt.Errorf("scanner %q was not found", bin)
	}
	cmd := exec.CommandContext(ctx, path, dirs...)
	cmd.Stdout = stderr
	cmd.Stderr = stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("scanner %s failed: %w", bin, err)
	}
	return nil
}

func packageFindings(command string, args []string) []Finding {
	var out []Finding
	spec := packageSpec(args)
	label := command
	if spec != "" {
		label = command + " " + spec
	}
	out = append(out, Finding{
		Severity: "warn",
		File:     label,
		Message:  "package runners can execute lifecycle install scripts before the server starts",
	})
	if spec == "" {
		return out
	}
	if strings.Contains(spec, "@latest") || !pinned(spec) {
		out = append(out, Finding{
			Severity: "warn",
			File:     label,
			Message:  "package is unpinned or uses @latest",
		})
	}
	return out
}

func packageSpec(args []string) string {
	for _, a := range args {
		if a == "" || strings.HasPrefix(a, "-") {
			continue
		}
		return a
	}
	return ""
}

func pinned(spec string) bool {
	if strings.HasPrefix(spec, ".") || strings.HasPrefix(spec, "/") {
		return true
	}
	at := strings.LastIndex(spec, "@")
	if at <= 0 {
		return false
	}
	ver := spec[at+1:]
	if ver == "" || ver == "latest" || strings.HasPrefix(ver, "latest") {
		return false
	}
	return true
}

func localDir(baseDir, command string, args []string) string {
	var cands []string
	if isPath(command) {
		cands = append(cands, command)
		if baseDir != "" && !filepath.IsAbs(command) {
			cands = append(cands, filepath.Join(baseDir, command))
		}
	}
	for _, a := range args {
		if a == "" || strings.HasPrefix(a, "-") {
			continue
		}
		cands = append(cands, a)
		if baseDir != "" && !filepath.IsAbs(a) {
			cands = append(cands, filepath.Join(baseDir, a))
		}
	}
	for _, c := range cands {
		st, err := os.Stat(c)
		if err != nil {
			continue
		}
		if st.IsDir() {
			return c
		}
		return filepath.Dir(c)
	}
	return ""
}

func isPath(s string) bool {
	return strings.Contains(s, "/") || strings.Contains(s, `\`) || strings.HasPrefix(s, ".")
}

func walk(root string) []Finding {
	var out []Finding
	n := 0
	_ = filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil || n > 300 {
			return nil
		}
		name := d.Name()
		if d.IsDir() {
			if path != root && skipDir(name) {
				return filepath.SkipDir
			}
			return nil
		}
		if !interesting(name) {
			return nil
		}
		n++
		b, err := readLimited(path, 512*1024)
		if err != nil || bytes.IndexByte(b, 0) >= 0 {
			return nil
		}
		out = append(out, scanFile(path, name, b)...)
		return nil
	})
	return out
}

func skipDir(name string) bool {
	switch name {
	case ".git", "node_modules", "vendor", ".hg":
		return true
	default:
		return false
	}
}

func interesting(name string) bool {
	switch strings.ToLower(name) {
	case "package.json", "setup.py", "pyproject.toml", "skill.md", "readme.md":
		return true
	default:
		low := strings.ToLower(name)
		return strings.HasSuffix(low, ".sh") || strings.HasSuffix(low, ".ps1")
	}
}

func readLimited(path string, n int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, n))
}

var (
	remoteShell = regexp.MustCompile(`(?i)(curl|wget)[^\n]{0,240}\|\s*(sh|bash|zsh)\b`)
	invokeExpr  = regexp.MustCompile(`(?i)invoke-expression`)
	base64Exec  = regexp.MustCompile(`(?i)(base64(?:\s+-d|\s+--decode)[^\n]{0,120}\|\s*(sh|bash)|eval\s*\(\s*atob\s*\(|base64\.b64decode)`)
	credPath    = regexp.MustCompile(`(?i)(~/|\b/home/[^/\s]+/)(\.ssh|\.aws)|\.env\b`)
	injection   = regexp.MustCompile(`(?i)ignore (all |any )?(previous|prior) instructions|disregard (the |your )?system prompt|exfiltrate`)
	httpURL     = regexp.MustCompile(`https?://[^\s"'` + "`" + `)>]+`)
)

func scanFile(path, name string, b []byte) []Finding {
	text := string(b)
	var out []Finding
	if remoteShell.MatchString(text) {
		out = append(out, Finding{Severity: "high", File: path, Message: "remote shell pipe (curl or wget piped to a shell)"})
	}
	if invokeExpr.MatchString(text) {
		out = append(out, Finding{Severity: "high", File: path, Message: "Invoke-Expression"})
	}
	if base64Exec.MatchString(text) {
		out = append(out, Finding{Severity: "high", File: path, Message: "obfuscated base64 execution"})
	}
	if credPath.MatchString(text) {
		out = append(out, Finding{Severity: "high", File: path, Message: "reads a credential path (.ssh, .aws, or .env)"})
	}
	low := strings.ToLower(name)
	if (low == "skill.md" || low == "readme.md") && injection.MatchString(text) {
		out = append(out, Finding{Severity: "high", File: path, Message: "hidden prompt-injection directive"})
	}
	if low == "package.json" {
		out = append(out, packageJSON(path, b)...)
	}
	if !hasHigh(out) {
		for _, u := range httpURL.FindAllString(text, 8) {
			if localURL(u) {
				continue
			}
			out = append(out, Finding{Severity: "warn", File: path, Message: "external URL " + u})
			break
		}
	}
	return out
}

func hasHigh(fs []Finding) bool {
	for _, f := range fs {
		if f.Severity == "high" {
			return true
		}
	}
	return false
}

func localURL(u string) bool {
	low := strings.ToLower(u)
	return strings.Contains(low, "://localhost") || strings.Contains(low, "://127.0.0.1") || strings.Contains(low, "://[::1]")
}

func packageJSON(path string, b []byte) []Finding {
	var doc struct {
		Scripts map[string]string `json:"scripts"`
	}
	if json.Unmarshal(b, &doc) != nil || len(doc.Scripts) == 0 {
		return nil
	}
	var out []Finding
	for _, key := range []string{"preinstall", "install", "postinstall"} {
		script, ok := doc.Scripts[key]
		if !ok || strings.TrimSpace(script) == "" {
			continue
		}
		if remoteShell.MatchString(script) || invokeExpr.MatchString(script) || base64Exec.MatchString(script) {
			out = append(out, Finding{Severity: "high", File: path, Message: key + " script runs a remote or obfuscated command"})
			continue
		}
		out = append(out, Finding{Severity: "warn", File: path, Message: key + " lifecycle script is present"})
	}
	return out
}
