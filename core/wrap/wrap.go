// Package wrap rewrites local MCP client configs so each server starts under FlightGate.
package wrap

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// Detect returns the first MCP config that exists.
func Detect() (string, error) {
	cands := []string{
		filepath.Join(".cursor", "mcp.json"),
		filepath.Join(".vscode", "mcp.json"),
	}
	if home, err := os.UserHomeDir(); err == nil {
		cands = append(cands,
			filepath.Join(home, ".cursor", "mcp.json"),
			filepath.Join(home, "Library", "Application Support", "Claude", "claude_desktop_config.json"),
		)
	}
	for _, c := range cands {
		st, err := os.Stat(c)
		if err == nil && !st.IsDir() {
			return c, nil
		}
	}
	return "", fmt.Errorf("no MCP config found; pass --config")
}

// Wrap backs up path and points selected servers at flightgate proxy.
func Wrap(path, policyPath string, all bool, names []string) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	abs, err := filepath.Abs(policyPath)
	if err != nil {
		return err
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	changed, err := rewrite(doc, abs, all, names)
	if err != nil {
		return err
	}
	if !changed {
		return nil
	}
	if err := backup(path, raw); err != nil {
		return err
	}
	side := path + ".flightgate-orig"
	if _, err := os.Stat(side); err != nil {
		if err := os.WriteFile(side, raw, 0o600); err != nil {
			return err
		}
	}
	out, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return err
	}
	out = append(out, '\n')
	return os.WriteFile(path, out, 0o600)
}

// Server is one MCP command that wrap would rewrite.
type Server struct {
	Name    string
	Command string
	Args    []string
}

// Selected lists servers that Wrap would rewrite.
func Selected(path string, all bool, names []string) ([]Server, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	_, servers, err := serverMap(doc)
	if err != nil {
		return nil, err
	}
	want := map[string]bool{}
	for _, n := range names {
		want[n] = true
	}
	if !all && len(want) == 0 {
		all = true
	}
	var out []Server
	for name, raw := range servers {
		if !all && !want[name] {
			continue
		}
		box, ok := raw.(map[string]any)
		if !ok || wrapped(box) {
			continue
		}
		cmd, _ := box["command"].(string)
		if cmd == "" {
			continue
		}
		out = append(out, Server{Name: name, Command: cmd, Args: stringArgs(box["args"])})
	}
	return out, nil
}

// Unwrap restores the original file from the sidecar written by Wrap.
func Unwrap(path string) error {
	side := path + ".flightgate-orig"
	raw, err := os.ReadFile(side)
	if err != nil {
		raw, err = newestBackup(path)
		if err != nil {
			return fmt.Errorf("no FlightGate backup for %s", path)
		}
	}
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		return err
	}
	_ = os.Remove(side)
	return nil
}

func rewrite(doc map[string]any, policyPath string, all bool, names []string) (bool, error) {
	key, servers, err := serverMap(doc)
	if err != nil {
		return false, err
	}
	want := map[string]bool{}
	for _, n := range names {
		want[n] = true
	}
	if !all && len(want) == 0 {
		all = true
	}
	changed := false
	for name, raw := range servers {
		if !all && !want[name] {
			continue
		}
		box, ok := raw.(map[string]any)
		if !ok {
			return false, fmt.Errorf("server %s is not an object", name)
		}
		if wrapped(box) {
			continue
		}
		cmd, _ := box["command"].(string)
		if cmd == "" {
			return false, fmt.Errorf("server %s has no command", name)
		}
		args := stringArgs(box["args"])
		next := []any{"proxy", "--policy", policyPath, "--", cmd}
		for _, a := range args {
			next = append(next, a)
		}
		box["command"] = "flightgate"
		box["args"] = next
		servers[name] = box
		changed = true
	}
	doc[key] = servers
	return changed, nil
}

func serverMap(doc map[string]any) (string, map[string]any, error) {
	for _, key := range []string{"mcpServers", "servers"} {
		raw, ok := doc[key]
		if !ok {
			continue
		}
		box, ok := raw.(map[string]any)
		if !ok {
			return "", nil, fmt.Errorf("%s is not an object", key)
		}
		return key, box, nil
	}
	return "", nil, fmt.Errorf("config has no mcpServers object")
}

func wrapped(box map[string]any) bool {
	cmd, _ := box["command"].(string)
	if cmd != "flightgate" {
		return false
	}
	args := stringArgs(box["args"])
	return len(args) > 0 && args[0] == "proxy"
}

func stringArgs(v any) []string {
	switch t := v.(type) {
	case []any:
		out := make([]string, 0, len(t))
		for _, item := range t {
			s, ok := item.(string)
			if ok {
				out = append(out, s)
			}
		}
		return out
	case []string:
		return t
	default:
		return nil
	}
}

func backup(path string, raw []byte) error {
	name := path + ".bak." + time.Now().UTC().Format("20060102T150405Z")
	return os.WriteFile(name, raw, 0o600)
}

func newestBackup(path string) ([]byte, error) {
	matches, err := filepath.Glob(path + ".bak.*")
	if err != nil || len(matches) == 0 {
		return nil, fmt.Errorf("missing backup")
	}
	best := matches[0]
	var bestTime time.Time
	for _, m := range matches {
		st, err := os.Stat(m)
		if err != nil {
			continue
		}
		if st.ModTime().After(bestTime) {
			best = m
			bestTime = st.ModTime()
		}
	}
	b, err := os.ReadFile(best)
	if err != nil {
		return nil, err
	}
	if !bytes.Contains(b, []byte("{")) {
		return nil, fmt.Errorf("backup is empty")
	}
	return b, nil
}
