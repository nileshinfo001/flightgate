// Package explain prints a stored decision without re-evaluating policy.
package explain

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/nileshmishra/flightgate/core/policy"
	"github.com/nileshmishra/flightgate/core/trace"
)

// Options selects one stored tool call.
type Options struct {
	Store      *trace.Store
	ID         string
	Last       bool
	LastDenied bool
	JSON       bool
}

// Result is the rendered explanation. Code is 0, 1 (not found), or 2 (ambiguous).
type Result struct {
	Text    string
	Warning string
	Code    int
}

type ruleSnap struct {
	Rules []policy.RuleEval `json:"rules"`
}

// Run loads one audit row and renders it.
func Run(opt Options) (Result, error) {
	if opt.Store == nil {
		return Result{Code: 2}, fmt.Errorf("database is required")
	}
	row, rows, err := selectRow(opt)
	if err != nil {
		return Result{}, err
	}
	if len(rows) > 1 {
		var b strings.Builder
		fmt.Fprintf(&b, "ambiguous id %q\n", opt.ID)
		for _, r := range rows {
			fmt.Fprintf(&b, "%s\t%s\t%s\t%s\n", r.ID, r.ToolName, strings.ToUpper(r.Decision), relTime(r.Timestamp))
		}
		if opt.JSON {
			text, err := jsonError("ambiguous", opt.ID, b.String())
			if err != nil {
				return Result{}, err
			}
			return Result{Text: text, Warning: b.String(), Code: 2}, nil
		}
		return Result{Text: b.String(), Code: 2}, nil
	}
	if row == nil {
		hint, err := opt.Store.RecentAudits(1)
		if err != nil {
			return Result{}, err
		}
		msg := fmt.Sprintf("no call found for %q", opt.ID)
		if opt.Last || opt.LastDenied {
			msg = "no matching call in the database"
		}
		if len(hint) == 1 {
			h := hint[0]
			msg += fmt.Sprintf("\nDid you mean %s (%s, %s)?", h.ID, h.ToolName, relTime(h.Timestamp))
		}
		if opt.JSON {
			text, err := jsonError("not_found", opt.ID, msg)
			if err != nil {
				return Result{}, err
			}
			return Result{Text: text, Warning: msg, Code: 1}, nil
		}
		return Result{Text: msg + "\n", Code: 1}, nil
	}
	warn := hashWarning(*row)
	if opt.JSON {
		text, err := renderJSON(*row, opt.Store)
		if err != nil {
			return Result{}, err
		}
		return Result{Text: text, Warning: warn, Code: 0}, nil
	}
	return Result{Text: renderText(*row, opt.Store), Warning: warn, Code: 0}, nil
}

func selectRow(opt Options) (*trace.AuditRecord, []trace.AuditRecord, error) {
	if opt.LastDenied {
		row, ok, err := opt.Store.LatestAudit(true)
		if err != nil || !ok {
			return nil, nil, err
		}
		return &row, nil, nil
	}
	if opt.Last {
		row, ok, err := opt.Store.LatestAudit(false)
		if err != nil || !ok {
			return nil, nil, err
		}
		return &row, nil, nil
	}
	id := strings.TrimSpace(opt.ID)
	if id == "" {
		return nil, nil, nil
	}
	exact, err := opt.Store.FindAudits(id, "")
	if err != nil {
		return nil, nil, err
	}
	exact = prefer(exact, id)
	if len(exact) == 1 {
		return &exact[0], nil, nil
	}
	if len(exact) > 1 {
		return nil, exact, nil
	}
	if strings.ContainsAny(id, "%_") {
		return nil, nil, nil
	}
	pref, err := opt.Store.FindAudits("", id)
	if err != nil {
		return nil, nil, err
	}
	if len(pref) == 1 {
		return &pref[0], nil, nil
	}
	if len(pref) > 1 {
		return nil, pref, nil
	}
	return nil, nil, nil
}

func prefer(rows []trace.AuditRecord, id string) []trace.AuditRecord {
	if len(rows) <= 1 {
		return rows
	}
	var one []trace.AuditRecord
	for _, r := range rows {
		if r.ID == id {
			one = append(one, r)
		}
	}
	if len(one) == 1 {
		return one
	}
	for _, r := range rows {
		if r.Direction == "request" {
			return []trace.AuditRecord{r}
		}
	}
	return rows[:1]
}

func hashWarning(row trace.AuditRecord) string {
	if row.PolicyFile == "" || row.PolicyHash == "" {
		return ""
	}
	b, err := os.ReadFile(row.PolicyFile)
	if err != nil {
		return ""
	}
	if policy.Hash(b) == row.PolicyHash {
		return ""
	}
	return "warning: policy file has changed since this call was recorded"
}

func renderText(row trace.AuditRecord, st *trace.Store) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Call: %s\n", callLabel(row))
	fmt.Fprintf(&b, "ID: %s\n", row.ID)
	fmt.Fprintf(&b, "Time: %s\n", row.Timestamp)
	fmt.Fprintf(&b, "Session: %s\n", row.SessionID)
	fmt.Fprintf(&b, "Policy File: %s\n", emptyDash(row.PolicyFile))
	if row.IsReplay {
		b.WriteString("[REPLAY - not live]\n")
	}
	if row.AuditOnly {
		b.WriteString("[AUDIT-ONLY - shadow mode]\n")
	}
	if warn := hashWarning(row); warn != "" {
		b.WriteString(warn + "\n")
	}
	b.WriteByte('\n')
	fmt.Fprintf(&b, "Decision: %s\n", strings.ToUpper(row.Decision))
	fmt.Fprintf(&b, "Rule: #%s - %s\n", emptyDash(row.RuleID), emptyDash(row.RuleName))
	fmt.Fprintf(&b, "Matched: %s\n", emptyDash(row.MatchedCondition))
	fmt.Fprintf(&b, "Action: %s\n", actionLabel(row))
	b.WriteByte('\n')
	fmt.Fprintf(&b, "Original Args:\n%s\n\n", prettyOrRaw(argsJSON(row.OriginalPayload)))
	red := redactedDisplay(row)
	fmt.Fprintf(&b, "Redacted Args:\n%s\n\n", red)
	fmt.Fprintf(&b, "What was sent upstream:\n%s\n\n", sentDisplay(row))
	fmt.Fprintf(&b, "Why:\n%s\n\n", whyText(row))
	fmt.Fprintf(&b, "How to fix / allow this:\n")
	for _, line := range suggestions(row, st) {
		fmt.Fprintf(&b, "- %s\n", line)
	}
	b.WriteString("\nRelated rules evaluated:\n")
	for _, line := range related(row) {
		fmt.Fprintf(&b, "- %s\n", line)
	}
	return b.String()
}

func renderJSON(row trace.AuditRecord, st *trace.Store) (string, error) {
	rules := json.RawMessage(`[]`)
	if strings.TrimSpace(row.RuleEvaluation) != "" {
		var snap ruleSnap
		if json.Unmarshal([]byte(row.RuleEvaluation), &snap) == nil && snap.Rules != nil {
			b, err := json.Marshal(snap.Rules)
			if err != nil {
				return "", err
			}
			rules = b
		} else if json.Valid([]byte(row.RuleEvaluation)) {
			rules = json.RawMessage(row.RuleEvaluation)
		}
	}
	server := ""
	if st != nil && row.SessionID != "" {
		name, err := st.ServerName(row.SessionID)
		if err != nil {
			return "", err
		}
		server = name
	}
	fixes := suggestions(row, st)
	fix := ""
	if len(fixes) > 0 {
		fix = fixes[0]
	}
	rep := map[string]any{
		"id":                row.ID,
		"session_id":        row.SessionID,
		"timestamp":         row.Timestamp,
		"policy_file":       row.PolicyFile,
		"policy_hash":       row.PolicyHash,
		"is_replay":         row.IsReplay,
		"audit_only":        row.AuditOnly,
		"decision":          strings.ToUpper(row.Decision),
		"rule_id":           row.RuleID,
		"rule_name":         row.RuleName,
		"tool_name":         row.ToolName,
		"server_name":       server,
		"reason":            whyText(row),
		"matched_condition": row.MatchedCondition,
		"original_args":     rawOrNil(argsJSON(row.OriginalPayload)),
		"redacted_args":     rawOrNil(redactedJSON(row)),
		"sent_args":         rawOrNil(sentJSON(row)),
		"blast_radius":      blastJSON(row.BlastRadiusJSON),
		"why":               whyText(row),
		"suggested_fix":     fix,
		"fix_suggestions":   fixes,
		"rule_evaluation":   rules,
	}
	b, err := json.MarshalIndent(rep, "", "  ")
	if err != nil {
		return "", err
	}
	return string(b) + "\n", nil
}

func jsonError(kind, id, reason string) (string, error) {
	rep := map[string]any{
		"error":         kind,
		"id":            id,
		"decision":      "",
		"rule_id":       "",
		"tool_name":     "",
		"server_name":   "",
		"reason":        reason,
		"redacted_args": nil,
		"blast_radius":  nil,
		"suggested_fix": "",
		"timestamp":     "",
	}
	b, err := json.MarshalIndent(rep, "", "  ")
	if err != nil {
		return "", err
	}
	return string(b) + "\n", nil
}

func blastJSON(raw string) any {
	raw = strings.TrimSpace(raw)
	if raw == "" || !json.Valid([]byte(raw)) {
		return nil
	}
	return json.RawMessage(raw)
}

func callLabel(row trace.AuditRecord) string {
	if row.ToolName != "" {
		return "tools/call " + row.ToolName
	}
	return row.Direction
}

func actionLabel(row trace.AuditRecord) string {
	switch strings.ToLower(row.Decision) {
	case "deny":
		if row.AuditOnly {
			return "would block, but shadow mode forwarded the original call"
		}
		return "blocked before upstream"
	case "approve":
		return "waiting for a local operator"
	case "redact":
		return "masked matching fields before forward"
	default:
		return "forwarded"
	}
}

func whyText(row trace.AuditRecord) string {
	name := row.RuleName
	if name == "" {
		name = row.RuleID
	}
	if name == "" {
		name = "default"
	}
	text := fmt.Sprintf("Rule %s won with %s because %s.", name, strings.ToUpper(emptyDecision(row.Decision)), emptyDash(row.Reason))
	if row.MatchedCondition != "" {
		text += " Matched " + row.MatchedCondition + "."
	}
	var later []string
	for _, r := range rulesOf(row) {
		if r.ShortCircuited {
			label := r.RuleName
			if label == "" {
				label = r.RuleID
			}
			later = append(later, label)
		}
	}
	if len(later) > 0 {
		text += " It preempted later rules: " + strings.Join(later, ", ") + "."
	}
	return text
}

func suggestions(row trace.AuditRecord, st *trace.Store) []string {
	switch strings.ToLower(row.Decision) {
	case "deny":
		extra := "Wait for the velocity window to pass, or raise velocity.limit on the winning rule, if this was a cap."
		if strings.Contains(strings.ToLower(row.MatchedCondition), "limit:") {
			extra = "Wait for the velocity window to close, or raise velocity.limit / window_seconds on rule " + row.RuleID + "."
		}
		return []string{
			"Put the exception inside the deny match with not. An allow rule cannot override a deny.",
			"Change the tool arguments so they fall outside the matched condition.",
			extra,
		}
	case "approve":
		id := row.ExchangeID
		if st != nil && row.ExchangeID != "" {
			if ap, ok, err := st.ApprovalForExchange(row.SessionID, row.ExchangeID); err == nil && ok {
				id = ap.ID
			}
		}
		if id == "" {
			id = row.ID
		}
		return []string{
			fmt.Sprintf("Run `flightgate approve %s` to let this call through. The gate expires after the rule timeout (default 120s) and then denies.", id),
			fmt.Sprintf("Run `flightgate deny %s` if the call should not proceed.", id),
			"Narrow the approve match if this tool should not stop for review every time.",
		}
	case "redact":
		pattern := "the matched pattern"
		for _, r := range rulesOf(row) {
			if r.Matched && len(r.Redactions) > 0 {
				pattern = r.Redactions[0].PatternName + " at " + r.Redactions[0].FieldPath
				break
			}
		}
		return []string{
			"Pattern " + pattern + " was masked. The upstream saw the replacement, not the secret.",
			"Remove the secret from the arguments if the tool truly needs a raw value. FlightGate will not forward it.",
			"Point the redact path at the specific field if a whole object was replaced.",
		}
	default:
		return []string{
			"No change is required. This call was allowed.",
			"Add a deny or approve rule if this tool should not stay open.",
			"Run flightgate policy test against a trace before tightening the file.",
		}
	}
}

func related(row trace.AuditRecord) []string {
	rules := rulesOf(row)
	if len(rules) == 0 {
		return []string{"rule evaluation was not recorded for this call"}
	}
	var lines []string
	for _, r := range rules {
		label := r.RuleID
		if r.RuleName != "" && r.RuleName != r.RuleID {
			label = r.RuleID + " (" + r.RuleName + ")"
		}
		switch {
		case r.ShortCircuited:
			lines = append(lines, "NOT EVALUATED (short-circuited) "+label)
		case r.Matched:
			lines = append(lines, "MATCH "+label+" "+strings.ToUpper(r.Decision))
		default:
			lines = append(lines, "NO MATCH "+label)
		}
	}
	return lines
}

func rulesOf(row trace.AuditRecord) []policy.RuleEval {
	if strings.TrimSpace(row.RuleEvaluation) == "" {
		return nil
	}
	var snap ruleSnap
	if json.Unmarshal([]byte(row.RuleEvaluation), &snap) == nil && snap.Rules != nil {
		return snap.Rules
	}
	var list []policy.RuleEval
	if json.Unmarshal([]byte(row.RuleEvaluation), &list) == nil {
		return list
	}
	return nil
}

func argsJSON(payload string) string {
	payload = strings.TrimSpace(payload)
	if payload == "" {
		return ""
	}
	var msg map[string]any
	if json.Unmarshal([]byte(payload), &msg) != nil {
		return payload
	}
	params, _ := msg["params"].(map[string]any)
	if params == nil {
		b, err := json.Marshal(msg)
		if err != nil {
			return payload
		}
		return string(b)
	}
	if args, ok := params["arguments"]; ok {
		b, err := json.Marshal(args)
		if err != nil {
			return payload
		}
		return string(b)
	}
	b, err := json.Marshal(params)
	if err != nil {
		return payload
	}
	return string(b)
}

func redactedJSON(row trace.AuditRecord) string {
	if strings.TrimSpace(row.RedactedPayload) == "" {
		return ""
	}
	orig := argsJSON(row.OriginalPayload)
	red := argsJSON(row.RedactedPayload)
	if orig == red {
		return ""
	}
	return red
}

func sentJSON(row trace.AuditRecord) string {
	if strings.EqualFold(row.Decision, "deny") && !row.AuditOnly {
		return ""
	}
	if strings.TrimSpace(row.SentPayload) == "" {
		return ""
	}
	return argsJSON(row.SentPayload)
}

func redactedDisplay(row trace.AuditRecord) string {
	raw := redactedJSON(row)
	if raw == "" {
		return "<none>"
	}
	return prettyOrRaw(raw)
}

func sentDisplay(row trace.AuditRecord) string {
	if strings.EqualFold(row.Decision, "deny") && !row.AuditOnly {
		return "<nothing - blocked before upstream>"
	}
	raw := sentJSON(row)
	if raw == "" {
		return "<nothing - blocked before upstream>"
	}
	return prettyOrRaw(raw)
}

func prettyOrRaw(s string) string {
	if s == "" {
		return "<none>"
	}
	var buf bytes.Buffer
	if json.Indent(&buf, []byte(s), "", "  ") == nil {
		return buf.String()
	}
	return s
}

func rawOrNil(s string) any {
	if strings.TrimSpace(s) == "" || !json.Valid([]byte(s)) {
		if strings.TrimSpace(s) == "" {
			return nil
		}
		return s
	}
	return json.RawMessage(s)
}

func emptyDash(s string) string {
	if strings.TrimSpace(s) == "" {
		return "-"
	}
	return s
}

func emptyDecision(s string) string {
	if s == "" {
		return "ALLOW"
	}
	return s
}

func relTime(ts string) string {
	t, err := time.Parse(time.RFC3339Nano, ts)
	if err != nil {
		return ts
	}
	d := time.Since(t)
	if d < 0 {
		d = 0
	}
	switch {
	case d < time.Minute:
		return fmt.Sprintf("%ds ago", int(d.Seconds()))
	case d < time.Hour:
		return fmt.Sprintf("%dm ago", int(d.Minutes()))
	case d < 48*time.Hour:
		return fmt.Sprintf("%dh ago", int(d.Hours()))
	default:
		return fmt.Sprintf("%dd ago", int(d.Hours()/24))
	}
}
