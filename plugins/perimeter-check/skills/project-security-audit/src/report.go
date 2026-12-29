package main

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

//go:embed report.html
var reportHTML string

type Annotation struct {
	Finding    string   `json:"finding"`
	Assessment string   `json:"assessment"`
	Text       string   `json:"text"`
	Fix        []string `json:"fix,omitempty"`
	Sources    []Source `json:"sources,omitempty"`
}

type Manual struct {
	ID       string   `json:"id,omitempty"`
	Title    string   `json:"title"`
	Severity string   `json:"severity"`
	CWE      int      `json:"cwe,omitempty"`
	File     string   `json:"file"`
	Line     int      `json:"line"`
	Quote    string   `json:"quote"`
	How      string   `json:"how"`
	Why      string   `json:"why"`
	Fix      []string `json:"fix"`
	Verify   string   `json:"verify"`
	Sources  []Source `json:"sources,omitempty"`
}

type Notes struct {
	Project     string       `json:"project"`
	Reviewer    string       `json:"reviewer"`
	Summary     string       `json:"summary"`
	Annotations []Annotation `json:"annotations"`
	Manual      []Manual     `json:"manual_findings"`
	Gaps        []string     `json:"gaps"`
}

var assessments = map[string]bool{"confirmed": true, "likely-false-positive": true, "needs-human": true, "context": true}

// loadNotes accepts the reviewer's commentary but refuses anything it can prove is wrong.
func loadNotes(path string, ev Evidence, root string) (*Notes, []string) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, []string{err.Error()}
	}
	var n Notes
	d := json.NewDecoder(strings.NewReader(string(b)))
	d.DisallowUnknownFields()
	if err := d.Decode(&n); err != nil {
		return nil, []string{"notes file: " + err.Error()}
	}
	var bad []string
	ids := map[string]bool{}
	for _, f := range ev.Findings {
		ids[f.ID] = true
	}
	src := func(where string, ss []Source) {
		for _, s := range ss {
			if !strings.HasPrefix(s.URL, "https://") || s.Title == "" {
				bad = append(bad, where+": every source needs a title and an https address")
			}
		}
	}
	for i, a := range n.Annotations {
		w := fmt.Sprintf("annotation %d (%s)", i+1, a.Finding)
		if !ids[a.Finding] {
			bad = append(bad, w+": no finding has that ID")
		}
		if !assessments[a.Assessment] {
			bad = append(bad, w+": assessment must be confirmed, likely-false-positive, needs-human or context")
		}
		if len(a.Text) < 20 {
			bad = append(bad, w+": text must explain the reasoning")
		}
		src(w, a.Sources)
	}
	for i := range n.Manual {
		m := &n.Manual[i]
		w := fmt.Sprintf("manual finding %d (%s)", i+1, m.Title)
		m.ID = "REVIEW-" + shortID(m.File, m.Title)[:6]
		if _, ok := sevRank[m.Severity]; !ok {
			bad = append(bad, w+": bad severity")
		}
		if m.Title == "" || m.How == "" || m.Why == "" || len(m.Fix) == 0 || m.Verify == "" {
			bad = append(bad, w+": title, how, why, fix and verify are all required")
		}
		src(w, m.Sources)
		if m.CWE != 0 {
			if cweNames[fmt.Sprint(m.CWE)] == "" {
				bad = append(bad, w+": unknown CWE number")
			} else {
				m.Sources = append(m.Sources, cweSource(m.CWE))
			}
		}
		if len(m.Sources) == 0 {
			bad = append(bad, w+": needs a CWE number or a source")
		}
		if why := checkQuote(root, m); why != "" {
			bad = append(bad, w+": "+why)
		}
		m.Quote = redact(m.Quote)
	}
	return &n, bad
}

func checkQuote(root string, m *Manual) string {
	q := strings.TrimSpace(m.Quote)
	if len(q) < 8 {
		return "quote at least 8 characters of the code"
	}
	if !filepath.IsLocal(m.File) {
		return "file must be a path inside the project"
	}
	b, err := os.ReadFile(filepath.Join(root, m.File))
	if err != nil {
		return "the file could not be read"
	}
	ls := strings.Split(string(b), "\n")
	for i := m.Line - 3; i <= m.Line+1; i++ {
		if i >= 0 && i < len(ls) && strings.Contains(strings.Join(strings.Fields(ls[i]), " "), strings.Join(strings.Fields(q), " ")) {
			m.Line = i + 1
			return ""
		}
	}
	return fmt.Sprintf("the quoted text is not within two lines of %s:%d", m.File, m.Line)
}

type Resolved struct {
	ID       string `json:"id"`
	Title    string `json:"title"`
	Severity string `json:"severity"`
	Outcome  string `json:"outcome"` // fixed or not-retested
	Reason   string `json:"reason"`
}

type Comparison struct {
	When   string     `json:"when"`
	Items  []Resolved `json:"items"`
	NewIDs []string   `json:"new_ids"`
}

// compare only calls something fixed when the same check ran again, over the same ground, and found nothing.
func compare(old, now Evidence) *Comparison {
	cmp := &Comparison{When: old.Finished, NewIDs: []string{}, Items: []Resolved{}}
	st := map[string]Check{}
	for _, c := range now.Checks {
		st[c.Rule] = c
	}
	ran := map[string]bool{"engine": true}
	for _, t := range now.Tools {
		ran[t.Name] = ran[t.Name] || t.Status == "ran"
	}
	cur, prev := map[string]bool{}, map[string]bool{}
	for _, f := range now.Findings {
		cur[f.ID] = true
	}
	subset := func(a, b []string) bool {
		for _, x := range a {
			if !contains(b, x) {
				return false
			}
		}
		return true
	}
	samePath := old.Options.Path == now.Options.Path && subset(now.Options.ExtraSkip, old.Options.ExtraSkip)
	for _, f := range old.Findings {
		prev[f.ID] = true
		if cur[f.ID] {
			continue
		}
		r := Resolved{ID: f.ID, Title: f.Title, Severity: f.Severity, Outcome: "fixed", Reason: "The same check ran again and no longer finds it."}
		no := func(s string) { r.Outcome, r.Reason = "not-retested", s }
		k := st[f.Rule]
		for _, by := range f.DetectedBy {
			if !ran[by] {
				no(by + " found this before and did not run this time.")
			}
		}
		if k.Status == "skipped" || k.Status == "error" || k.Status == "" {
			no("The check did not complete this time: " + k.Reason)
		}
		switch f.Area {
		case "web":
			if !subset(old.Options.URLs, now.Options.URLs) || !subset(old.Options.NetHosts, now.Options.NetHosts) {
				no("The earlier scan covered addresses that this one did not.")
			}
		case "active":
			no("The active test has to be repeated to show this is fixed.")
			if len(now.ActiveTargets) > 0 && len(now.ActiveTargets) >= len(old.ActiveTargets) && ran["zap"] {
				r.Outcome, r.Reason = "fixed", "The active test ran again and no longer reports it."
			}
		case "host", "runtime":
			if old.Hostname != now.Hostname {
				no("The earlier scan ran on a different machine.")
			}
		default:
			if !samePath {
				no("The two scans covered different folders.")
			}
			if !subset(old.Options.Images, now.Options.Images) {
				no("The earlier scan covered images that this one did not.")
			}
		}
		cmp.Items = append(cmp.Items, r)
	}
	for _, f := range now.Findings {
		if !prev[f.ID] {
			cmp.NewIDs = append(cmp.NewIDs, f.ID)
		}
	}
	sort.SliceStable(cmp.Items, func(i, j int) bool { return cmp.Items[i].Outcome < cmp.Items[j].Outcome })
	return cmp
}

func writeReport(evPath, notesPath, basePath, root, out string) error {
	ev, seal, err := readSealed(evPath)
	if err != nil {
		return err
	}
	if root == "" {
		root = ev.Options.Path
	}
	p := map[string]any{"evidence": ev, "seal": seal, "generated": time.Now().UTC().Format(time.RFC3339), "project": filepath.Base(ev.Options.Path)}
	if notesPath != "" {
		n, bad := loadNotes(notesPath, ev, root)
		if len(bad) > 0 {
			return fmt.Errorf("the notes file was refused:\n  - %s", strings.Join(bad, "\n  - "))
		}
		if n.Project != "" {
			p["project"] = n.Project
		}
		p["notes"] = n
	}
	if basePath != "" {
		old, _, err := readSealed(basePath)
		if err != nil {
			return err
		}
		p["comparison"] = compare(old, ev)
	}
	b, err := json.Marshal(p) // escapes <, > and &, so scanned text cannot break out of the script block
	if err != nil {
		return err
	}
	if err := os.WriteFile(out, []byte(strings.Replace(reportHTML, "/*__DATA__*/null", string(b), 1)), 0o600); err != nil {
		return err
	}
	fmt.Printf("Report written to %s\nEvidence seal: %s\n", out, seal)
	return nil
}
