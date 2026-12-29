package main

import (
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

const engineVersion = "1.0.0"
const schemaVersion = 1

//go:embed rules.yaml
var rulesYAML []byte

//go:embed sources.yaml
var sourcesYAML []byte

//go:embed cwe.json
var cweJSON []byte

type Source struct {
	Title string `json:"title" yaml:"title"`
	URL   string `json:"url" yaml:"url"`
}

type Pattern struct {
	Ext  []string `yaml:"ext"`
	RE   string   `yaml:"re"`
	Not  string   `yaml:"not"`
	re   *regexp.Regexp
	not  *regexp.Regexp
	exts map[string]bool
}

type Rule struct {
	ID         string     `yaml:"id"`
	Area       string     `yaml:"area"`
	Title      string     `yaml:"title"`
	Severity   string     `yaml:"severity"`
	Confidence string     `yaml:"confidence"`
	CWE        int        `yaml:"cwe"`
	Tool       string     `yaml:"tool"`
	Why        string     `yaml:"why"`
	Fix        []string   `yaml:"fix"`
	Verify     string     `yaml:"verify"`
	SourceKeys []string   `yaml:"sources"`
	Patterns   []*Pattern `yaml:"patterns"`
	sources    []Source
}

type Location struct {
	ID      string   `json:"id"`
	Where   string   `json:"where"`
	Line    int      `json:"line,omitempty"`
	Excerpt string   `json:"excerpt,omitempty"`
	Detail  string   `json:"detail,omitempty"`
	Test    bool     `json:"test_path,omitempty"`
	Refs    []string `json:"refs,omitempty"`
}

type Finding struct {
	ID           string     `json:"id"`
	Rule         string     `json:"rule"`
	Area         string     `json:"area"`
	Title        string     `json:"title"`
	Severity     string     `json:"severity"`
	SeverityNote string     `json:"severity_note,omitempty"`
	Confidence   string     `json:"confidence"`
	CWE          int        `json:"cwe"`
	DetectedBy   []string   `json:"detected_by"`
	Method       string     `json:"method"`
	Why          string     `json:"why"`
	Fix          []string   `json:"fix"`
	Verify       string     `json:"verify"`
	Sources      []Source   `json:"sources"`
	Locations    []Location `json:"locations"`
}

type Check struct {
	Rule     string `json:"rule"`
	Area     string `json:"area"`
	Title    string `json:"title"`
	Status   string `json:"status"` // fail, pass, not-applicable, skipped, error
	Reason   string `json:"reason,omitempty"`
	Examined int    `json:"examined"`
}

type ToolRun struct {
	Name      string `json:"name"`
	Status    string `json:"status"` // ran, skipped, error
	Version   string `json:"version,omitempty"`
	SHA256    string `json:"sha256,omitempty"`
	Command   string `json:"command,omitempty"`
	ExitCode  int    `json:"exit_code"`
	OutputSHA string `json:"output_sha256,omitempty"`
	Reason    string `json:"reason,omitempty"`
	Results   int    `json:"results"`
}

type Options struct {
	Path      string   `json:"path"`
	Host      bool     `json:"host"`
	Docker    bool     `json:"docker"`
	URLs      []string `json:"urls,omitempty"`
	NetHosts  []string `json:"net_hosts,omitempty"`
	Images    []string `json:"images,omitempty"`
	NoTools   bool     `json:"no_tools"`
	Offline   bool     `json:"offline"`
	ExtraSkip []string `json:"exclude,omitempty"`
}

type Evidence struct {
	Schema        int       `json:"schema"`
	Engine        string    `json:"engine_version"`
	EngineSHA     string    `json:"engine_sha256"`
	RulesSHA      string    `json:"rules_sha256"`
	Started       string    `json:"started_at"`
	Finished      string    `json:"finished_at"`
	Hostname      string    `json:"hostname"`
	Platform      string    `json:"platform"`
	RunAsRoot     bool      `json:"run_as_root"`
	InContainer   bool      `json:"in_container"`
	Options       Options   `json:"options"`
	GitCommit     string    `json:"git_commit,omitempty"`
	GitDirty      bool      `json:"git_dirty,omitempty"`
	TreeSHA       string    `json:"tree_sha256"`
	FilesSeen     int       `json:"files_seen"`
	FilesRead     int       `json:"files_read"`
	SkippedDirs   []string  `json:"skipped_dirs,omitempty"`
	SkippedFiles  []string  `json:"skipped_files,omitempty"`
	Checks        []Check   `json:"checks"`
	Tools         []ToolRun `json:"tools"`
	Findings      []Finding `json:"findings"`
	Warnings      []string  `json:"warnings,omitempty"`
	ActiveTargets []string  `json:"active_targets,omitempty"`
}

type Sealed struct {
	Evidence Evidence `json:"evidence"`
	Seal     string   `json:"seal"`
}

var rules []*Rule
var ruleByID = map[string]*Rule{}
var cweNames map[string]string
var sevRank = map[string]int{"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
var sevNames = []string{"critical", "high", "medium", "low", "info"}

func sha(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }

func fileSHA(p string) string {
	b, err := os.ReadFile(p)
	if err != nil {
		return ""
	}
	return sha(b)
}

func cweSource(n int) Source {
	return Source{Title: fmt.Sprintf("CWE-%d: %s", n, cweNames[fmt.Sprint(n)]), URL: fmt.Sprintf("https://cwe.mitre.org/data/definitions/%d.html", n)}
}

func loadRules() error {
	src := map[string]Source{}
	if err := yaml.Unmarshal(sourcesYAML, &src); err != nil {
		return err
	}
	if err := json.Unmarshal(cweJSON, &cweNames); err != nil {
		return err
	}
	if err := yaml.Unmarshal(rulesYAML, &rules); err != nil {
		return err
	}
	for _, r := range rules {
		if ruleByID[r.ID] != nil {
			return fmt.Errorf("duplicate rule %s", r.ID)
		}
		ruleByID[r.ID] = r
		if _, ok := sevRank[r.Severity]; !ok {
			return fmt.Errorf("%s: bad severity", r.ID)
		}
		if cweNames[fmt.Sprint(r.CWE)] == "" {
			return fmt.Errorf("%s: unknown CWE", r.ID)
		}
		for _, k := range r.SourceKeys {
			s, ok := src[k]
			if !ok {
				return fmt.Errorf("%s: unknown source %s", r.ID, k)
			}
			r.sources = append(r.sources, s)
		}
		r.sources = append(r.sources, cweSource(r.CWE))
		for _, p := range r.Patterns {
			var err error
			if p.re, err = regexp.Compile(p.RE); err != nil {
				return fmt.Errorf("%s: %v", r.ID, err)
			}
			if p.Not != "" {
				if p.not, err = regexp.Compile(p.Not); err != nil {
					return fmt.Errorf("%s: %v", r.ID, err)
				}
			}
			p.exts = map[string]bool{}
			for _, e := range p.Ext {
				p.exts[e] = true
			}
		}
	}
	return nil
}

// ---- collector ----

type collector struct {
	ev         *Evidence
	byKey      map[string]*Finding
	order      []string
	examined   map[string]int
	skip       map[string]string // rule -> reason
	errs       map[string]string
	seenLoc    map[string]bool
	localFiles map[string]bool
}

func newCollector(ev *Evidence) *collector {
	return &collector{ev: ev, byKey: map[string]*Finding{}, examined: map[string]int{}, skip: map[string]string{}, errs: map[string]string{}, seenLoc: map[string]bool{}, localFiles: map[string]bool{}}
}

func (c *collector) saw(n int, ids ...string) {
	for _, id := range ids {
		if ruleByID[id] == nil {
			panic("unknown rule " + id)
		}
		c.examined[id] += n
	}
}

func (c *collector) skipArea(area, reason string) {
	for _, r := range rules {
		if r.Area == area && r.Tool == "" {
			c.skip[r.ID] = reason
		}
	}
}

func shortID(parts ...string) string { return sha([]byte(strings.Join(parts, "\x00")))[:10] }

// add records one location under a rule. key separates findings of one rule (for example one per package).
func (c *collector) add(rule, key string, loc Location, by, method string) *Finding {
	r := ruleByID[rule]
	if r == nil {
		panic("unknown rule " + rule)
	}
	loc.Excerpt = clip(redact(loc.Excerpt), 240)
	loc.Detail = clip(redact(loc.Detail), 700)
	loc.ID = shortID(rule, key, loc.Where, strings.TrimSpace(loc.Excerpt), loc.Detail)
	if strings.HasPrefix(rule, "SEC-") || loc.Excerpt == "" && loc.Detail == "" {
		loc.ID = shortID(rule, key, loc.Where, loc.Excerpt, loc.Detail)
	}
	fk := rule + "|" + key
	f := c.byKey[fk]
	if f == nil {
		f = &Finding{ID: rule, Rule: rule, Area: r.Area, Title: r.Title, Severity: r.Severity, Confidence: r.Confidence, CWE: r.CWE, Method: method, Why: r.Why, Fix: append([]string{}, r.Fix...), Verify: r.Verify, Sources: append([]Source{}, r.sources...)}
		if key != "" {
			f.ID = rule + "-" + shortID(key)[:6]
		}
		c.byKey[fk] = f
		c.order = append(c.order, fk)
	}
	if !contains(f.DetectedBy, by) {
		f.DetectedBy = append(f.DetectedBy, by)
	}
	lk := fk + "|" + loc.ID + fmt.Sprint(loc.Line)
	if c.seenLoc[lk] {
		return f
	}
	c.seenLoc[lk] = true
	f.Locations = append(f.Locations, loc)
	return f
}

func (c *collector) finish() {
	// empty lists must be written as [], because the report page walks them
	if c.ev.Findings == nil {
		c.ev.Findings = []Finding{}
	}
	if c.ev.Tools == nil {
		c.ev.Tools = []ToolRun{}
	}
	failed := map[string]bool{}
	for _, k := range c.order {
		f := c.byKey[k]
		allTest := true
		for _, l := range f.Locations {
			if !l.Test {
				allTest = false
			}
		}
		if allTest && !strings.HasPrefix(f.SeverityNote, "Lowered") && f.Severity != "info" && f.Severity != "low" && !strings.HasPrefix(f.Rule, "DEP-") {
			was := f.Severity
			f.Severity = sevNames[sevRank[was]+1]
			f.SeverityNote = "Lowered one step from " + was + " because every location is in a test, example or fixture folder."
		}
		sort.SliceStable(f.Locations, func(i, j int) bool {
			a, b := f.Locations[i], f.Locations[j]
			if a.Where != b.Where {
				return a.Where < b.Where
			}
			return a.Line < b.Line
		})
		// identical lines in one file share an ID; number them so that each can be ticked off
		n := map[string]int{}
		for i := range f.Locations {
			id := f.Locations[i].ID
			n[id]++
			if n[id] > 1 {
				f.Locations[i].ID = fmt.Sprintf("%s-%d", id, n[id])
			}
		}
		sort.Strings(f.DetectedBy)
		failed[f.Rule] = true
		c.ev.Findings = append(c.ev.Findings, *f)
	}
	sort.SliceStable(c.ev.Findings, func(i, j int) bool {
		a, b := c.ev.Findings[i], c.ev.Findings[j]
		if sevRank[a.Severity] != sevRank[b.Severity] {
			return sevRank[a.Severity] < sevRank[b.Severity]
		}
		return a.ID < b.ID
	})
	for _, r := range rules {
		ck := Check{Rule: r.ID, Area: r.Area, Title: r.Title, Examined: c.examined[r.ID]}
		switch {
		case failed[r.ID]:
			ck.Status = "fail"
			ck.Reason = c.errs[r.ID]
		case c.errs[r.ID] != "":
			ck.Status, ck.Reason = "error", c.errs[r.ID]
		case c.skip[r.ID] != "":
			ck.Status, ck.Reason = "skipped", c.skip[r.ID]
		case ck.Examined == 0:
			ck.Status, ck.Reason = "not-applicable", "Nothing of this kind was found to examine."
		default:
			ck.Status = "pass"
		}
		c.ev.Checks = append(c.ev.Checks, ck)
	}
}

func contains(xs []string, s string) bool {
	for _, x := range xs {
		if x == s {
			return true
		}
	}
	return false
}

func clip(s string, n int) string {
	s = strings.TrimSpace(strings.ToValidUTF8(s, "?"))
	r := []rune(s)
	if len(r) > n {
		return string(r[:n]) + "..."
	}
	return s
}

// ---- sealing ----

func sealOf(ev Evidence) string {
	b, _ := json.Marshal(ev)
	return sha(append([]byte("psaudit-evidence-v1\n"), b...))
}

func writeSealed(path string, ev Evidence) (string, error) {
	s := Sealed{Evidence: ev, Seal: sealOf(ev)}
	b, err := json.MarshalIndent(s, "", " ")
	if err != nil {
		return "", err
	}
	return s.Seal, os.WriteFile(path, append(b, '\n'), 0o600)
}

func readSealed(path string) (Evidence, string, error) {
	var s Sealed
	b, err := os.ReadFile(path)
	if err != nil {
		return s.Evidence, "", err
	}
	d := json.NewDecoder(strings.NewReader(string(b)))
	d.DisallowUnknownFields()
	if err := d.Decode(&s); err != nil {
		return s.Evidence, "", fmt.Errorf("%s is not a valid evidence file: %v", path, err)
	}
	if sealOf(s.Evidence) != s.Seal {
		return s.Evidence, s.Seal, fmt.Errorf("SEAL BROKEN: %s was changed after the engine wrote it. Scan again", path)
	}
	return s.Evidence, s.Seal, nil
}
