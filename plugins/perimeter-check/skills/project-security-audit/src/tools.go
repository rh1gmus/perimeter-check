package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"
)

type toolSpec struct {
	Name, Version, Purpose, License string
	URL, SHA                        map[string]string
	Member                          string // file to take from the archive; "" = raw binary; "*" = unpack everything
	Sends                           string
}

// Pinned releases. Each hash was computed from the downloaded file and compared with the publisher's checksum list,
// except lynis, whose publisher offers no list for the source archive.
var toolSpecs = []toolSpec{
	{Name: "trivy", Version: "0.76.2", Purpose: "known vulnerabilities and container or infrastructure settings", License: "Apache-2.0", Member: "trivy",
		Sends: "downloads its vulnerability database; project files stay local",
		URL:   map[string]string{"amd64": "https://github.com/aquasecurity/trivy/releases/download/v0.76.2/trivy_0.76.2_Linux-64bit.tar.gz", "arm64": "https://github.com/aquasecurity/trivy/releases/download/v0.76.2/trivy_0.76.2_Linux-ARM64.tar.gz"},
		SHA:   map[string]string{"amd64": "bc0fc726e017b8927a62b2d3531d7a84ee01769daf5c99ed866dced54089fdbf", "arm64": "ab9d51f86e6a5fb936f605faff6b593ac51bc378fff4d3e8b9d58358b9c367c3"}},
	{Name: "gitleaks", Version: "8.30.1", Purpose: "secrets in files and git history", License: "MIT", Member: "gitleaks",
		Sends: "nothing",
		URL:   map[string]string{"amd64": "https://github.com/gitleaks/gitleaks/releases/download/v8.30.1/gitleaks_8.30.1_linux_x64.tar.gz", "arm64": "https://github.com/gitleaks/gitleaks/releases/download/v8.30.1/gitleaks_8.30.1_linux_arm64.tar.gz"},
		SHA:   map[string]string{"amd64": "551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb", "arm64": "e4a487ee7ccd7d3a7f7ec08657610aa3606637dab924210b3aee62570fb4b080"}},
	{Name: "osv-scanner", Version: "2.7.1", Purpose: "known vulnerabilities from osv.dev", License: "Apache-2.0",
		Sends: "package names and versions to osv.dev",
		URL:   map[string]string{"amd64": "https://github.com/google/osv-scanner/releases/download/v2.7.1/osv-scanner_linux_amd64", "arm64": "https://github.com/google/osv-scanner/releases/download/v2.7.1/osv-scanner_linux_arm64"},
		SHA:   map[string]string{"amd64": "fb7dab19a8bd9bbe5c3189f09d4b7ee1820c9553a23bac202648a56efd2f6ee8", "arm64": "983d22fbad9724514e3fcc6acc83b5fa64c5ffa6b0d9f510028f22c1b223ff81"}},
	{Name: "semgrep", Version: "1.187.0", Purpose: "code patterns in many languages", License: "LGPL-2.1", Sends: "downloads its rules from semgrep.dev; metrics are turned off and code stays local"},
	{Name: "lynis", Version: "3.1.7", Purpose: "host hardening (used with --host)", License: "GPL-3.0", Member: "*",
		Sends: "nothing",
		URL:   map[string]string{"amd64": "https://github.com/CISOfy/lynis/archive/refs/tags/3.1.7.tar.gz", "arm64": "https://github.com/CISOfy/lynis/archive/refs/tags/3.1.7.tar.gz"},
		SHA:   map[string]string{"amd64": "48d829d0dc2c583a3e838cc09a7190b69a3af844bcb913c7cf9c0226b04b95c5", "arm64": "48d829d0dc2c583a3e838cc09a7190b69a3af844bcb913c7cf9c0226b04b95c5"}},
}

func toolDir() string {
	if d := os.Getenv("PSAUDIT_TOOLS"); d != "" {
		return d
	}
	h, _ := os.UserHomeDir()
	return filepath.Join(h, ".cache", "psaudit", "tools")
}

func findTool(name string) string {
	d := toolDir()
	for _, p := range []string{filepath.Join(d, name), filepath.Join(d, "semgrep-venv", "bin", name), filepath.Join(d, "lynis-dir", name)} {
		if fi, err := os.Stat(p); err == nil && !fi.IsDir() && fi.Mode()&0o111 != 0 {
			return p
		}
	}
	if p, err := exec.LookPath(name); err == nil {
		return p
	}
	return ""
}

func installTool(s toolSpec) error {
	d := toolDir()
	if err := os.MkdirAll(d, 0o755); err != nil {
		return err
	}
	if s.Name == "semgrep" {
		v := filepath.Join(d, "semgrep-venv")
		if out, err := exec.Command("python3", "-m", "venv", v).CombinedOutput(); err != nil {
			return fmt.Errorf("python3 -m venv failed: %s", clip(string(out), 200))
		}
		out, err := exec.Command(filepath.Join(v, "bin", "pip"), "install", "-q", "--disable-pip-version-check", "--only-binary", ":all:", "semgrep=="+s.Version).CombinedOutput()
		if err != nil {
			return fmt.Errorf("pip failed: %s", clip(string(out), 300))
		}
		return nil
	}
	u, want := s.URL[runtime.GOARCH], s.SHA[runtime.GOARCH]
	if u == "" {
		return fmt.Errorf("no pinned build for %s", runtime.GOARCH)
	}
	rs, err := (&http.Client{Timeout: 5 * time.Minute}).Get(u)
	if err != nil {
		return err
	}
	defer rs.Body.Close()
	if rs.StatusCode != 200 {
		return fmt.Errorf("download answered %s", rs.Status)
	}
	b, err := io.ReadAll(rs.Body)
	if err != nil {
		return err
	}
	if got := sha(b); got != want {
		return fmt.Errorf("CHECKSUM MISMATCH, not installed. Expected %s, got %s", want, got)
	}
	if s.Member == "" {
		return os.WriteFile(filepath.Join(d, s.Name), b, 0o755)
	}
	gz, err := gzip.NewReader(bytes.NewReader(b))
	if err != nil {
		return err
	}
	tr := tar.NewReader(gz)
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
		if s.Member != "*" {
			if h.Name == s.Member && h.Typeflag == tar.TypeReg {
				x, err := io.ReadAll(tr)
				if err != nil {
					return err
				}
				return os.WriteFile(filepath.Join(d, s.Name), x, 0o755)
			}
			continue
		}
		_, rel, ok := strings.Cut(h.Name, "/")
		if !ok || rel == "" || !filepath.IsLocal(rel) {
			continue
		}
		p := filepath.Join(d, s.Name+"-dir", rel)
		switch h.Typeflag {
		case tar.TypeDir:
			os.MkdirAll(p, 0o755)
		case tar.TypeReg:
			os.MkdirAll(filepath.Dir(p), 0o755)
			x, _ := io.ReadAll(tr)
			if err := os.WriteFile(p, x, os.FileMode(h.Mode)&0o755); err != nil {
				return err
			}
		}
	}
	if s.Member != "*" {
		return fmt.Errorf("%s was not in the archive", s.Member)
	}
	return nil
}

func (c *collector) toolSkipped(name, why string) {
	c.ev.Tools = append(c.ev.Tools, ToolRun{Name: name, Status: "skipped", Reason: why})
	for _, r := range rules {
		if r.Tool == name {
			c.skip[r.ID] = name + ": " + why
		}
	}
}

// runTool runs an outside scanner and records exactly what was run and what it returned.
func (c *collector) runTool(name string, okExit []int, dir, outFile string, args ...string) ([]byte, *ToolRun) {
	p := findTool(name)
	tr := ToolRun{Name: name, SHA256: fileSHA(p), Command: name + " " + strings.Join(args, " ")}
	va := "--version"
	if name == "lynis" {
		va = "show"
	}
	vc := exec.Command(p, va)
	if name == "lynis" {
		vc = exec.Command(p, "show", "version")
		vc.Dir = filepath.Dir(p)
	}
	if o, err := vc.Output(); err == nil {
		tr.Version = regexp.MustCompile(`\d+\.\d+\.\d+`).FindString(string(o))
	}
	if name == "trivy" && tr.Version == "0.69.4" {
		tr.Status, tr.Reason = "error", "Refused to run Trivy 0.69.4. That release was published by attackers in March 2026 (GHSA-69fq-xp46-6x23). Treat credentials on this machine as exposed."
		c.ev.Tools = append(c.ev.Tools, tr)
		return nil, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, p, args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "SEMGREP_SEND_METRICS=off", "SEMGREP_ENABLE_VERSION_CHECK=0", "TRIVY_DISABLE_VEX_NOTICE=true")
	var so, se bytes.Buffer
	cmd.Stdout, cmd.Stderr = &so, &se
	err := cmd.Run()
	tr.ExitCode = cmd.ProcessState.ExitCode()
	ok := err == nil
	for _, x := range okExit {
		ok = ok || tr.ExitCode == x
	}
	out := so.Bytes()
	if outFile != "" {
		out, _ = os.ReadFile(outFile)
	}
	tr.OutputSHA = sha(out)
	if !ok || len(out) == 0 && outFile != "" {
		tr.Status = "error"
		msg := strings.TrimSpace(se.String())
		if msg == "" {
			msg = strings.TrimSpace(so.String())
		}
		if len(msg) > 260 {
			msg = "..." + msg[len(msg)-260:]
		}
		if ctx.Err() != nil {
			msg = "stopped after 15 minutes"
		}
		tr.Reason = clip(redact(msg), 270)
		if tr.Reason == "" {
			tr.Reason = fmt.Sprintf("exit code %d and no output", tr.ExitCode)
		}
		for _, r := range rules {
			if r.Tool == name {
				c.errs[r.ID] = name + " failed: " + tr.Reason
			}
		}
		c.ev.Tools = append(c.ev.Tools, tr)
		return nil, nil
	}
	tr.Status = "ran"
	return out, &tr
}

type vuln struct {
	pkg, ver, eco, where, by, sev, fixed, title string
	ids                                         []string
	urls                                        []string
}

func scanTools(c *collector, root string, o Options) {
	names := []string{"trivy", "osv-scanner", "gitleaks", "semgrep"}
	if o.Host {
		names = append(names, "lynis")
	}
	avail := map[string]bool{}
	for _, n := range names {
		switch {
		case o.NoTools:
			c.toolSkipped(n, "outside scanners were turned off with --no-tools.")
		case o.Offline && (n == "osv-scanner" || n == "semgrep"):
			c.toolSkipped(n, "needs the internet, and --offline was used.")
		case findTool(n) == "":
			c.toolSkipped(n, "not installed.")
		default:
			avail[n] = true
		}
	}
	tmp, err := os.MkdirTemp("", "psaudit")
	if err != nil {
		c.ev.Warnings = append(c.ev.Warnings, "No temporary folder could be made, so outside scanners did not run.")
		return
	}
	defer os.RemoveAll(tmp)
	empty := filepath.Join(tmp, "empty")
	os.WriteFile(empty, nil, 0o600)
	rel := func(p string) string {
		if r, err := filepath.Rel(root, p); err == nil && filepath.IsAbs(p) && !strings.HasPrefix(r, "..") {
			return filepath.ToSlash(r)
		}
		return p
	}
	var vs []vuln
	vulnRan := 0
	if avail["trivy"] {
		// a project's own trivy.yaml and .trivyignore could hide results, so both are replaced with empty files
		run := func(kind, scanners, target string) {
			out := filepath.Join(tmp, "trivy.json")
			os.Remove(out)
			a := []string{kind, "--quiet", "--format", "json", "--output", out, "--config", empty, "--ignorefile", empty, "--scanners", scanners}
			if o.Offline && scanners == "vuln" {
				a = append(a, "--skip-db-update", "--offline-scan")
			}
			b, tr := c.runTool("trivy", nil, tmp, out, append(a, target)...)
			// the two kinds of result fail separately
			if scanners == "vuln" {
				delete(c.errs, "DEP-CONFIG")
			}
			if tr == nil {
				return
			}
			v, n, err := parseTrivy(c, b, rel, target, kind)
			finishTool(c, tr, n, err)
			if err != nil {
				return
			}
			if scanners == "vuln" {
				vulnRan++
				vs = append(vs, v...)
			} else {
				c.saw(1, "DEP-CONFIG")
			}
		}
		run("fs", "vuln", root)
		for _, i := range o.Images {
			run("image", "vuln", i)
		}
		run("fs", "misconfig", root)
	} else if len(o.Images) > 0 {
		c.ev.Warnings = append(c.ev.Warnings, "Images were named with --image, but Trivy is not installed, so they were not scanned.")
	}
	if avail["osv-scanner"] {
		cfg := filepath.Join(tmp, "osv.toml")
		os.WriteFile(cfg, nil, 0o600)
		b, tr := c.runTool("osv-scanner", []int{1, 128}, tmp, "", "scan", "source", "--format", "json", "--config", cfg, "--recursive", root)
		if tr != nil {
			if tr.ExitCode == 128 {
				tr.Reason = "No lock files or manifests that it understands."
				finishTool(c, tr, 0, nil)
			} else {
				v, err := parseOSV(b, rel)
				finishTool(c, tr, len(v), err)
				if err == nil {
					vulnRan++
					vs = append(vs, v...)
				}
			}
		}
	}
	addVulns(c, vs)
	if vulnRan > 0 {
		c.saw(vulnRan, "DEP-VULN")
		delete(c.errs, "DEP-VULN")
	} else {
		c.skip["DEP-VULN"] = "Neither Trivy nor OSV-Scanner gave a result. Known vulnerabilities in dependencies were not checked."
	}
	if avail["gitleaks"] {
		cfg := filepath.Join(tmp, "gitleaks.toml")
		os.WriteFile(cfg, []byte("[extend]\nuseDefault = true\n"), 0o600)
		modes := []string{"dir"}
		if c.ev.GitCommit != "" {
			modes = append(modes, "git")
		}
		for _, md := range modes {
			out := filepath.Join(tmp, "gl-"+md+".json")
			b, tr := c.runTool("gitleaks", nil, tmp, out, md, "--no-banner", "--redact=100", "--exit-code", "0", "--config", cfg, "--gitleaks-ignore-path", empty, "--ignore-gitleaks-allow", "--report-format", "json", "--report-path", out, root)
			if tr == nil {
				continue
			}
			n, err := parseGitleaks(c, b, rel, md)
			finishTool(c, tr, n, err)
			c.saw(1, "SEC-HISTORY")
		}
	}
	if avail["semgrep"] {
		b, tr := c.runTool("semgrep", []int{1}, tmp, "", "scan", "--metrics=off", "--json", "--disable-nosem", "--no-git-ignore", "--exclude", "node_modules", "--exclude", ".git", "--exclude", "vendor", "--config", "p/default", "--config", "p/security-audit", root)
		if tr != nil {
			n, err := parseSemgrep(c, b, rel)
			finishTool(c, tr, n, err)
			c.saw(1, "CODE-SAST")
		}
	}
	if avail["lynis"] {
		rep := filepath.Join(tmp, "lynis.dat")
		p := findTool("lynis")
		b, tr := c.runTool("lynis", []int{1, 78}, filepath.Dir(p), rep, "audit", "system", "--quick", "--quiet", "--no-colors", "--report-file", rep, "--logfile", filepath.Join(tmp, "lynis.log"))
		if tr != nil {
			n := 0
			for _, l := range strings.Split(string(b), "\n") {
				k, v, _ := strings.Cut(l, "=")
				if k == "warning[]" || k == "suggestion[]" {
					w := strings.Split(v, "|")
					if len(w) > 1 {
						n++
						c.add("HOST-LYNIS", "", Location{Where: w[0], Detail: strings.TrimSuffix(k, "[]") + ": " + w[1]}, "lynis", "Ran a Lynis system audit and read its report file.")
					}
				}
			}
			finishTool(c, tr, n, nil)
			c.saw(1, "HOST-LYNIS")
		}
	}
}

func finishTool(c *collector, tr *ToolRun, n int, err error) {
	tr.Results = n
	if err != nil {
		tr.Status, tr.Reason = "error", "Its output could not be read: "+clip(err.Error(), 160)
		for _, r := range rules {
			if r.Tool == tr.Name {
				c.errs[r.ID] = tr.Name + ": " + tr.Reason
			}
		}
	}
	c.ev.Tools = append(c.ev.Tools, *tr)
}

func normSev(s string) string {
	switch strings.ToLower(s) {
	case "critical":
		return "critical"
	case "high", "error":
		return "high"
	case "medium", "moderate", "warning":
		return "medium"
	case "low":
		return "low"
	}
	return ""
}

func parseTrivy(c *collector, b []byte, rel func(string) string, target, kind string) ([]vuln, int, error) {
	var d struct {
		Results []struct {
			Target          string
			Type            string
			Vulnerabilities []struct {
				VulnerabilityID, PkgName, InstalledVersion, FixedVersion, Severity, Title, PrimaryURL string
				VendorIDs                                                                             []string
			}
			Misconfigurations []struct {
				ID, AVDID, Title, Description, Message, Resolution, Severity, PrimaryURL, Status string
				CauseMetadata                                                                    struct{ StartLine int }
			}
		}
	}
	if err := json.Unmarshal(b, &d); err != nil {
		return nil, 0, err
	}
	var vs []vuln
	n := 0
	for _, r := range d.Results {
		where := rel(r.Target)
		if kind == "image" {
			where = "image " + target + " (" + r.Type + ")"
		}
		for _, v := range r.Vulnerabilities {
			n++
			vs = append(vs, vuln{pkg: v.PkgName, ver: v.InstalledVersion, eco: r.Type, where: where, by: "trivy", sev: normSev(v.Severity), fixed: v.FixedVersion, title: v.Title, ids: append([]string{v.VulnerabilityID}, v.VendorIDs...), urls: []string{v.PrimaryURL}})
		}
		for _, m := range r.Misconfigurations {
			if m.Status != "" && m.Status != "FAIL" {
				continue
			}
			n++
			// the engine already reports these three from the same file, so they are merged, not listed twice
			if same := c.byKey[map[string]string{"DS-0001": "DOCKER-TAG", "DS-0002": "DOCKER-ROOT", "DS-0031": "DOCKER-SECRET"}[m.ID]+"|"]; same != nil {
				dup := false
				for _, l := range same.Locations {
					dup = dup || l.Where == where
				}
				if dup {
					if !contains(same.DetectedBy, "trivy") {
						same.DetectedBy = append(same.DetectedBy, "trivy")
					}
					continue
				}
			}
			f := c.add("DEP-CONFIG", m.ID, Location{Where: where, Line: m.CauseMetadata.StartLine, Detail: m.Message + " " + m.Resolution, Test: testPath.MatchString(where)}, "trivy", "Ran Trivy's configuration checks on the project.")
			f.Title = m.Title + " (Trivy " + m.ID + ")"
			setSev(f, normSev(m.Severity), "Severity is Trivy's own rating.")
			f.Why = m.Description
			if m.Resolution != "" {
				f.Fix = []string{m.Resolution}
			}
			f.Sources = addSource(f.Sources, Source{"Trivy rule " + m.ID, m.PrimaryURL})
		}
	}
	return vs, n, nil
}

func setSev(f *Finding, s, note string) {
	if s != "" {
		f.Severity, f.SeverityNote = s, note
	}
}

func addSource(ss []Source, s Source) []Source {
	if !strings.HasPrefix(s.URL, "https://") {
		return ss
	}
	for _, x := range ss {
		if x.URL == s.URL {
			return ss
		}
	}
	return append([]Source{s}, ss...)
}

func parseOSV(b []byte, rel func(string) string) ([]vuln, error) {
	var d struct {
		Results []struct {
			Source   struct{ Path string } `json:"source"`
			Packages []struct {
				Groups []struct {
					IDs         []string `json:"ids"`
					MaxSeverity string   `json:"max_severity"`
				} `json:"groups"`
				Package         struct{ Name, Version, Ecosystem string } `json:"package"`
				Vulnerabilities []struct {
					ID               string                    `json:"id"`
					Summary          string                    `json:"summary"`
					Aliases          []string                  `json:"aliases"`
					DatabaseSpecific struct{ Severity string } `json:"database_specific"`
					Affected         []struct {
						Package struct{ Name string } `json:"package"`
						Ranges  []struct {
							Type   string `json:"type"`
							Events []struct {
								Introduced string `json:"introduced"`
								Fixed      string `json:"fixed"`
							} `json:"events"`
						} `json:"ranges"`
					} `json:"affected"`
				} `json:"vulnerabilities"`
			} `json:"packages"`
		} `json:"results"`
	}
	if err := json.Unmarshal(b, &d); err != nil {
		return nil, err
	}
	var vs []vuln
	for _, r := range d.Results {
		for _, p := range r.Packages {
			for _, v := range p.Vulnerabilities {
				sev := normSev(v.DatabaseSpecific.Severity)
				for _, g := range p.Groups {
					if x, err := strconv.ParseFloat(g.MaxSeverity, 64); err == nil && sev == "" && contains(g.IDs, v.ID) {
						sev = cvssName(x)
					}
				}
				fx := []string{}
				for _, a := range v.Affected {
					if a.Package.Name != p.Package.Name {
						continue
					}
					for _, g := range a.Ranges {
						if g.Type == "GIT" {
							continue
						}
						for _, e := range g.Events {
							if e.Fixed != "" && !contains(fx, e.Fixed) {
								fx = append(fx, e.Fixed)
							}
						}
					}
				}
				vs = append(vs, vuln{pkg: p.Package.Name, ver: p.Package.Version, eco: strings.ToLower(p.Package.Ecosystem), where: rel(r.Source.Path), by: "osv-scanner", sev: sev, fixed: strings.Join(fx, ", "), title: v.Summary, ids: append([]string{v.ID}, v.Aliases...), urls: []string{"https://osv.dev/vulnerability/" + v.ID}})
			}
		}
	}
	return vs, nil
}

// cvssName uses the published CVSS rating bands.
func cvssName(x float64) string {
	switch {
	case x >= 9:
		return "critical"
	case x >= 7:
		return "high"
	case x >= 4:
		return "medium"
	case x > 0:
		return "low"
	}
	return ""
}

// addVulns merges both scanners into one finding per package version, matching advisories by any shared ID.
func addVulns(c *collector, vs []vuln) {
	type group struct {
		vuln
		by    []string
		allIn []string
	}
	groups := map[string][]*group{}
	order := []string{}
	for _, v := range vs {
		k := strings.ToLower(v.pkg) + "@" + v.ver
		if groups[k] == nil {
			order = append(order, k)
		}
		var g *group
		for _, x := range groups[k] {
			for _, id := range v.ids {
				if contains(x.ids, id) {
					g = x
				}
			}
		}
		if g == nil {
			g = &group{vuln: v}
			groups[k] = append(groups[k], g)
		} else {
			for _, id := range v.ids {
				if !contains(g.ids, id) {
					g.ids = append(g.ids, id)
				}
			}
			if g.sev == "" || v.sev != "" && sevRank[v.sev] < sevRank[g.sev] {
				g.sev = v.sev
			}
			if g.fixed == "" {
				g.fixed = v.fixed
			}
			g.urls = append(g.urls, v.urls...)
		}
		if !contains(g.by, v.by) {
			g.by = append(g.by, v.by)
		}
		if !contains(g.allIn, v.where) {
			g.allIn = append(g.allIn, v.where)
		}
	}
	for _, k := range order {
		gs := groups[k]
		worst, unrated := "info", 0
		var f *Finding
		for _, g := range gs {
			s := g.sev
			if s == "" {
				s, unrated = "medium", unrated+1
			}
			if sevRank[s] < sevRank[worst] {
				worst = s
			}
			id := g.ids[0]
			for _, x := range g.ids {
				if strings.HasPrefix(x, "CVE-") {
					id = x
					break
				}
			}
			fx := "No fixed version is listed."
			if g.fixed != "" {
				fx = "Fixed in " + g.fixed + "."
			}
			sv := g.sev
			if sv == "" {
				sv = "not rated"
			}
			sort.Strings(g.allIn)
			for _, by := range g.by {
				f = c.add("DEP-VULN", k, Location{Where: id, Detail: fmt.Sprintf("%s (%s) %s Found in %s.", strings.TrimSuffix(clip(g.title, 160), "."), sv, fx, strings.Join(g.allIn, ", ")), Refs: https(g.urls)}, by, "Compared installed package versions with public vulnerability databases.")
			}
		}
		noun := "vulnerabilities"
		if len(gs) == 1 {
			noun = "vulnerability"
		}
		f.Title = fmt.Sprintf("%s %s has %d known %s", gs[0].pkg, gs[0].ver, len(gs), noun)
		note := "Severity is the worst rating the advisories give."
		if unrated > 0 {
			note += fmt.Sprintf(" %d had no rating and counted as medium.", unrated)
		}
		setSev(f, worst, note)
	}
}

func https(us []string) []string {
	out := []string{}
	for _, u := range us {
		if strings.HasPrefix(u, "https://") && !contains(out, u) {
			out = append(out, u)
		}
	}
	return out
}

func parseGitleaks(c *collector, b []byte, rel func(string) string, mode string) (int, error) {
	var d []struct {
		RuleID, Description, File, Commit, Date string
		StartLine                               int
	}
	if err := json.Unmarshal(b, &d); err != nil {
		return 0, err
	}
	for _, x := range d {
		w := rel(x.File)
		dt := x.Description
		// the engine may already report this file and line. Its fix covers history too, so it is one item, not two.
		// Once the file is cleaned, the line no longer matches and the copy in history is reported by itself.
		dup := false
		for _, r := range []string{"SEC-KEY|", "SEC-TOKEN|", "SEC-CONNSTR|", "SEC-PASSWORD|"} {
			if f := c.byKey[r]; f != nil {
				for _, l := range f.Locations {
					if l.Where == w && l.Line == x.StartLine {
						dup = true
						if !contains(f.DetectedBy, "gitleaks") {
							f.DetectedBy = append(f.DetectedBy, "gitleaks")
						}
					}
				}
			}
		}
		if mode == "git" {
			if dup {
				continue
			}
			dt = fmt.Sprintf("In git history, commit %.10s of %.10s. %s", x.Commit, x.Date, x.Description)
		} else {
			skip := false
			for p := range skipDirs {
				skip = skip || strings.HasPrefix(w, p+"/") || strings.Contains(w, "/"+p+"/")
			}
			if dup || skip {
				continue
			}
			if c.localFiles[w] {
				already := false
				if f := c.byKey["SEC-LOCAL|"]; f != nil {
					for _, l := range f.Locations {
						already = already || l.Where == w && l.Line == x.StartLine
					}
				}
				if !already {
					c.add("SEC-LOCAL", "", Location{Where: w, Line: x.StartLine, Detail: x.Description + " (Gitleaks rule " + x.RuleID + ")"}, "gitleaks", "Ran Gitleaks on the files.")
				}
				continue
			}
		}
		c.add("SEC-HISTORY", "", Location{Where: w, Line: x.StartLine, Detail: dt + " (rule " + x.RuleID + ")", Test: testPath.MatchString(w)}, "gitleaks", "Ran Gitleaks on the files and on every commit in git history, with the project's own ignore rules turned off. Values are never recorded.")
	}
	return len(d), nil
}

func parseSemgrep(c *collector, b []byte, rel func(string) string) (int, error) {
	var d struct {
		Results []struct {
			CheckID string `json:"check_id"`
			Path    string `json:"path"`
			Start   struct{ Line int }
			Extra   struct {
				Message  string
				Severity string
				Lines    string
				Metadata struct {
					Category   string
					Source     string
					References []string
				}
			}
		}
	}
	if err := json.Unmarshal(b, &d); err != nil {
		return 0, err
	}
	n := 0
	for _, x := range d.Results {
		if x.Extra.Metadata.Category != "" && x.Extra.Metadata.Category != "security" {
			continue
		}
		n++
		w := rel(x.Path)
		short := x.CheckID[strings.LastIndex(x.CheckID, ".")+1:]
		ex := x.Extra.Lines
		if ex == "requires login" {
			ex = ""
		}
		f := c.add("CODE-SAST", x.CheckID, Location{Where: w, Line: x.Start.Line, Excerpt: strings.SplitN(ex, "\n", 2)[0], Detail: x.Extra.Message, Test: testPath.MatchString(w)}, "semgrep", "Ran Semgrep with its default and security-audit rules, ignoring nosemgrep markers.")
		f.Title = "Semgrep: " + strings.ReplaceAll(short, "-", " ")
		s := map[string]string{"ERROR": "high", "CRITICAL": "critical", "HIGH": "high", "WARNING": "medium", "MEDIUM": "medium", "INFO": "low", "LOW": "low"}[x.Extra.Severity]
		setSev(f, s, "Severity follows Semgrep's own rating.")
		for i, u := range x.Extra.Metadata.References {
			if i < 3 {
				f.Sources = addSource(f.Sources, Source{"Reference given by the Semgrep rule: " + clip(u, 80), u})
			}
		}
		f.Sources = addSource(f.Sources, Source{"Semgrep rule " + short, x.Extra.Metadata.Source})
	}
	return n, nil
}
