// psaudit collects security evidence about a project and renders the report.
// Severity, pass/fail and coverage are decided here, not by whoever runs it.
package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

type multi []string

func (m *multi) String() string     { return strings.Join(*m, ",") }
func (m *multi) Set(s string) error { *m = append(*m, s); return nil }

const usage = `psaudit ` + engineVersion + `

  scan --path DIR [--out evidence.json] [--host] [--docker] [--url URL]... [--net-host HOST]...
       [--image IMAGE]... [--exclude PATH]... [--no-tools] [--offline]
  active --evidence FILE --url URL --confirm HOST --authorized-by NAME   (sends attack traffic)
  show --evidence FILE [--finding ID]
  view FILE...                             (prints files with secret values hidden)
  verify --evidence FILE [--rescan]
  report --evidence FILE [--notes notes.json] [--baseline OLD.json] [--path DIR] [--out report.html]
  tools [--install NAME]...
  rules
`

func die(err error) {
	fmt.Fprintln(os.Stderr, "psaudit:", err)
	os.Exit(1)
}

func runScan(o Options) (Evidence, error) {
	abs, err := filepath.Abs(o.Path)
	if err != nil {
		return Evidence{}, err
	}
	if fi, err := os.Stat(abs); err != nil || !fi.IsDir() {
		return Evidence{}, fmt.Errorf("%s is not a folder", abs)
	}
	o.Path = abs
	self, _ := os.Executable()
	hn, _ := os.Hostname()
	ev := Evidence{Schema: schemaVersion, Engine: engineVersion, EngineSHA: fileSHA(self), RulesSHA: sha(append(append([]byte{}, rulesYAML...), sourcesYAML...)), Started: time.Now().UTC().Format(time.RFC3339), Hostname: hn, Platform: runtime.GOOS + "/" + runtime.GOARCH, RunAsRoot: os.Geteuid() == 0, InContainer: inContainer(), Options: o}
	c := newCollector(&ev)
	scanProject(c, abs, o.ExtraSkip)
	if o.Host {
		scanHost(c)
	} else {
		c.skipArea("host", "Host checks were not requested (--host).")
		c.skip["HOST-LYNIS"] = "Host checks were not requested (--host)."
	}
	if o.Docker {
		scanDocker(c)
	} else {
		c.skipArea("runtime", "Running containers were not requested (--docker).")
	}
	if len(o.URLs) == 0 {
		c.skipArea("web", "No web address was given (--url).")
	}
	for _, u := range o.URLs {
		scanURL(c, u)
	}
	if len(o.NetHosts) == 0 {
		c.skip["NET-PORT"] = "No host was given for a port check (--net-host)."
	} else {
		delete(c.skip, "NET-PORT")
	}
	for _, h := range o.NetHosts {
		scanNet(c, h)
	}
	c.skip["WEB-ACTIVE"] = "No active test was run. It is off unless you confirm a target."
	scanTools(c, abs, o)
	if !ev.RunAsRoot {
		ev.Warnings = append(ev.Warnings, "The scan did not run as root, so some files, settings or process names may have been unreadable.")
	}
	if ev.FilesSeen == 0 {
		ev.Warnings = append(ev.Warnings, "The project folder held no files that could be scanned.")
	}
	ev.Finished = time.Now().UTC().Format(time.RFC3339)
	c.finish()
	return ev, nil
}

func counts(ev Evidence) string {
	n := map[string]int{}
	for _, f := range ev.Findings {
		n[f.Severity]++
	}
	p := []string{}
	for _, s := range sevNames {
		p = append(p, fmt.Sprintf("%d %s", n[s], s))
	}
	return strings.Join(p, ", ")
}

func show(ev Evidence, id string) {
	for _, f := range ev.Findings {
		if id != "" && f.ID != id {
			continue
		}
		fmt.Printf("%-9s %-24s %s [%d place(s), confidence %s, by %s]\n", strings.ToUpper(f.Severity), f.ID, f.Title, len(f.Locations), f.Confidence, strings.Join(f.DetectedBy, "+"))
		max := 4
		if id != "" {
			max = len(f.Locations)
			fmt.Println("  how:", f.Method, f.SeverityNote)
		}
		for i, l := range f.Locations {
			if i == max {
				fmt.Printf("    ... %d more: psaudit show --finding %s\n", len(f.Locations)-max, f.ID)
				break
			}
			w := l.Where
			if l.Line > 0 {
				w += ":" + itoa(l.Line)
			}
			fmt.Printf("    %s  %s  %s\n", w, l.Excerpt, l.Detail)
		}
	}
	if id != "" {
		return
	}
	n := map[string]int{}
	for _, c := range ev.Checks {
		n[c.Status]++
	}
	fmt.Printf("\nFindings: %s\nChecks: %d failed, %d passed, %d not applicable, %d SKIPPED, %d ERRORS\n", counts(ev), n["fail"], n["pass"], n["not-applicable"], n["skipped"], n["error"])
	for _, c := range ev.Checks {
		if c.Status == "error" || c.Status == "skipped" {
			fmt.Printf("  not checked: %s (%s)\n", c.Rule, c.Reason)
		}
	}
	for _, t := range ev.Tools {
		fmt.Printf("  tool %s %s: %s %s\n", t.Name, t.Version, t.Status, t.Reason)
	}
	for _, w := range ev.Warnings {
		fmt.Println("  warning:", w)
	}
}

func main() {
	if err := loadRules(); err != nil {
		die(err)
	}
	if len(os.Args) < 2 {
		fmt.Print(usage)
		os.Exit(2)
	}
	fs := flag.NewFlagSet(os.Args[1], flag.ExitOnError)
	fs.Usage = func() { fmt.Fprint(os.Stderr, usage) }
	evp := fs.String("evidence", "evidence.json", "")
	path := fs.String("path", "", "")
	out := fs.String("out", "", "")
	host := fs.Bool("host", false, "")
	docker := fs.Bool("docker", false, "")
	noTools := fs.Bool("no-tools", false, "")
	offline := fs.Bool("offline", false, "")
	rescan := fs.Bool("rescan", false, "")
	finding := fs.String("finding", "", "")
	notes := fs.String("notes", "", "")
	base := fs.String("baseline", "", "")
	confirm := fs.String("confirm", "", "")
	auth := fs.String("authorized-by", "", "")
	var urls, nets, images, excl, inst multi
	fs.Var(&urls, "url", "")
	fs.Var(&nets, "net-host", "")
	fs.Var(&images, "image", "")
	fs.Var(&excl, "exclude", "")
	fs.Var(&inst, "install", "")
	fs.Parse(os.Args[2:])
	if fs.NArg() > 0 && os.Args[1] != "view" {
		die(fmt.Errorf("unexpected argument %q", fs.Arg(0)))
	}
	switch os.Args[1] {
	case "scan":
		if *path == "" {
			die(fmt.Errorf("--path is required"))
		}
		ev, err := runScan(Options{Path: *path, Host: *host, Docker: *docker, URLs: urls, NetHosts: nets, Images: images, NoTools: *noTools, Offline: *offline, ExtraSkip: excl})
		if err != nil {
			die(err)
		}
		if *out == "" {
			*out = "evidence.json"
		}
		seal, err := writeSealed(*out, ev)
		if err != nil {
			die(err)
		}
		show(ev, "")
		fmt.Printf("\nEvidence: %s\nSeal: %s\n", *out, seal)
	case "active":
		if len(urls) != 1 {
			die(fmt.Errorf("give exactly one --url"))
		}
		if err := runActive(*evp, urls[0], *confirm, *auth); err != nil {
			die(err)
		}
	case "show":
		ev, _, err := readSealed(*evp)
		if err != nil {
			die(err)
		}
		show(ev, *finding)
	case "view":
		if fs.NArg() == 0 {
			die(fmt.Errorf("name at least one file"))
		}
		for _, p := range fs.Args() {
			viewFile(p)
		}
	case "verify":
		ev, seal, err := readSealed(*evp)
		if err != nil {
			die(err)
		}
		fmt.Println("Seal is intact:", seal)
		self, _ := os.Executable()
		if h := fileSHA(self); h != ev.EngineSHA {
			fmt.Println("Note: this engine is not the one that wrote the evidence:", h, "and", ev.EngineSHA)
		}
		if *rescan {
			now, err := runScan(ev.Options)
			if err != nil {
				die(err)
			}
			if now.TreeSHA != ev.TreeSHA {
				fmt.Println("The project files changed since the scan, so differences below may be real changes.")
			}
			if d := diffFindings(ev, now); len(d) == 0 {
				fmt.Println("Scanned again: every finding and location matches.")
			} else {
				fmt.Println("Scanned again: DIFFERENCES FOUND")
				for _, x := range d {
					fmt.Println("  " + x)
				}
				os.Exit(3)
			}
		}
	case "report":
		if *out == "" {
			*out = "report.html"
		}
		if err := writeReport(*evp, *notes, *base, *path, *out); err != nil {
			die(err)
		}
	case "tools":
		for _, n := range inst {
			ok := false
			for _, s := range toolSpecs {
				if s.Name == n {
					ok = true
					if err := installTool(s); err != nil {
						die(fmt.Errorf("%s: %v", n, err))
					}
					fmt.Printf("Installed %s %s in %s\n", n, s.Version, toolDir())
				}
			}
			if !ok {
				die(fmt.Errorf("unknown tool %s", n))
			}
		}
		for _, s := range toolSpecs {
			st := "not installed"
			if p := findTool(s.Name); p != "" {
				st = "found at " + p
			}
			fmt.Printf("%-12s %-8s %s\n             finds: %s\n             network: %s\n             licence: %s\n", s.Name, s.Version, st, s.Purpose, s.Sends, s.License)
		}
	case "rules":
		for _, r := range rules {
			fmt.Printf("%-20s %-9s %-7s CWE-%-5d %s\n", r.ID, r.Severity, r.Confidence, r.CWE, r.Title)
		}
	case "version":
		fmt.Println(engineVersion)
	default:
		fmt.Print(usage)
		os.Exit(2)
	}
}

func diffFindings(a, b Evidence) []string {
	set := func(e Evidence) map[string]string {
		m := map[string]string{}
		for _, f := range e.Findings {
			for _, l := range f.Locations {
				m[f.ID+"/"+l.ID+"/"+f.Severity] = f.Severity + " " + f.ID + " " + l.Where
			}
		}
		return m
	}
	x, y := set(a), set(b)
	out := []string{}
	for k, v := range x {
		if y[k] == "" {
			out = append(out, "only in the evidence file: "+v)
		}
	}
	for k, v := range y {
		if x[k] == "" {
			out = append(out, "only in the new scan: "+v)
		}
	}
	return out
}

// viewFile prints a file for review with secret values hidden and invisible characters named.
func viewFile(p string) {
	b, err := os.ReadFile(p)
	if err != nil {
		die(err)
	}
	fmt.Printf("==== %s\n", p)
	key := false
	for i, l := range strings.Split(string(b), "\n") {
		if strings.Contains(l, "-----END ") {
			key = false
		}
		if key {
			l = "[hidden]"
		}
		if strings.Contains(l, "PRIVATE KEY-----") && strings.Contains(l, "BEGIN") {
			key = true
		}
		for _, r := range l {
			if k := hiddenRune(r); k != "" {
				l = strings.ReplaceAll(l, string(r), fmt.Sprintf("[U+%04X %s]", r, k))
			}
		}
		fmt.Printf("%5d  %s\n", i+1, redact(l))
	}
}
