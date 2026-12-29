package main

import (
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

const zapImage = "ghcr.io/zaproxy/zaproxy:2.17.0"

// runActive sends real attack traffic. It needs the host typed a second time and a note of who authorised it.
func runActive(evPath, target, confirm, auth string) error {
	ev, _, err := readSealed(evPath)
	if err != nil {
		return err
	}
	u, err := url.Parse(target)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
		return fmt.Errorf("--url must be a full http or https address")
	}
	if confirm != u.Hostname() {
		return fmt.Errorf("not started. An active test attacks the site and can change or delete its data. To go ahead, add --confirm %s", u.Hostname())
	}
	if len(strings.TrimSpace(auth)) < 5 {
		return fmt.Errorf("not started. Add --authorized-by with the name of the person who owns %s and agreed to this test", u.Hostname())
	}
	if exec.Command("docker", "info").Run() != nil {
		return fmt.Errorf("the active test runs ZAP in Docker, and Docker is not available here")
	}
	tmp, err := os.MkdirTemp("", "psaudit-zap")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	wrk := filepath.Join(tmp, "wrk")
	os.Mkdir(wrk, 0o700)
	os.Chmod(wrk, 0o777) // ZAP runs as another user in its container; the parent folder stays private
	args := []string{"run", "--rm", "--network", "host", "-v", wrk + ":/zap/wrk:rw", zapImage, "zap-full-scan.py", "-t", target, "-J", "zap.json", "-m", "5", "-T", "45", "-I"}
	tr := ToolRun{Name: "zap", Version: "2.17.0", Command: "docker " + strings.Join(args, " ")}
	out, _ := exec.Command("docker", args...).CombinedOutput()
	if o, err := exec.Command("docker", "image", "inspect", "-f", "{{index .RepoDigests 0}}", zapImage).Output(); err == nil {
		tr.SHA256 = strings.TrimSpace(string(o))
	}
	b, err := os.ReadFile(filepath.Join(wrk, "zap.json"))
	c := reopen(&ev)
	if err != nil {
		tr.Status, tr.Reason = "error", "ZAP wrote no report. "+clip(redact(string(out)), 200)
		c.errs["WEB-ACTIVE"] = tr.Reason
	} else {
		tr.Status, tr.OutputSHA = "ran", sha(b)
		n, err := parseZAP(c, b)
		if err != nil {
			tr.Status, tr.Reason = "error", err.Error()
			c.errs["WEB-ACTIVE"] = err.Error()
		}
		tr.Results = n
		c.saw(1, "WEB-ACTIVE")
	}
	ev.Tools = append(ev.Tools, tr)
	ev.ActiveTargets = append(ev.ActiveTargets, target+" (authorised by "+clip(auth, 80)+", "+time.Now().UTC().Format(time.RFC3339)+")")
	c.finish()
	seal, err := writeSealed(evPath, ev)
	if err == nil {
		fmt.Printf("Active test finished: %s, %d alerts.\nNew seal: %s\n", tr.Status, tr.Results, seal)
	}
	return err
}

// reopen loads sealed evidence back into a collector so that later results can be added to it.
func reopen(ev *Evidence) *collector {
	c := newCollector(ev)
	for _, k := range ev.Checks {
		c.examined[k.Rule] = k.Examined
		switch k.Status {
		case "skipped":
			c.skip[k.Rule] = k.Reason
		case "error":
			c.errs[k.Rule] = k.Reason
		}
	}
	delete(c.skip, "WEB-ACTIVE")
	old := ev.Findings
	ev.Checks, ev.Findings = nil, nil
	for i := range old {
		f := old[i]
		k := f.Rule + "|" + f.ID
		c.byKey[k] = &f
		c.order = append(c.order, k)
	}
	return c
}

var tags = regexp.MustCompile(`<[^>]*>`)

func plain(s string) string {
	s = strings.NewReplacer("</p><p>", " ", "&lt;", "<", "&gt;", ">", "&amp;", "&", "&quot;", `"`).Replace(s)
	return strings.TrimSpace(tags.ReplaceAllString(s, ""))
}

func parseZAP(c *collector, b []byte) (int, error) {
	var d struct {
		Site []struct {
			Alerts []struct {
				PluginID  string `json:"pluginid"`
				Alert     string `json:"alert"`
				Risk      string `json:"riskcode"`
				Desc      string `json:"desc"`
				Solution  string `json:"solution"`
				Reference string `json:"reference"`
				CWE       string `json:"cweid"`
				Instances []struct{ URI, Method, Param, Attack, Evidence string }
			} `json:"alerts"`
		} `json:"site"`
	}
	if err := json.Unmarshal(b, &d); err != nil {
		return 0, fmt.Errorf("ZAP's report could not be read")
	}
	n := 0
	for _, s := range d.Site {
		for _, a := range s.Alerts {
			n++
			var f *Finding
			for i, x := range a.Instances {
				if i == 25 {
					break
				}
				dt := x.Method
				if x.Param != "" {
					dt += ", parameter " + x.Param
				}
				if x.Attack != "" {
					dt += ", sent: " + x.Attack
				}
				f = c.add("WEB-ACTIVE", a.PluginID+a.Alert, Location{Where: x.URI, Excerpt: x.Evidence, Detail: dt}, "zap", "Ran a ZAP full scan, which sends attack requests and studies the replies.")
			}
			if f == nil {
				f = c.add("WEB-ACTIVE", a.PluginID+a.Alert, Location{Where: "site-wide"}, "zap", "Ran a ZAP full scan.")
			}
			f.Title = "ZAP: " + a.Alert
			setSev(f, map[string]string{"3": "high", "2": "medium", "1": "low", "0": "info"}[a.Risk], "Severity is ZAP's own rating.")
			f.Why = clip(plain(a.Desc), 900)
			if p := plain(a.Solution); p != "" {
				f.Fix = []string{clip(p, 900), "Reproduce it by hand before changing code; active scanners do report false alarms."}
			}
			for _, u := range regexp.MustCompile(`https://[^\s<]+`).FindAllString(a.Reference, 4) {
				f.Sources = addSource(f.Sources, Source{"Reference given by ZAP: " + clip(u, 80), u})
			}
			f.Sources = addSource(f.Sources, Source{"ZAP alert " + a.PluginID, "https://www.zaproxy.org/docs/alerts/" + a.PluginID + "/"})
		}
	}
	return n, nil
}
