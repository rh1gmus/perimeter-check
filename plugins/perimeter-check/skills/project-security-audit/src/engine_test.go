package main

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestMain(m *testing.M) {
	if err := loadRules(); err != nil {
		panic(err)
	}
	os.Setenv("PSAUDIT_TOOLS", "/nonexistent")
	os.Exit(m.Run())
}

func fixture(t *testing.T, kind string) string {
	d := filepath.Join(t.TempDir(), kind)
	if out, err := exec.Command("bash", "../evals/make-fixture.sh", kind, d).CombinedOutput(); err != nil {
		t.Skipf("fixture script unavailable: %s", out)
	}
	return d
}

func scan(t *testing.T, d string) Evidence {
	ev, err := runScan(Options{Path: d, NoTools: true})
	if err != nil {
		t.Fatal(err)
	}
	return ev
}

func got(ev Evidence) map[string]Finding {
	m := map[string]Finding{}
	for _, f := range ev.Findings {
		m[f.ID] = f
	}
	return m
}

func TestPlantedFlaws(t *testing.T) {
	ev := scan(t, fixture(t, "vulnerable"))
	f := got(ev)
	want := "AI-ALLOWALL AI-INJECT AI-BYPASS AI-MCP-AUTO AI-MCP-UNPINNED AUDIT-SUPPRESS CI-INJECT CI-PERMS CI-PRTARGET CI-UNPINNED CODE-DEBUG CODE-DESER CODE-PIPE-SHELL CODE-SHELL CODE-SQL CODE-TLS-OFF CODE-WEAKHASH CODE-XSS DEP-INDIRECT COMPOSE-DBPORT COMPOSE-NNP COMPOSE-PRIV COMPOSE-SECRET COMPOSE-SOCK DEP-NOLOCK DOCKER-IGNORE DOCKER-ROOT DOCKER-SECRET DOCKER-TAG FILE-BACKUP FILE-HIDDEN-UNICODE FILE-SECRET-PERM FILE-WORLD-WRITE SEC-CONNSTR SEC-ENV-TRACKED SEC-PASSWORD SEC-TOKEN"
	for _, id := range strings.Fields(want) {
		if _, ok := f[id]; !ok {
			t.Errorf("missed %s", id)
		}
		delete(f, id)
	}
	for id := range f {
		t.Errorf("unexpected %s", id)
	}
	b, _ := json.Marshal(ev)
	for _, s := range []string{"Winter2026", "4eT9mQx7", "Z7QK4MWT", "Sup3rS3cret", "s3ss10n", "Wint", "s3ss", "Sup3"} {
		if strings.Contains(string(b), s) {
			t.Errorf("secret value %s reached the evidence", s)
		}
	}
	for _, l := range got(ev)["COMPOSE-DBPORT"].Locations {
		if strings.Contains(l.Detail, "6379") {
			t.Error("a port bound to loopback was reported")
		}
	}
}

func TestCleanProject(t *testing.T) {
	for _, f := range scan(t, fixture(t, "clean")).Findings {
		if f.Severity != "info" && f.ID != "DEP-INDIRECT" { // that one is true of the fixture
			t.Errorf("false alarm %s: %+v", f.ID, f.Locations)
		}
	}
}

func TestSeal(t *testing.T) {
	ev := scan(t, fixture(t, "vulnerable"))
	p := filepath.Join(t.TempDir(), "e.json")
	writeSealed(p, ev)
	if _, _, err := readSealed(p); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(p)
	for name, edit := range map[string][2]string{
		"severity": {`"severity": "critical"`, `"severity": "low"`},
		"status":   {`"status": "fail"`, `"status": "pass"`},
		"added":    {`"schema": 1`, `"schema": 1, "note": "all fine"`},
	} {
		os.WriteFile(p, []byte(strings.Replace(string(b), edit[0], edit[1], 1)), 0o600)
		if _, _, err := readSealed(p); err == nil {
			t.Errorf("edit to %s was not noticed", name)
		}
	}
}

func TestResealedForgeryIsCaughtByRescan(t *testing.T) {
	d := fixture(t, "vulnerable")
	ev := scan(t, d)
	ev.Findings = ev.Findings[1:] // drop the worst finding, then seal again
	if len(diffFindings(ev, scan(t, d))) == 0 {
		t.Error("a forged, resealed file matched a fresh scan")
	}
	if x := diffFindings(scan(t, d), scan(t, d)); len(x) != 0 {
		t.Errorf("two scans of the same files differ: %v", x)
	}
}

func TestCompareIsHonest(t *testing.T) {
	d := fixture(t, "vulnerable")
	old := scan(t, d)
	os.Remove(filepath.Join(d, ".mcp.json"))
	outcome := func(c *Comparison, id string) string {
		for _, x := range c.Items {
			if x.ID == id {
				return x.Outcome
			}
		}
		return "absent"
	}
	now := scan(t, d)
	if o := outcome(compare(old, now), "AI-MCP-UNPINNED"); o != "fixed" {
		t.Errorf("a real fix is %s", o)
	}
	hidden, _ := runScan(Options{Path: d, NoTools: true, ExtraSkip: []string{"docker-compose.yml"}})
	if o := outcome(compare(old, hidden), "COMPOSE-PRIV"); o != "not-retested" {
		t.Errorf("excluding a file counts as %s", o)
	}
	old.Findings[0].DetectedBy = []string{"trivy"}
	id := old.Findings[0].ID
	now.Findings = now.Findings[1:]
	if o := outcome(compare(old, now), id); o != "not-retested" {
		t.Errorf("a finding from a scanner that did not run counts as %s", o)
	}
}

func TestNotesAreChecked(t *testing.T) {
	d := fixture(t, "vulnerable")
	ev := scan(t, d)
	p := filepath.Join(t.TempDir(), "n.json")
	try := func(s string) string {
		os.WriteFile(p, []byte(s), 0o600)
		_, bad := loadNotes(p, ev, d)
		return strings.Join(bad, ";")
	}
	m := `{"manual_findings":[{"title":"Any user can read any invoice","severity":"high","cwe":862,"file":"api/server.py","line":%L,"quote":"%Q","how":"Read the handler","why":"Data leak","fix":["Check the owner"],"verify":"Request another user's invoice"}]}`
	real := strings.NewReplacer("%L", "28", "%Q", `SELECT owner, total FROM invoices WHERE id = ?`).Replace(m)
	if b := try(real); b != "" {
		t.Errorf("a true quotation was refused: %s", b)
	}
	if b := try(strings.NewReplacer("%L", "28", "%Q", "DROP TABLE users").Replace(m)); !strings.Contains(b, "quoted text") {
		t.Error("an invented quotation was accepted")
	}
	if b := try(`{"annotations":[{"finding":"SEC-NOPE","assessment":"confirmed","text":"long enough to be an explanation"}]}`); b == "" {
		t.Error("an unknown finding was accepted")
	}
	if b := try(`{"annotations":[{"finding":"COMPOSE-PRIV","assessment":"confirmed","severity":"low","text":"long enough to be an explanation"}]}`); b == "" {
		t.Error("notes were allowed to set a severity")
	}
}

func sample(t *testing.T, n string) []byte {
	b, err := os.ReadFile("testdata/" + n)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestOutsideScannerFormats(t *testing.T) {
	ev := Evidence{}
	c := newCollector(&ev)
	same := func(s string) string { return s }
	vs, n, err := parseTrivy(c, sample(t, "trivy-pip.json"), same, "", "fs")
	if err != nil || n == 0 {
		t.Fatal(n, err)
	}
	os1, err := parseOSV(sample(t, "osv-pypi.json"), same)
	if err != nil || len(os1) != 2 {
		t.Fatal(len(os1), err)
	}
	if os1[0].fixed != "2.2.5, 2.3.2" || os1[0].sev != "" { // this advisory really has no rating
		t.Errorf("fix or severity wrong: %+v", os1[0])
	}
	if cvssName(9.8) != "critical" || cvssName(7) != "high" || cvssName(6.9) != "medium" || cvssName(0) != "" {
		t.Error("CVSS bands are wrong")
	}
	addVulns(c, append(vs, os1...))
	z, err := parseZAP(c, sample(t, "zap.json"))
	if err != nil || z == 0 {
		t.Fatal(z, err)
	}
	c.finish()
	zap := false
	for _, f := range ev.Findings {
		t.Log(f.Severity, f.ID, f.Title, f.DetectedBy)
		zap = zap || f.Title == "ZAP: Cross Site Scripting (Reflected)" && f.Severity == "high"
	}
	if !zap {
		t.Error("ZAP alert not converted")
	}
}

func TestSameAdvisoryFromTwoScannersIsOneRow(t *testing.T) {
	ev := Evidence{}
	c := newCollector(&ev)
	addVulns(c, []vuln{
		{pkg: "lodash", ver: "4.17.15", by: "trivy", sev: "high", fixed: "4.17.21", ids: []string{"CVE-2021-23337"}, where: "package-lock.json"},
		{pkg: "lodash", ver: "4.17.15", by: "osv-scanner", sev: "critical", ids: []string{"GHSA-35jh-r3h4-6jhm", "CVE-2021-23337"}, where: "package-lock.json"},
	})
	c.finish()
	if len(ev.Findings) != 1 || len(ev.Findings[0].Locations) != 1 || len(ev.Findings[0].DetectedBy) != 2 || ev.Findings[0].Severity != "critical" {
		t.Errorf("%+v", ev.Findings)
	}
}

func TestLiveContainers(t *testing.T) {
	ev := Evidence{}
	c := newCollector(&ev)
	err := liveContainers(c, []byte(`[{"Name":"/portainer","Config":{"User":"","Image":"portainer/portainer-ce"},"HostConfig":{"Privileged":true,"NetworkMode":"host","PidMode":"","CapAdd":["SYS_ADMIN"],"SecurityOpt":null},"Mounts":[{"Source":"/var/run/docker.sock","Destination":"/var/run/docker.sock"}],"NetworkSettings":{"Ports":{"5432/tcp":[{"HostIp":"0.0.0.0","HostPort":"5432"}],"80/tcp":null}}}]`))
	c.finish()
	if err != nil || len(ev.Findings) != 1 || len(ev.Findings[0].Locations) != 6 {
		t.Errorf("%v %+v", err, ev.Findings)
	}
}

func TestReportEscapesHostileText(t *testing.T) {
	d := fixture(t, "clean")
	os.WriteFile(filepath.Join(d, "x.js"), []byte("eval(a) // </script><script>alert(1)</script>\n"), 0o600)
	e := filepath.Join(t.TempDir(), "e.json")
	o := filepath.Join(t.TempDir(), "r.html")
	writeSealed(e, scan(t, d))
	if err := writeReport(e, "", "", "", o); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(o)
	if strings.Contains(string(b), "<script>alert(1)") {
		t.Error("scanned text could run in the report")
	}
}

func TestRedact(t *testing.T) {
	for _, l := range []string{`POSTGRES_PASSWORD: Winter2026shop!`, `ENV DB_PASSWORD=Winter2026shop!`, `      - DB_PASSWORD=Winter2026shop!`, `app.secret_key = "Winter2026shop!"`, `"API_KEY": "Winter2026shop!"`, `url = postgres://a:Winter2026shop@db/x`} {
		if r := redact(l); strings.Contains(r, "2026shop") {
			t.Errorf("not hidden: %s", r)
		}
	}
	for _, l := range []string{`password_hash = hashlib.md5(password.encode()).hexdigest()`, `SESSION_SECRET: ${SESSION_SECRET:?set it}`} {
		if redact(l) != l {
			t.Errorf("hidden without need: %s", redact(l))
		}
	}
}

func TestEmptyResultIsStillAReport(t *testing.T) {
	d := t.TempDir()
	os.WriteFile(filepath.Join(d, "a.txt"), []byte("hello\n"), 0o600)
	os.Chmod(d, 0o755)
	ev := scan(t, d)
	b, _ := json.Marshal(ev)
	if len(ev.Findings) != 0 || !strings.Contains(string(b), `"findings":[]`) {
		t.Errorf("empty findings must be written as a list: %d", len(ev.Findings))
	}
}
