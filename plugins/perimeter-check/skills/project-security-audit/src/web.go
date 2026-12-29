package main

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"
)

const userAgent = "psaudit/" + engineVersion + " (security audit requested by the site owner)"

func proxied(u *url.URL) bool {
	p, err := http.ProxyFromEnvironment(&http.Request{URL: u})
	return err == nil && p != nil
}

func scanURL(c *collector, raw string) {
	u, err := url.Parse(raw)
	webRules := []string{"WEB-HTTP", "WEB-CSP", "WEB-FRAME", "WEB-NOSNIFF", "WEB-COOKIE", "WEB-VERSION", "WEB-EXPOSED", "WEB-LISTING", "WEB-CORS", "WEB-TRACE"}
	fail := func(why string) {
		for _, id := range append(webRules, "WEB-HSTS", "WEB-TLSOLD", "WEB-CERT") {
			c.errs[id] = raw + ": " + why
		}
	}
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		fail("not a valid http or https address.")
		return
	}
	if u.Path == "" {
		u.Path = "/"
	}
	// certificates are examined separately, so a bad one does not stop the other checks
	tr := &http.Transport{Proxy: http.ProxyFromEnvironment, TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, DisableKeepAlives: true}
	cl := &http.Client{Timeout: 12 * time.Second, Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	do := func(method, target string, hdr map[string]string) (*http.Response, string, error) {
		rq, err := http.NewRequest(method, target, nil)
		if err != nil {
			return nil, "", err
		}
		rq.Header.Set("User-Agent", userAgent)
		for k, v := range hdr {
			rq.Header.Set(k, v)
		}
		rs, err := cl.Do(rq)
		if err != nil {
			return nil, "", err
		}
		defer rs.Body.Close()
		b, _ := io.ReadAll(io.LimitReader(rs.Body, 256<<10))
		return rs, string(b), nil
	}
	// follow up to 3 redirects on the same host so that headers are read from the real page
	target := u.String()
	var rs *http.Response
	var body string
	for i := 0; i < 4; i++ {
		rs, body, err = do("GET", target, nil)
		if err != nil {
			fail("could not be reached: " + clip(err.Error(), 160))
			return
		}
		loc, e := rs.Location()
		if e != nil {
			break
		}
		if loc.Hostname() != u.Hostname() {
			c.ev.Warnings = append(c.ev.Warnings, raw+" redirects to another host ("+loc.Hostname()+"). That host was not checked.")
			break
		}
		target = loc.String()
	}
	if rs.StatusCode >= 500 {
		c.ev.Warnings = append(c.ev.Warnings, fmt.Sprintf("%s answered with status %d, so its headers may come from an error page.", raw, rs.StatusCode))
	}
	c.saw(1, webRules...)
	const m = "Requested the page and read the response headers."
	h := rs.Header
	csp := h.Get("Content-Security-Policy")
	add := func(rule, ex, d string) {
		c.add(rule, "", Location{Where: target, Excerpt: ex, Detail: d}, "engine", m)
	}
	if strings.HasPrefix(target, "http://") {
		add("WEB-HTTP", fmt.Sprintf("HTTP %d with no redirect to HTTPS", rs.StatusCode), "")
	}
	if strings.HasPrefix(target, "https://") {
		c.saw(1, "WEB-HSTS")
		if h.Get("Strict-Transport-Security") == "" {
			add("WEB-HSTS", "", "Header is missing.")
		}
	}
	html := strings.Contains(h.Get("Content-Type"), "html")
	if html && csp == "" {
		d := "Header is missing."
		if h.Get("Content-Security-Policy-Report-Only") != "" {
			d = "Only a report-only policy is sent."
		} else if regexp.MustCompile(`(?i)<meta[^>]+content-security-policy`).MatchString(body) {
			d = ""
		}
		if d != "" {
			add("WEB-CSP", "", d)
		}
	}
	if html && !strings.Contains(csp, "frame-ancestors") && h.Get("X-Frame-Options") == "" {
		add("WEB-FRAME", "", "Neither frame-ancestors nor X-Frame-Options is sent.")
	}
	if !strings.EqualFold(h.Get("X-Content-Type-Options"), "nosniff") {
		add("WEB-NOSNIFF", "", "Header is missing.")
	}
	for _, k := range rs.Cookies() {
		miss := []string{}
		if !k.HttpOnly {
			miss = append(miss, "HttpOnly")
		}
		if !k.Secure {
			miss = append(miss, "Secure")
		}
		if k.SameSite == 0 {
			miss = append(miss, "SameSite")
		}
		if len(miss) > 0 {
			add("WEB-COOKIE", "", "Cookie "+k.Name+" lacks "+strings.Join(miss, ", ")+".")
		}
	}
	for _, k := range []string{"Server", "X-Powered-By", "X-AspNet-Version"} {
		if v := h.Get(k); regexp.MustCompile(`\d+\.\d+`).MatchString(v) || k != "Server" && v != "" {
			add("WEB-VERSION", k+": "+v, "")
		}
	}
	if regexp.MustCompile(`(?i)<title>(Index of|Directory listing for) `).MatchString(body) {
		add("WEB-LISTING", "", "The page is a folder index.")
	}
	const evil = "https://audit-probe.example"
	if r2, _, err := do("GET", target, map[string]string{"Origin": evil}); err == nil {
		if r2.Header.Get("Access-Control-Allow-Origin") == evil && r2.Header.Get("Access-Control-Allow-Credentials") == "true" {
			c.add("WEB-CORS", "", Location{Where: target, Excerpt: "Access-Control-Allow-Origin: " + evil, Detail: "Credentials are allowed too."}, "engine", "Sent a request with a made-up Origin header and read what came back.")
		}
	}
	if r3, b3, err := do("TRACE", target, map[string]string{"X-Audit": "trace-probe"}); err == nil && r3.StatusCode == 200 && strings.Contains(b3, "trace-probe") {
		add("WEB-TRACE", "", "The request was echoed back.")
	}
	base := u.Scheme + "://" + u.Host
	if t, err := url.Parse(target); err == nil {
		base = t.Scheme + "://" + t.Host
	}
	for _, p := range exposedPaths {
		r, b, err := do("GET", base+p.path, nil)
		if err != nil || r.StatusCode != 200 || !p.sig.MatchString(b) || !p.page && strings.HasPrefix(strings.TrimSpace(b), "<") {
			continue
		}
		rule := "WEB-EXPOSED"
		c.add(rule, "", Location{Where: base + p.path, Detail: p.what + ". Contents are not copied into this report."}, "engine", fmt.Sprintf("Requested %d well-known private paths and checked that each reply had the expected contents, so a catch-all page is not reported.", len(exposedPaths)))
	}
	if t, _ := url.Parse(target); t != nil && t.Scheme == "https" {
		tlsChecks(c, t)
	}
}

var exposedPaths = []struct {
	path, what string
	sig        *regexp.Regexp
	page       bool // an HTML page is expected
}{
	{"/.git/HEAD", "Git repository, from which the source and history can be rebuilt", regexp.MustCompile(`^(ref: refs/|[0-9a-f]{40})`), false},
	{"/.git/config", "Git configuration", regexp.MustCompile(`(?m)^\[core\]`), false},
	{"/.env", "Environment file", regexp.MustCompile(`(?m)^\s*[A-Z][A-Z0-9_]+\s*=`), false},
	{"/.env.local", "Environment file", regexp.MustCompile(`(?m)^\s*[A-Z][A-Z0-9_]+\s*=`), false},
	{"/.env.production", "Environment file", regexp.MustCompile(`(?m)^\s*[A-Z][A-Z0-9_]+\s*=`), false},
	{"/docker-compose.yml", "Compose file", regexp.MustCompile(`(?m)^services\s*:`), false},
	{"/compose.yaml", "Compose file", regexp.MustCompile(`(?m)^services\s*:`), false},
	{"/.htpasswd", "Password file", regexp.MustCompile(`(?m)^[^:\s<]+:(\$|\{SHA\})`), false},
	{"/id_rsa", "Private key", regexp.MustCompile(`PRIVATE KEY-----`), false},
	{"/.ssh/id_ed25519", "Private key", regexp.MustCompile(`PRIVATE KEY-----`), false},
	{"/.aws/credentials", "AWS credentials", regexp.MustCompile(`aws_access_key_id`), false},
	{"/.npmrc", "npm configuration", regexp.MustCompile(`_authToken`), false},
	{"/backup.sql", "Database dump", regexp.MustCompile(`(?i)(CREATE TABLE|INSERT INTO|-- MySQL dump|PostgreSQL database dump)`), false},
	{"/dump.sql", "Database dump", regexp.MustCompile(`(?i)(CREATE TABLE|INSERT INTO|-- MySQL dump|PostgreSQL database dump)`), false},
	{"/phpinfo.php", "PHP configuration page", regexp.MustCompile(`<title>phpinfo\(\)|PHP Version`), true},
	{"/server-status", "Apache status page", regexp.MustCompile(`Apache Server Status`), true},
	{"/actuator/env", "Spring settings", regexp.MustCompile(`"propertySources"`), false},
	{"/debug/pprof/", "Go profiler", regexp.MustCompile(`(?i)Types of profiles available`), true},
	{"/.claude/settings.local.json", "AI agent settings", regexp.MustCompile(`"permissions"`), false},
}

func tlsChecks(c *collector, u *url.URL) {
	if proxied(u) {
		for _, id := range []string{"WEB-CERT", "WEB-TLSOLD"} {
			c.skip[id] = "This machine reaches the site through a proxy, so the certificate and TLS versions seen here are not the site's own."
		}
		return
	}
	port := u.Port()
	if port == "" {
		port = "443"
	}
	addr := net.JoinHostPort(u.Hostname(), port)
	d := &net.Dialer{Timeout: 8 * time.Second}
	cn, err := tls.DialWithDialer(d, "tcp", addr, &tls.Config{InsecureSkipVerify: true, ServerName: u.Hostname()})
	if err != nil {
		c.errs["WEB-CERT"], c.errs["WEB-TLSOLD"] = "TLS connection failed: "+clip(err.Error(), 120), "TLS connection failed."
		return
	}
	certs := cn.ConnectionState().PeerCertificates
	cn.Close()
	c.saw(1, "WEB-CERT", "WEB-TLSOLD")
	const m = "Opened a TLS connection and checked the certificate against this machine's trusted roots."
	pool := x509.NewCertPool()
	for _, x := range certs[1:] {
		pool.AddCert(x)
	}
	if _, err := certs[0].Verify(x509.VerifyOptions{DNSName: u.Hostname(), Intermediates: pool}); err != nil {
		c.add("WEB-CERT", "", Location{Where: addr, Detail: clip(err.Error(), 200)}, "engine", m)
	} else if left := time.Until(certs[0].NotAfter); left < 14*24*time.Hour {
		c.add("WEB-CERT", "", Location{Where: addr, Detail: "Expires on " + certs[0].NotAfter.Format("2006-01-02") + ", less than 14 days away."}, "engine", m)
	}
	for _, v := range []uint16{tls.VersionTLS10, tls.VersionTLS11} {
		x, err := tls.DialWithDialer(d, "tcp", addr, &tls.Config{InsecureSkipVerify: true, ServerName: u.Hostname(), MinVersion: v, MaxVersion: v})
		if err == nil {
			x.Close()
			c.add("WEB-TLSOLD", "", Location{Where: addr, Detail: "Accepted " + tls.VersionName(v)}, "engine", "Tried to connect using only TLS 1.0, then only TLS 1.1.")
		}
	}
}

func scanNet(c *collector, host string) {
	ports := []int{}
	for p, n := range riskyPorts {
		if n != "" {
			ports = append(ports, p)
		}
	}
	sort.Ints(ports)
	type res struct {
		p    int
		open bool
	}
	if _, err := net.LookupHost(host); err != nil {
		c.errs["NET-PORT"] = host + " could not be resolved."
		return
	}
	ch := make(chan res)
	sem := make(chan bool, 12)
	for _, p := range ports {
		go func(p int) {
			sem <- true
			cn, err := net.DialTimeout("tcp", net.JoinHostPort(host, itoa(p)), 2*time.Second)
			if err == nil {
				cn.Close()
			}
			<-sem
			ch <- res{p, err == nil}
		}(p)
	}
	for range ports {
		if r := <-ch; r.open {
			c.add("NET-PORT", "", Location{Where: host + ":" + itoa(r.p), Detail: riskyPorts[r.p] + ". The service name is inferred from the port number."}, "engine", fmt.Sprintf("Tried a plain TCP connection to %d ports used by databases, admin panels and remote access, then closed it.", len(ports)))
		}
	}
	c.saw(len(ports), "NET-PORT")
}
