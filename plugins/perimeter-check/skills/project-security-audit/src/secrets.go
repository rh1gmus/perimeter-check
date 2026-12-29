package main

import (
	"regexp"
	"strings"
)

type secretPat struct {
	rule, name string
	re         *regexp.Regexp
	group      int
}

var secretPats = []secretPat{
	{"SEC-KEY", "private key", regexp.MustCompile(`-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----`), 0},
	{"SEC-TOKEN", "AWS access key ID", regexp.MustCompile(`\b((?:AKIA|ASIA)[A-Z2-7]{16})\b`), 1},
	{"SEC-TOKEN", "GitHub token", regexp.MustCompile(`\b(gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{60,})\b`), 1},
	{"SEC-TOKEN", "GitLab token", regexp.MustCompile(`\b(glpat-[A-Za-z0-9_\-]{20,})\b`), 1},
	{"SEC-TOKEN", "Slack token", regexp.MustCompile(`\b(xox[baprs]-[A-Za-z0-9\-]{20,})\b`), 1},
	{"SEC-TOKEN", "Slack webhook", regexp.MustCompile(`(https://hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]{20,})`), 1},
	{"SEC-TOKEN", "Discord webhook", regexp.MustCompile(`(https://(?:canary\.)?discord(?:app)?\.com/api/webhooks/\d{17,}/[A-Za-z0-9_\-]{60,})`), 1},
	{"SEC-TOKEN", "Stripe live key", regexp.MustCompile(`\b([rs]k_live_[A-Za-z0-9]{20,})\b`), 1},
	{"SEC-TOKEN", "Google API key", regexp.MustCompile(`\b(AIza[A-Za-z0-9_\-]{35})\b`), 1},
	{"SEC-TOKEN", "Anthropic API key", regexp.MustCompile(`\b(sk-ant-[A-Za-z0-9_\-]{30,})`), 1},
	{"SEC-TOKEN", "OpenAI API key", regexp.MustCompile(`\b(sk-(?:proj|svcacct|admin)-[A-Za-z0-9_\-]{30,})`), 1},
	{"SEC-TOKEN", "npm token", regexp.MustCompile(`\b(npm_[A-Za-z0-9]{36})\b`), 1},
	{"SEC-TOKEN", "DigitalOcean token", regexp.MustCompile(`\b(do[opr]_v1_[a-f0-9]{64})\b`), 1},
	{"SEC-TOKEN", "SendGrid key", regexp.MustCompile(`\b(SG\.[A-Za-z0-9_\-]{20,}\.[A-Za-z0-9_\-]{35,})\b`), 1},
	{"SEC-TOKEN", "Azure storage key", regexp.MustCompile(`AccountKey=([A-Za-z0-9+/]{80,}={0,2})`), 1},
	{"SEC-CONNSTR", "connection string", regexp.MustCompile(`(?i)\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqps?|mssql|ftp)(?:\+\w+)?://[^\s:/@"']*:([^\s@/"']{3,})@`), 1},
	{"SEC-CONNSTR", "connection string", regexp.MustCompile(`(?i)(?:Server|Data Source)=[^;"']+;[^"'\n]*(?:Password|Pwd)=([^;"'\s]{3,})`), 1},
	{"SEC-PASSWORD", "literal secret", regexp.MustCompile(`(?i)(?:^|[^a-z])[\w.\-]*(?:passw(?:or)?d|passwd|secret(?:_?key)?|api_?key|auth_?token|access_?token|private_?token|client_?secret)["']?\s*(?::|=|=>|:=)\s*["']([^"'\s]{6,})["']`), 1},
}

var envAssign = regexp.MustCompile(`^\s*(?:export\s+|ENV\s+|ARG\s+|-\s+)?["']?[A-Z0-9_]*(?:PASSW(?:OR)?D|SECRET|API_?KEY|TOKEN|PRIVATE_KEY)[A-Z0-9_]*["']?\s*[=:]\s*["']?([^\s"'#]{6,})`)

var placeholder = regexp.MustCompile(`(?i)^(\$\{?.*|<.*>|\{\{.*|%.*%|x{4,}.*|\*{3,}.*|\.{3,}|your[_\- ].*|.*[_\-]here$|change[_\-]?me.*|replace[_\-]?.*|example.*|placeholder.*|dummy.*|todo.*|none|null|undefined|true|false|string|process\.env.*|os\.environ.*|env\(.*|test|password|secret|redacted.*|/run/secrets/.*|/.*/secrets?/.*)$`)

func isPlaceholder(v string) bool {
	if placeholder.MatchString(v) || strings.Contains(v, "EXAMPLE") || strings.Contains(v, "${") || strings.Contains(v, "$(") {
		return true
	}
	seen := map[rune]bool{}
	for _, r := range v {
		seen[r] = true
	}
	return len(seen) < 4
}

func mask(v string) string { return "[hidden, " + itoa(len(v)) + " characters]" }

// maskToken keeps the first four characters, which name the provider and are the same in every key.
func maskToken(v string) string { return v[:4] + mask(v) }

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	s := ""
	for ; n > 0; n /= 10 {
		s = string(rune('0'+n%10)) + s
	}
	return s
}

// redact removes secret values from any text before it can reach the evidence file or the report.
func redact(s string) string {
	for _, p := range secretPats {
		if p.group == 0 {
			continue
		}
		m := mask
		if p.rule == "SEC-TOKEN" && !strings.Contains(p.name, "webhook") && p.name != "Azure storage key" {
			m = maskToken
		}
		s = replaceGroup(p.re, s, p.group, m)
	}
	return replaceGroup(envAssign, s, 1, mask)
}

func replaceGroup(re *regexp.Regexp, s string, g int, hide func(string) string) string {
	m := re.FindAllStringSubmatchIndex(s, -1)
	for i := len(m) - 1; i >= 0; i-- {
		a, b := m[i][2*g], m[i][2*g+1]
		if a < 0 || strings.Contains(s[a:b], "[hidden") || isPlaceholder(s[a:b]) {
			continue
		}
		s = s[:a] + hide(s[a:b]) + s[b:]
	}
	return s
}
