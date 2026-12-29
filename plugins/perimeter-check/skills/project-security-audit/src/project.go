package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

var skipDirs = map[string]bool{".git": true, "node_modules": true, "vendor": true, "third_party": true, ".venv": true, "venv": true, "__pycache__": true, ".tox": true, ".terraform": true, "bower_components": true, ".next": true, ".nuxt": true, ".mypy_cache": true, ".pytest_cache": true, ".cache": true}

const maxRead = 2 << 20

var testPath = regexp.MustCompile(`(?i)(^|/)(tests?|__tests__|spec|fixtures?|testdata|examples?|samples?|mocks?)(/|$)|_test\.\w+$|\.(test|spec)\.\w+$|(^|/)test_[^/]+$`)
var backupName = regexp.MustCompile(`(?i)(\.(bak|old|orig|save|swp|dump|sqlite3?|db|mdb|bacpac|pfx|p12|jks|keystore|kdbx|ppk)|~|\.sql(\.gz)?|backup[^/]*\.(zip|tar|tgz|gz|7z))$`)
var secretFile = regexp.MustCompile(`(?i)(^|/)(\.env(\.[^/]+)?|id_(rsa|dsa|ecdsa|ed25519)|[^/]*\.(pem|key|pfx|p12|ppk|kdbx)|\.npmrc|\.pypirc|\.netrc|\.pgpass|credentials(\.json)?|service[-_]account[^/]*\.json)$`)
var envExample = regexp.MustCompile(`(?i)\.(example|sample|template|dist|defaults?)$`)

type file struct {
	rel, abs, ext string
	mode          fs.FileMode
	size          int64
	text          bool
	lines         []string
	test          bool
	local         bool // ignored by git and not tracked
}

func extOf(rel string) string {
	b := filepath.Base(rel)
	l := strings.ToLower(b)
	if l == "dockerfile" || strings.HasPrefix(l, "dockerfile.") || strings.HasSuffix(l, ".dockerfile") || l == "containerfile" {
		return "Dockerfile"
	}
	if l == "makefile" {
		return "Makefile"
	}
	return strings.TrimPrefix(strings.ToLower(filepath.Ext(b)), ".")
}

func git(dir string, args ...string) (string, error) {
	// fsmonitor and hooks can run programs named by the repository being audited, so both are turned off
	a := append([]string{"-c", "core.fsmonitor=false", "-c", "core.hooksPath=/dev/null", "-c", "safe.directory=*", "-C", dir}, args...)
	c := exec.Command("git", a...)
	c.Env = append(os.Environ(), "GIT_OPTIONAL_LOCKS=0", "GIT_TERMINAL_PROMPT=0")
	out, err := c.Output()
	return string(out), err
}

func walkProject(c *collector, root string, exclude []string) []*file {
	var files []*file
	tree := []string{}
	realRoot, _ := filepath.EvalSymlinks(root)
	c.saw(0, "FILE-WORLD-WRITE")
	filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		rel, _ := filepath.Rel(root, p)
		rel = filepath.ToSlash(rel)
		if err != nil {
			c.ev.SkippedFiles = append(c.ev.SkippedFiles, rel+" (could not be read: permission or I/O error)")
			if d != nil && d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return nil
		}
		for _, x := range exclude {
			if rel == strings.Trim(x, "/") {
				c.ev.SkippedDirs = append(c.ev.SkippedDirs, rel+" (excluded by option)")
				if d.IsDir() {
					return fs.SkipDir
				}
				return nil
			}
		}
		if d.IsDir() {
			if rel != "." && skipDirs[d.Name()] {
				c.ev.SkippedDirs = append(c.ev.SkippedDirs, rel)
				return fs.SkipDir
			}
			c.saw(1, "FILE-WORLD-WRITE")
			if info.Mode().Perm()&0o002 != 0 && info.Mode()&fs.ModeSticky == 0 {
				c.add("FILE-WORLD-WRITE", "", Location{Where: rel + "/", Detail: fmt.Sprintf("Folder mode %04o", info.Mode().Perm())}, "engine", "Read the permission bits of every file and folder in the project.")
			}
			return nil
		}
		if info.Mode()&fs.ModeSymlink != 0 {
			c.saw(1, "FILE-SYMLINK-ESCAPE")
			t, err := filepath.EvalSymlinks(p)
			link, _ := os.Readlink(p)
			tree = append(tree, rel+" -> "+link)
			if err == nil && t != realRoot && !strings.HasPrefix(t, realRoot+string(filepath.Separator)) || err != nil && filepath.IsAbs(link) && !strings.HasPrefix(link, realRoot) {
				c.add("FILE-SYMLINK-ESCAPE", "", Location{Where: rel, Detail: "Points to " + link, Test: testPath.MatchString(rel)}, "engine", "Resolved every symbolic link and compared the target with the project folder.")
			}
			return nil
		}
		if !info.Mode().IsRegular() {
			c.ev.SkippedFiles = append(c.ev.SkippedFiles, rel+" (not a regular file)")
			return nil
		}
		c.ev.FilesSeen++
		f := &file{rel: rel, abs: p, ext: extOf(rel), mode: info.Mode(), size: info.Size(), test: testPath.MatchString(rel)}
		if f.size > maxRead {
			c.ev.SkippedFiles = append(c.ev.SkippedFiles, fmt.Sprintf("%s (larger than 2 MB, contents not searched)", rel))
			tree = append(tree, fmt.Sprintf("%s %d %d", rel, f.size, info.ModTime().Unix()))
			if fh, err := os.Open(p); err == nil {
				h := make([]byte, 8)
				fh.Read(h)
				fh.Close()
				checkMagic(c, f, h)
			}
			files = append(files, f)
			return nil
		}
		b, err := os.ReadFile(p)
		if err != nil {
			c.ev.SkippedFiles = append(c.ev.SkippedFiles, rel+" (could not be read)")
			return nil
		}
		tree = append(tree, fmt.Sprintf("%s %04o %s", rel, info.Mode().Perm(), sha(b)))
		checkMagic(c, f, b)
		n := len(b)
		if n > 8000 {
			n = 8000
		}
		if bytes.IndexByte(b[:n], 0) < 0 {
			f.text = true
			f.lines = strings.Split(string(b), "\n")
			c.ev.FilesRead++
		}
		files = append(files, f)
		return nil
	})
	sort.Strings(tree)
	c.ev.TreeSHA = sha([]byte(strings.Join(tree, "\n")))
	return files
}

func checkMagic(c *collector, f *file, b []byte) {
	c.saw(1, "FILE-BINARY")
	kind := ""
	switch {
	case bytes.HasPrefix(b, []byte("\x7fELF")):
		kind = "Linux program or library (ELF)"
	case bytes.HasPrefix(b, []byte("MZ")):
		kind = "Windows program or library (PE)"
	case bytes.HasPrefix(b, []byte{0xcf, 0xfa, 0xed, 0xfe}), bytes.HasPrefix(b, []byte{0xca, 0xfe, 0xba, 0xbe}):
		kind = "macOS program or Java class"
	case bytes.HasPrefix(b, []byte("\x00asm")):
		kind = "WebAssembly module"
	}
	if kind != "" {
		c.add("FILE-BINARY", "", Location{Where: f.rel, Detail: kind + ", SHA-256 " + fileSHA(f.abs), Test: f.test}, "engine", "Read the first bytes of every file to find compiled programs.")
	}
}

func commentLine(ext, l string) bool {
	t := strings.TrimSpace(l)
	switch ext {
	case "py", "sh", "bash", "yml", "yaml", "rb", "Dockerfile", "Makefile", "ps1", "psm1", "conf":
		return strings.HasPrefix(t, "#")
	case "js", "ts", "mjs", "cjs", "jsx", "tsx", "go", "java", "rs", "php":
		return strings.HasPrefix(t, "//") || strings.HasPrefix(t, "*") || strings.HasPrefix(t, "/*")
	case "html", "vue", "svelte":
		return strings.HasPrefix(t, "<!--")
	}
	return false
}

func hiddenRune(r rune) string {
	switch {
	case r >= 0x202A && r <= 0x202E, r >= 0x2066 && r <= 0x2069:
		return "direction control"
	case r == 0x200B, r == 0x2060, r == 0x180E:
		return "zero-width character"
	case r >= 0xE0000 && r <= 0xE007F:
		return "invisible tag character"
	}
	return ""
}

func scanProject(c *collector, root string, exclude []string) {
	files := walkProject(c, root, exclude)
	isGit := false
	tracked := map[string]bool{}
	if out, err := git(root, "rev-parse", "--is-inside-work-tree"); err == nil && strings.TrimSpace(out) == "true" {
		isGit = true
		if h, err := git(root, "rev-parse", "HEAD"); err == nil {
			c.ev.GitCommit = strings.TrimSpace(h)
		}
		// diff and ls-files rather than status, which can run filters set up by the repository
		if s, err := git(root, "ls-files", "-z"); err == nil {
			for _, x := range strings.Split(s, "\x00") {
				tracked[x] = true
			}
		}
		if s, err := git(root, "ls-files", "-m", "-o", "--exclude-standard", "-z"); err == nil {
			c.ev.GitDirty = strings.Trim(s, "\x00") != ""
		}
	}
	c.saw(1, "SEC-LOCAL")
	for _, f := range files {
		if isGit && !tracked[f.rel] {
			_, err := git(root, "check-ignore", "-q", f.rel)
			f.local = err == nil
			if f.local {
				c.localFiles[f.rel] = true
			}
		}
		scanFile(c, f)
		permChecks(c, f)
		if strings.HasPrefix(filepath.Base(f.rel), ".env") && f.ext != "envrc" && !envExample.MatchString(f.rel) && isGit {
			c.saw(1, "SEC-ENV-TRACKED", "SEC-ENV-UNIGNORED")
			m := "Compared environment files on disk with git's list of tracked and ignored files."
			if tracked[f.rel] {
				c.add("SEC-ENV-TRACKED", "", Location{Where: f.rel, Detail: "Listed by git ls-files", Test: f.test}, "engine", m)
			} else if _, err := git(root, "check-ignore", "-q", f.rel); err != nil {
				c.add("SEC-ENV-UNIGNORED", "", Location{Where: f.rel, Detail: "No .gitignore rule matches", Test: f.test}, "engine", m)
			}
		}
	}
	if !isGit {
		c.skip["SEC-ENV-TRACKED"] = "The project is not a git repository."
		c.skip["SEC-ENV-UNIGNORED"] = "The project is not a git repository."
	}
	lockChecks(c, files)
	dockerIgnore(c, root, files)
	for _, f := range files {
		if !f.text {
			continue
		}
		body := strings.Join(f.lines, "\n")
		base := strings.ToLower(filepath.Base(f.rel))
		switch {
		case f.ext == "Dockerfile":
			dockerfile(c, f)
		case (f.ext == "yml" || f.ext == "yaml") && strings.Contains(f.rel, ".github/workflows/"):
			workflow(c, f, body)
		case (f.ext == "yml" || f.ext == "yaml") && regexp.MustCompile(`(?m)^services\s*:`).MatchString(body):
			compose(c, f, body)
		case base == ".mcp.json" || base == "mcp.json" || base == "claude_desktop_config.json" || strings.HasSuffix(f.rel, ".claude/settings.json") || strings.HasSuffix(f.rel, ".claude/settings.local.json"):
			agentConfig(c, f, body)
		}
		if base == ".gitleaksignore" || base == ".trivyignore" || base == ".trivyignore.yaml" || base == ".semgrepignore" || base == "osv-scanner.toml" || base == ".gitleaks.toml" {
			c.add("AUDIT-SUPPRESS", "", Location{Where: f.rel, Detail: "Scanner ignore or configuration file"}, "engine", "Searched for scanner ignore files and inline suppression markers.")
		}
	}
}

func lineOf(f *file, sub string, from int) int {
	for i := from; i < len(f.lines); i++ {
		if strings.Contains(f.lines[i], sub) {
			return i + 1
		}
	}
	return 0
}

func scanFile(c *collector, f *file) {
	if !f.text {
		return
	}
	secretRules := []string{"SEC-KEY", "SEC-TOKEN", "SEC-CONNSTR", "SEC-PASSWORD"}
	c.saw(1, secretRules...)
	c.saw(1, "FILE-HIDDEN-UNICODE")
	isDoc := f.ext == "md" || f.ext == "rst" || f.ext == "txt"
	const sm = "Searched every line of every text file for credential formats. Values are hidden in this report."
	type cp struct {
		r *Rule
		p *Pattern
	}
	var pats []cp
	for _, r := range rules {
		hit := false
		for _, p := range r.Patterns {
			if p.exts[f.ext] || p.exts["*"] {
				pats = append(pats, cp{r, p})
				hit = true
			}
		}
		if hit {
			c.saw(1, r.ID)
		}
	}
	for i, l := range f.lines {
		if len(l) > 5000 {
			l = l[:5000]
		}
		found := false
		for _, p := range secretPats {
			m := p.re.FindStringSubmatch(l)
			if m == nil || found && p.rule != "SEC-KEY" {
				continue
			}
			if p.group > 0 && isPlaceholder(m[p.group]) {
				continue
			}
			if p.rule == "SEC-PASSWORD" && (isDoc || f.ext == "lock" || strings.HasSuffix(f.rel, "package-lock.json") || (f.ext == "yml" || f.ext == "yaml") && strings.Contains(l, "${{")) {
				continue
			}
			if p.rule == "SEC-KEY" && isDoc {
				continue
			}
			if p.rule == "SEC-KEY" && !keyBody(f.lines, i) {
				continue
			}
			found = true
			d := "Format: " + p.name
			if f.local {
				c.add("SEC-LOCAL", "", Location{Where: f.rel, Line: i + 1, Detail: d, Test: f.test}, "engine", sm+" Asked git whether each file holding one is ignored.")
				continue
			}
			c.add(p.rule, "", Location{Where: f.rel, Line: i + 1, Excerpt: l, Detail: d, Test: f.test}, "engine", sm)
		}
		for _, r := range l {
			if k := hiddenRune(r); k != "" {
				c.add("FILE-HIDDEN-UNICODE", "", Location{Where: f.rel, Line: i + 1, Detail: fmt.Sprintf("U+%04X, %s", r, k), Test: f.test}, "engine", "Looked for Unicode control characters that change or hide what a reader sees.")
				break
			}
		}
		if commentLine(f.ext, l) {
			for _, x := range pats {
				if x.r.ID == "AUDIT-SUPPRESS" && x.p.re.MatchString(l) {
					c.add(x.r.ID, "", Location{Where: f.rel, Line: i + 1, Excerpt: l, Test: f.test}, "engine", "Searched for scanner ignore files and inline suppression markers.")
				}
			}
			continue
		}
		done := map[string]bool{}
		for _, x := range pats {
			if done[x.r.ID] || !x.p.re.MatchString(l) || x.p.not != nil && x.p.not.MatchString(l) {
				continue
			}
			done[x.r.ID] = true
			c.add(x.r.ID, "", Location{Where: f.rel, Line: i + 1, Excerpt: l, Test: f.test}, "engine", "Matched a code pattern line by line. The engine does not follow data through the program, so a person should confirm where the value comes from.")
		}
	}
}

// keyBody avoids flagging code that only mentions the header text.
func keyBody(lines []string, i int) bool {
	if regexp.MustCompile(`PRIVATE KEY-----(\\n|\s)*[A-Za-z0-9+/]{30,}`).MatchString(lines[i]) {
		return true
	}
	for j := i + 1; j < len(lines) && j < i+6; j++ {
		if regexp.MustCompile(`^\s*[A-Za-z0-9+/=]{40,}\s*$`).MatchString(lines[j]) {
			return true
		}
	}
	return false
}

func permChecks(c *collector, f *file) {
	const m = "Read the permission bits of every file and folder in the project."
	c.saw(1, "FILE-WORLD-WRITE", "FILE-SUID", "FILE-BACKUP")
	pm := f.mode.Perm()
	if pm&0o002 != 0 {
		c.add("FILE-WORLD-WRITE", "", Location{Where: f.rel, Detail: fmt.Sprintf("File mode %04o", pm), Test: f.test}, "engine", m)
	}
	if f.mode&(fs.ModeSetuid|fs.ModeSetgid) != 0 {
		c.add("FILE-SUID", "", Location{Where: f.rel, Detail: "Mode " + f.mode.String(), Test: f.test}, "engine", m)
	}
	if secretFile.MatchString(f.rel) && !envExample.MatchString(f.rel) {
		pub := f.text && strings.Contains(strings.Join(f.lines, "\n"), "BEGIN CERTIFICATE") && !strings.Contains(strings.Join(f.lines, "\n"), "PRIVATE KEY")
		if !pub {
			c.saw(1, "FILE-SECRET-PERM")
			if pm&0o044 != 0 {
				c.add("FILE-SECRET-PERM", "", Location{Where: f.rel, Detail: fmt.Sprintf("File mode %04o", pm), Test: f.test}, "engine", m)
			}
		}
	}
	if backupName.MatchString(f.rel) && !regexp.MustCompile(`(?i)(migrations?|schema|init|seed)[^/]*(/|\.sql)`).MatchString(f.rel) {
		c.add("FILE-BACKUP", "", Location{Where: f.rel, Detail: fmt.Sprintf("%d bytes", f.size), Test: f.test}, "engine", "Compared file names with common backup, database and key-store extensions.")
	}
}

func lockChecks(c *collector, files []*file) {
	dirs := map[string]map[string]*file{}
	for _, f := range files {
		d := filepath.ToSlash(filepath.Dir(f.rel))
		if dirs[d] == nil {
			dirs[d] = map[string]*file{}
		}
		dirs[d][filepath.Base(f.rel)] = f
	}
	has := func(d string, names ...string) bool {
		for {
			for _, n := range names {
				if dirs[d][n] != nil {
					return true
				}
			}
			if d == "." || d == "/" {
				return false
			}
			d = filepath.ToSlash(filepath.Dir(d))
		}
	}
	const m = "Looked for a lock file beside, or above, each dependency manifest."
	keys := []string{}
	for d := range dirs {
		keys = append(keys, d)
	}
	sort.Strings(keys)
	for _, d := range keys {
		fs := dirs[d]
		if f := fs["package.json"]; f != nil && f.text && regexp.MustCompile(`"(dev|peer|optional)?[dD]ependencies"\s*:\s*\{\s*"`).MatchString(strings.Join(f.lines, " ")) {
			c.saw(1, "DEP-NOLOCK")
			if !has(d, "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "bun.lock", "bun.lockb", "npm-shrinkwrap.json") {
				c.add("DEP-NOLOCK", "", Location{Where: f.rel, Detail: "No npm, yarn, pnpm or bun lock file", Test: f.test}, "engine", m)
			}
		}
		for n, f := range fs {
			if f.text && regexp.MustCompile(`^requirements[\w.\-]*\.txt$`).MatchString(n) {
				c.saw(1, "DEP-NOLOCK")
				loose := []string{}
				for _, l := range f.lines {
					l = strings.TrimSpace(strings.SplitN(l, "#", 2)[0])
					if l == "" || strings.HasPrefix(l, "-") || strings.Contains(l, "==") || strings.Contains(l, "@") || strings.HasPrefix(l, "--hash") {
						continue
					}
					loose = append(loose, l)
				}
				all := strings.Join(f.lines, "\n")
				c.saw(1, "DEP-INDIRECT")
				if len(loose) == 0 && strings.Contains(all, "==") && !strings.Contains(all, "--hash") && !strings.Contains(all, "# via") && !has(d, "uv.lock", "poetry.lock", "Pipfile.lock", "pdm.lock", "pylock.toml") {
					c.add("DEP-INDIRECT", "", Location{Where: f.rel, Detail: "No hashes, and no sign that a tool compiled the full list", Test: f.test}, "engine", m)
				}
				if len(loose) > 0 {
					c.add("DEP-NOLOCK", "", Location{Where: f.rel, Detail: fmt.Sprintf("%d not pinned to an exact version: %s", len(loose), strings.Join(loose, ", ")), Test: f.test}, "engine", m)
				}
			}
		}
		for _, x := range [][]string{{"go.mod", "go.sum"}, {"Cargo.toml", "Cargo.lock"}, {"composer.json", "composer.lock"}, {"Gemfile", "Gemfile.lock"}} {
			if f := fs[x[0]]; f != nil && f.text {
				if x[0] == "go.mod" && !strings.Contains(strings.Join(f.lines, "\n"), "require") {
					continue
				}
				c.saw(1, "DEP-NOLOCK")
				if !has(d, x[1]) {
					c.add("DEP-NOLOCK", "", Location{Where: f.rel, Detail: "No " + x[1], Test: f.test}, "engine", m)
				}
			}
		}
	}
}

var secretName = regexp.MustCompile(`(?i)(passw(or)?d|secret|api_?key|token|private_?key)`)

func dockerfile(c *collector, f *file) {
	c.saw(1, "DOCKER-ROOT", "DOCKER-TAG", "DOCKER-SECRET", "DOCKER-ADD-URL")
	const m = "Read each Dockerfile instruction."
	stages := map[string]bool{}
	user, lastFrom, base := "", 0, ""
	for i, l := range f.lines {
		t := strings.TrimSpace(l)
		w := strings.Fields(t)
		if len(w) < 2 || strings.HasPrefix(t, "#") {
			continue
		}
		switch strings.ToUpper(w[0]) {
		case "FROM":
			a := w[1:]
			for len(a) > 0 && strings.HasPrefix(a[0], "--") {
				a = a[1:]
			}
			if len(a) == 0 {
				continue
			}
			img := a[0]
			user, lastFrom, base = "", i+1, img
			if !stages[strings.ToLower(img)] && img != "scratch" && !strings.Contains(img, "$") && !strings.Contains(img, "@sha256:") {
				tag := ""
				if k := strings.LastIndex(img, ":"); k > strings.LastIndex(img, "/") {
					tag = img[k+1:]
				}
				if tag == "" || tag == "latest" {
					c.add("DOCKER-TAG", "", Location{Where: f.rel, Line: i + 1, Excerpt: l, Test: f.test}, "engine", m)
				}
			}
			if len(a) >= 3 && strings.EqualFold(a[1], "as") {
				stages[strings.ToLower(a[2])] = true
			}
		case "USER":
			user = w[1]
		case "ADD":
			if regexp.MustCompile(`https?://`).MatchString(t) && !strings.Contains(t, "--checksum") {
				c.add("DOCKER-ADD-URL", "", Location{Where: f.rel, Line: i + 1, Excerpt: l, Test: f.test}, "engine", m)
			}
		case "ENV", "ARG":
			kv := strings.TrimSpace(t[len(w[0]):])
			k, v, ok := strings.Cut(kv, "=")
			if !ok {
				k, v, ok = strings.Cut(kv, " ")
			}
			v = strings.Trim(strings.TrimSpace(v), `"'`)
			if ok && v != "" && secretName.MatchString(k) && !regexp.MustCompile(`(?i)_FILE$`).MatchString(strings.TrimSpace(k)) && !strings.HasPrefix(v, "$") {
				c.add("DOCKER-SECRET", "", Location{Where: f.rel, Line: i + 1, Excerpt: w[0] + " " + strings.TrimSpace(k) + "=" + mask(v), Test: f.test}, "engine", m)
			}
		}
	}
	u := strings.SplitN(user, ":", 2)[0]
	if lastFrom > 0 && (u == "" || u == "root" || u == "0") && !strings.Contains(base, "nonroot") && !strings.Contains(base, "unprivileged") {
		d := "The final stage has no USER instruction. The base image could set one; the engine did not pull it to check."
		if u != "" {
			d = "The final stage switches to " + u + "."
		}
		c.add("DOCKER-ROOT", "", Location{Where: f.rel, Line: lastFrom, Excerpt: f.lines[lastFrom-1], Detail: d, Test: f.test}, "engine", m)
	}
}

var riskyPorts = map[int]string{2375: "Docker API without TLS", 2376: "Docker API", 3306: "MySQL or MariaDB", 5432: "PostgreSQL", 1433: "SQL Server", 1521: "Oracle", 27017: "MongoDB", 6379: "Redis", 11211: "Memcached", 9200: "Elasticsearch", 9300: "Elasticsearch", 5984: "CouchDB", 5672: "RabbitMQ", 15672: "RabbitMQ admin", 2379: "etcd", 2380: "etcd", 8086: "InfluxDB", 9042: "Cassandra", 5601: "Kibana", 9090: "Prometheus or Cockpit", 6443: "Kubernetes API", 10250: "Kubelet", 10255: "Kubelet", 111: "RPC bind", 2049: "NFS", 445: "SMB", 139: "NetBIOS", 3389: "Remote Desktop", 5900: "VNC", 5901: "VNC", 23: "Telnet", 21: "FTP", 873: "rsync", 8080: "", 9000: "Portainer or PHP-FPM", 9443: "Portainer", 8888: "Jupyter", 11434: "Ollama", 512: "rexec", 513: "rlogin", 514: "rsh", 161: "SNMP", 7474: "Neo4j", 9229: "Node.js debugger", 5005: "Java debugger", 4444: ""}

var badCaps = map[string]bool{"ALL": true, "SYS_ADMIN": true, "SYS_PTRACE": true, "SYS_MODULE": true, "NET_ADMIN": true, "DAC_READ_SEARCH": true, "SYS_RAWIO": true, "BPF": true}
var hostMount = regexp.MustCompile(`^(/|/etc|/root|/home|/var|/var/lib/docker|/proc|/sys|/dev|/boot|/usr|/run|/var/run|~|~/\.ssh|/etc/(shadow|passwd|ssh|sudoers).*|/root/.*|\$\{?HOME\}?|\$\{?HOME\}?/\.(ssh|aws|kube|docker).*|~/\.(aws|kube|docker).*)/?$`)

func yget(n *yaml.Node, k string) *yaml.Node {
	if n == nil || n.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(n.Content); i += 2 {
		if n.Content[i].Value == k {
			v := n.Content[i+1]
			if v.Kind == yaml.AliasNode {
				v = v.Alias
			}
			return v
		}
	}
	// merged anchors: <<: *defaults
	for i := 0; i+1 < len(n.Content); i += 2 {
		if n.Content[i].Value == "<<" {
			m := n.Content[i+1]
			list := []*yaml.Node{m}
			if m.Kind == yaml.SequenceNode {
				list = m.Content
			}
			for _, x := range list {
				if x.Kind == yaml.AliasNode {
					x = x.Alias
				}
				if v := yget(x, k); v != nil {
					return v
				}
			}
		}
	}
	return nil
}

func yitems(n *yaml.Node) []*yaml.Node {
	if n == nil || n.Kind != yaml.SequenceNode {
		return nil
	}
	return n.Content
}

func yaml1(c *collector, f *file, body string, ids ...string) *yaml.Node {
	var doc yaml.Node
	if err := yaml.Unmarshal([]byte(body), &doc); err != nil || len(doc.Content) == 0 {
		for _, id := range ids {
			c.errs[id] = "Could not parse " + f.rel + " as YAML, so it was not checked."
		}
		return nil
	}
	c.saw(1, ids...)
	return doc.Content[0]
}

func compose(c *collector, f *file, body string) {
	root := yaml1(c, f, body, "COMPOSE-PRIV", "COMPOSE-SOCK", "COMPOSE-HOSTNS", "COMPOSE-CAPS", "COMPOSE-HOSTMOUNT", "COMPOSE-DBPORT", "COMPOSE-SECRET", "COMPOSE-NNP", "DOCKER-TAG")
	svcs := yget(root, "services")
	if svcs == nil || svcs.Kind != yaml.MappingNode {
		return
	}
	const m = "Parsed the compose file and checked each service's settings."
	for i := 0; i+1 < len(svcs.Content); i += 2 {
		name, s := svcs.Content[i].Value, svcs.Content[i+1]
		if s.Kind == yaml.AliasNode {
			s = s.Alias
		}
		add := func(rule string, n *yaml.Node, detail string) {
			ex := ""
			if n.Line > 0 && n.Line <= len(f.lines) {
				ex = f.lines[n.Line-1]
			}
			if rule == "COMPOSE-SECRET" {
				ex = ""
			}
			c.add(rule, "", Location{Where: f.rel, Line: n.Line, Excerpt: ex, Detail: "Service " + name + ". " + detail, Test: f.test}, "engine", m)
		}
		if n := yget(s, "privileged"); n != nil && n.Value == "true" {
			add("COMPOSE-PRIV", n, "privileged is true.")
		}
		for _, k := range []string{"network_mode", "pid", "ipc", "userns_mode"} {
			if n := yget(s, k); n != nil && n.Value == "host" {
				add("COMPOSE-HOSTNS", n, k+" is host.")
			}
		}
		for _, n := range yitems(yget(s, "cap_add")) {
			if badCaps[strings.TrimPrefix(strings.ToUpper(n.Value), "CAP_")] {
				add("COMPOSE-CAPS", n, "Adds "+n.Value+".")
			}
		}
		nnp := false
		for _, n := range yitems(yget(s, "security_opt")) {
			if strings.Contains(n.Value, "unconfined") {
				add("COMPOSE-CAPS", n, "Security profile turned off.")
			}
			if strings.Contains(n.Value, "no-new-privileges") && !strings.HasSuffix(n.Value, "false") {
				nnp = true
			}
		}
		if !nnp {
			add("COMPOSE-NNP", svcs.Content[i], "no-new-privileges is not set.")
		}
		for _, n := range yitems(yget(s, "volumes")) {
			src, at := "", n
			if n.Kind == yaml.MappingNode {
				if x := yget(n, "source"); x != nil {
					src, at = x.Value, x
				}
			} else {
				src = strings.SplitN(n.Value, ":", 2)[0]
			}
			if strings.HasSuffix(src, "docker.sock") {
				add("COMPOSE-SOCK", at, "Mounts "+src+".")
			} else if hostMount.MatchString(src) {
				add("COMPOSE-HOSTMOUNT", at, "Mounts "+src+" from the host.")
			}
		}
		for _, n := range yitems(yget(s, "ports")) {
			ip, tgt, at := "", "", n
			if n.Kind == yaml.MappingNode {
				if x := yget(n, "host_ip"); x != nil {
					ip = x.Value
				}
				if x := yget(n, "target"); x != nil {
					tgt, at = x.Value, x
				}
				if yget(n, "published") == nil {
					continue
				}
			} else {
				v := strings.SplitN(n.Value, "/", 2)[0]
				k := strings.LastIndex(v, ":")
				if k < 0 {
					continue
				}
				tgt = v[k+1:]
				if j := strings.LastIndex(v[:k], ":"); j >= 0 {
					ip = v[:j]
				}
			}
			var p int
			fmt.Sscanf(tgt, "%d", &p)
			if svc := riskyPorts[p]; svc != "" && !strings.HasPrefix(ip, "127.") && ip != "[::1]" && ip != "::1" && !strings.HasPrefix(ip, "$") {
				add("COMPOSE-DBPORT", at, fmt.Sprintf("Port %d (%s) is published on %s.", p, svc, map[bool]string{true: "all addresses", false: ip}[ip == "" || ip == "0.0.0.0"]))
			}
		}
		if n := yget(s, "image"); n != nil && !strings.Contains(n.Value, "@sha256:") && !strings.Contains(n.Value, "$") && yget(s, "build") == nil {
			k := strings.LastIndex(n.Value, ":")
			if k <= strings.LastIndex(n.Value, "/") || strings.HasSuffix(n.Value, ":latest") {
				add("DOCKER-TAG", n, "Image has no fixed version.")
			}
		}
		env := yget(s, "environment")
		chk := func(k, v string, n *yaml.Node) {
			if v == "" || !secretName.MatchString(k) || strings.HasSuffix(strings.ToUpper(k), "_FILE") || regexp.MustCompile(`^\$\{[^}]*\}$|^\$\w+$`).MatchString(v) && !regexp.MustCompile(`:-[^}]+`).MatchString(v) || v == "true" || v == "false" {
				return
			}
			d := k + " is a literal value: " + mask(v)
			if strings.HasPrefix(v, "${") {
				d = k + " falls back to a default written in the file."
			}
			add("COMPOSE-SECRET", n, d)
		}
		if env != nil && env.Kind == yaml.MappingNode {
			for j := 0; j+1 < len(env.Content); j += 2 {
				chk(env.Content[j].Value, env.Content[j+1].Value, env.Content[j+1])
			}
		}
		for _, n := range yitems(env) {
			if k, v, ok := strings.Cut(n.Value, "="); ok {
				chk(k, v, n)
			}
		}
	}
}

var ghInject = regexp.MustCompile(`\$\{\{[^}]*github\.(head_ref|event\.(issue\.(title|body)|pull_request\.(title|body|head\.(ref|label|repo\.default_branch))|comment\.body|review\.body|review_comment\.body|discussion\.(title|body)|pages\.\S*page_name|commits\S*\.(message|author\.(email|name))|head_commit\.(message|author\.(email|name))))[^}]*\}\}`)

func workflow(c *collector, f *file, body string) {
	root := yaml1(c, f, body, "CI-PRTARGET", "CI-INJECT", "CI-UNPINNED", "CI-PERMS")
	if root == nil {
		return
	}
	const m = "Parsed each GitHub Actions workflow."
	add := func(rule string, n *yaml.Node, d string) {
		ex := ""
		if n.Line > 0 && n.Line <= len(f.lines) {
			ex = f.lines[n.Line-1]
		}
		c.add(rule, "", Location{Where: f.rel, Line: n.Line, Excerpt: ex, Detail: d}, "engine", m)
	}
	on := yget(root, "on")
	prt := false
	if on != nil {
		if on.Value == "pull_request_target" || yget(on, "pull_request_target") != nil {
			prt = true
		}
		for _, x := range yitems(on) {
			if x.Value == "pull_request_target" {
				prt = true
			}
		}
		if on.Kind == yaml.MappingNode {
			for i := 0; i < len(on.Content); i += 2 {
				if on.Content[i].Value == "pull_request_target" {
					prt = true
				}
			}
		}
	}
	jobs := yget(root, "jobs")
	if jobs == nil || jobs.Kind != yaml.MappingNode {
		return
	}
	top := yget(root, "permissions")
	if top != nil && top.Value == "write-all" {
		add("CI-PERMS", top, "Grants write-all.")
	}
	for i := 0; i+1 < len(jobs.Content); i += 2 {
		j := jobs.Content[i+1]
		if top == nil && yget(j, "permissions") == nil {
			add("CI-PERMS", jobs.Content[i], "Job "+jobs.Content[i].Value+" has no permissions block, and neither does the workflow.")
		}
		uses := func(n *yaml.Node) {
			if n == nil || strings.HasPrefix(n.Value, "./") || strings.HasPrefix(n.Value, "docker://") {
				return
			}
			a, ref, _ := strings.Cut(n.Value, "@")
			if strings.HasPrefix(a, "actions/") || strings.HasPrefix(a, "github/") {
				return
			}
			if !regexp.MustCompile(`^[0-9a-f]{40}$`).MatchString(ref) {
				add("CI-UNPINNED", n, a+" is referenced by "+map[bool]string{true: "no version", false: "the movable name " + ref}[ref == ""]+".")
			}
		}
		uses(yget(j, "uses"))
		for _, s := range yitems(yget(j, "steps")) {
			u := yget(s, "uses")
			uses(u)
			if prt && u != nil && strings.HasPrefix(u.Value, "actions/checkout") {
				if r := yget(yget(s, "with"), "ref"); r != nil && regexp.MustCompile(`pull_request\.head|head_ref|refs/pull`).MatchString(r.Value) {
					add("CI-PRTARGET", r, "Checks out the contributor's code in a pull_request_target workflow.")
				}
			}
			scripts := []*yaml.Node{yget(s, "run")}
			if u != nil && strings.HasPrefix(u.Value, "actions/github-script") {
				scripts = append(scripts, yget(yget(s, "with"), "script"))
			}
			for _, r := range scripts {
				if r == nil {
					continue
				}
				if hit := ghInject.FindString(r.Value); hit != "" {
					n := *r
					if l := lineOf(f, hit, r.Line-1); l > 0 {
						n.Line = l
					}
					add("CI-INJECT", &n, "Inserts "+hit+" into a script.")
				}
			}
		}
	}
}

func agentConfig(c *collector, f *file, body string) {
	var d map[string]any
	if json.Unmarshal([]byte(body), &d) != nil {
		for _, id := range []string{"AI-ALLOWALL", "AI-BYPASS", "AI-MCP-UNPINNED", "AI-MCP-AUTO"} {
			c.errs[id] = "Could not parse " + f.rel + " as JSON, so it was not checked."
		}
		return
	}
	const m = "Parsed AI agent and MCP configuration files in the project."
	add := func(rule, find, detail string) {
		l := lineOf(f, find, 0)
		ex := ""
		if l > 0 {
			ex = f.lines[l-1]
		}
		c.add(rule, "", Location{Where: f.rel, Line: l, Excerpt: ex, Detail: detail, Test: f.test}, "engine", m)
	}
	if strings.Contains(f.rel, ".claude/") {
		c.saw(1, "AI-ALLOWALL", "AI-BYPASS", "AI-MCP-AUTO")
		if p, ok := d["permissions"].(map[string]any); ok {
			if a, ok := p["allow"].([]any); ok {
				for _, x := range a {
					s, _ := x.(string)
					if s == "Bash" || s == "Bash(*)" || s == "Bash(:*)" || s == "*" || s == "PowerShell" || s == "PowerShell(*)" {
						add("AI-ALLOWALL", `"`+s+`"`, "Allow rule "+s+" matches every command.")
					}
				}
			}
			if s, _ := p["defaultMode"].(string); s == "bypassPermissions" {
				add("AI-BYPASS", "bypassPermissions", "defaultMode is bypassPermissions.")
			}
		}
		if b, _ := d["enableAllProjectMcpServers"].(bool); b {
			add("AI-MCP-AUTO", "enableAllProjectMcpServers", "")
		}
	}
	if sv, ok := d["mcpServers"].(map[string]any); ok {
		c.saw(1, "AI-MCP-UNPINNED")
		names := []string{}
		for n := range sv {
			names = append(names, n)
		}
		sort.Strings(names)
		for _, n := range names {
			s, _ := sv[n].(map[string]any)
			cmd, _ := s["command"].(string)
			cmd = filepath.Base(cmd)
			if cmd != "npx" && cmd != "uvx" && cmd != "bunx" && cmd != "pnpx" {
				continue
			}
			args, _ := s["args"].([]any)
			for _, x := range args {
				a, _ := x.(string)
				if a == "" || strings.HasPrefix(a, "-") {
					continue
				}
				v := ""
				if k := strings.LastIndex(a, "@"); k > 0 {
					v = a[k+1:]
				} else if k := strings.Index(a, "=="); k > 0 {
					v = a[k+2:]
				}
				if v == "" || v == "latest" || v == "next" {
					add("AI-MCP-UNPINNED", a, "Server "+n+" runs "+a+" with no fixed version.")
				}
				break
			}
		}
	}
}

func dockerIgnore(c *collector, root string, files []*file) {
	for _, f := range files {
		if f.ext != "Dockerfile" || !f.text {
			continue
		}
		c.saw(1, "DOCKER-IGNORE")
		line := 0
		for i, l := range f.lines {
			if regexp.MustCompile(`(?i)^\s*(COPY|ADD)\s+(--(chown|chmod|link)\S*\s+)*\./?\s`).MatchString(l) {
				line = i + 1
				break
			}
		}
		if line == 0 {
			continue
		}
		// the usual build context is the Dockerfile's own folder
		dir := filepath.Dir(f.abs)
		b, _ := os.ReadFile(filepath.Join(dir, ".dockerignore"))
		covers := func(name string) bool {
			for _, l := range strings.Split(string(b), "\n") {
				p := strings.Trim(strings.TrimPrefix(strings.TrimSpace(l), "**/"), "/")
				if p == "" || strings.HasPrefix(p, "#") || strings.HasPrefix(p, "!") {
					continue
				}
				if ok, _ := filepath.Match(p, name); ok {
					return true
				}
			}
			return false
		}
		left := []string{}
		es, _ := os.ReadDir(dir)
		for _, e := range es {
			n := e.Name()
			if (n == ".git" || strings.HasPrefix(n, ".env") && !envExample.MatchString(n)) && !covers(n) {
				left = append(left, n)
			}
		}
		if len(left) > 0 {
			c.add("DOCKER-IGNORE", "", Location{Where: f.rel, Line: line, Excerpt: f.lines[line-1], Detail: "Would copy: " + strings.Join(left, ", ") + ". Assumes the image is built from this Dockerfile's folder.", Test: f.test}, "engine", "Compared each Dockerfile that copies its whole folder with .dockerignore.")
		}
	}
}
