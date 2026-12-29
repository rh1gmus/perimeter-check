package main

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

func inContainer() bool {
	if _, err := os.Stat("/.dockerenv"); err == nil {
		return true
	}
	if _, err := os.Stat("/run/.containerenv"); err == nil {
		return true
	}
	if b, err := os.ReadFile("/proc/1/cgroup"); err == nil && regexp.MustCompile(`docker|kubepods|containerd|lxc`).Match(b) {
		return true
	}
	return os.Getenv("container") != ""
}

type listener struct {
	addr net.IP
	port int
	proc string
}

func parseHexIP(s string) net.IP {
	b, err := hex.DecodeString(s)
	if err != nil {
		return nil
	}
	for i := 0; i+3 < len(b); i += 4 {
		b[i], b[i+1], b[i+2], b[i+3] = b[i+3], b[i+2], b[i+1], b[i]
	}
	return net.IP(b)
}

func listeners() ([]listener, error) {
	inode := map[string]string{}
	fds, _ := filepath.Glob("/proc/[0-9]*/fd/*")
	for _, p := range fds {
		if t, err := os.Readlink(p); err == nil && strings.HasPrefix(t, "socket:[") {
			pid := strings.Split(p, "/")[2]
			comm, _ := os.ReadFile("/proc/" + pid + "/comm")
			inode[strings.Trim(t[7:], "[]")] = strings.TrimSpace(string(comm)) + " (pid " + pid + ")"
		}
	}
	var out []listener
	read := 0
	for _, f := range []string{"/proc/net/tcp", "/proc/net/tcp6"} {
		b, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		read++
		for _, l := range strings.Split(string(b), "\n")[1:] {
			w := strings.Fields(l)
			if len(w) < 10 || w[3] != "0A" {
				continue
			}
			a, p, _ := strings.Cut(w[1], ":")
			n, _ := strconv.ParseInt(p, 16, 32)
			out = append(out, listener{parseHexIP(a), int(n), inode[w[9]]})
		}
	}
	if read == 0 {
		return nil, fmt.Errorf("could not read /proc/net/tcp")
	}
	return out, nil
}

func sshdSettings() (map[string]string, string) {
	set := map[string]string{}
	for _, b := range []string{"/usr/sbin/sshd", "/sbin/sshd"} {
		if out, err := exec.Command(b, "-T").Output(); err == nil {
			for _, l := range strings.Split(string(out), "\n") {
				if k, v, ok := strings.Cut(strings.TrimSpace(l), " "); ok {
					set[strings.ToLower(k)] = strings.ToLower(v)
				}
			}
			return set, "Asked the SSH server for its effective settings with sshd -T."
		}
	}
	files := []string{}
	main, err := os.ReadFile("/etc/ssh/sshd_config")
	if err != nil {
		return nil, ""
	}
	if regexp.MustCompile(`(?mi)^\s*Include\s+.*sshd_config\.d`).Match(main) {
		files, _ = filepath.Glob("/etc/ssh/sshd_config.d/*.conf")
	}
	for _, f := range append(files, "/etc/ssh/sshd_config") {
		b, _ := os.ReadFile(f)
		for _, l := range strings.Split(string(b), "\n") {
			w := strings.Fields(strings.Replace(l, "=", " ", 1))
			if len(w) < 2 || strings.HasPrefix(w[0], "#") {
				continue
			}
			k := strings.ToLower(w[0])
			if k == "match" {
				break
			}
			if _, ok := set[k]; !ok { // the first value wins
				set[k] = strings.ToLower(w[1])
			}
		}
	}
	for k, v := range map[string]string{"permitrootlogin": "prohibit-password", "passwordauthentication": "yes", "permitemptypasswords": "no"} {
		if set[k] == "" {
			set[k] = v
		}
	}
	return set, "Read /etc/ssh/sshd_config and its include folder, applying documented defaults. sshd -T needs root, so Match blocks were not evaluated."
}

func scanHost(c *collector) {
	if c.ev.InContainer {
		c.ev.Warnings = append(c.ev.Warnings, "The host checks ran inside a container or sandbox. They describe that container, not the machine or server your project really runs on. Run the engine on the real host for a meaningful result.")
	}
	ls, err := listeners()
	if err != nil {
		c.errs["HOST-PORT-RISKY"], c.errs["HOST-PORT-OPEN"] = err.Error(), err.Error()
	}
	c.saw(len(ls)+1, "HOST-PORT-RISKY", "HOST-PORT-OPEN")
	seen := map[string]bool{}
	for _, l := range ls {
		if l.addr == nil || l.addr.IsLoopback() {
			continue
		}
		k := fmt.Sprint(l.port, l.proc)
		if seen[k] {
			continue
		}
		seen[k] = true
		who := l.proc
		if who == "" {
			who = "owner not visible from here"
		}
		a := l.addr.String()
		if l.addr.IsUnspecified() {
			a = "all addresses"
		}
		const m = "Read the kernel's list of listening TCP sockets from /proc/net."
		if svc := riskyPorts[l.port]; svc != "" {
			c.add("HOST-PORT-RISKY", "", Location{Where: "tcp/" + itoa(l.port), Detail: fmt.Sprintf("%s, listening on %s, %s. The service name is inferred from the port number.", svc, a, who)}, "engine", m)
		} else {
			c.add("HOST-PORT-OPEN", "", Location{Where: "tcp/" + itoa(l.port), Detail: "Listening on " + a + ", " + who}, "engine", m)
		}
	}
	if s, how := sshdSettings(); s != nil {
		c.saw(1, "HOST-SSH-ROOT", "HOST-SSH-PASS", "HOST-SSH-EMPTY")
		pw := s["passwordauthentication"] == "yes"
		if s["permitrootlogin"] == "yes" && pw {
			c.add("HOST-SSH-ROOT", "", Location{Where: "sshd", Excerpt: "PermitRootLogin yes", Detail: "PasswordAuthentication is also yes."}, "engine", how)
		}
		if pw {
			c.add("HOST-SSH-PASS", "", Location{Where: "sshd", Excerpt: "PasswordAuthentication yes"}, "engine", how)
		}
		if s["permitemptypasswords"] == "yes" {
			c.add("HOST-SSH-EMPTY", "", Location{Where: "sshd", Excerpt: "PermitEmptyPasswords yes"}, "engine", how)
		}
	}
	firewall(c)
	c.saw(1, "HOST-SOCKET")
	if fi, err := os.Stat("/var/run/docker.sock"); err == nil && fi.Mode().Perm()&0o002 != 0 {
		c.add("HOST-SOCKET", "", Location{Where: "/var/run/docker.sock", Detail: fmt.Sprintf("Mode %04o", fi.Mode().Perm())}, "engine", "Read the Docker socket's mode and the docker group.")
	}
	if b, err := os.ReadFile("/etc/group"); err == nil {
		for _, l := range strings.Split(string(b), "\n") {
			w := strings.Split(l, ":")
			if len(w) == 4 && w[0] == "docker" && w[3] != "" {
				c.add("HOST-SOCKET", "", Location{Where: "/etc/group", Detail: "Members of docker: " + w[3]}, "engine", "Read the Docker socket's mode and the docker group.")
			}
		}
	}
	if b, err := os.ReadFile("/etc/passwd"); err == nil {
		c.saw(1, "HOST-UID0")
		for _, l := range strings.Split(string(b), "\n") {
			w := strings.Split(l, ":")
			if len(w) > 3 && w[2] == "0" && w[0] != "root" {
				c.add("HOST-UID0", "", Location{Where: "/etc/passwd", Detail: "Account " + w[0]}, "engine", "Read the user ID of every account in /etc/passwd.")
			}
		}
	}
	sudo := append([]string{"/etc/sudoers"}, glob("/etc/sudoers.d/*")...)
	read := 0
	for _, f := range sudo {
		b, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		read++
		for i, l := range strings.Split(string(b), "\n") {
			if !strings.HasPrefix(strings.TrimSpace(l), "#") && regexp.MustCompile(`NOPASSWD:\s*ALL\b`).MatchString(l) {
				c.add("HOST-NOPASSWD", "", Location{Where: f, Line: i + 1, Excerpt: l}, "engine", "Read the sudo rules.")
			}
		}
	}
	if read == 0 {
		c.skip["HOST-NOPASSWD"] = "Reading sudo rules needs root."
	} else {
		c.saw(read, "HOST-NOPASSWD")
	}
	if fi, err := os.Stat("/etc/shadow"); err == nil {
		c.saw(1, "HOST-SHADOW")
		if fi.Mode().Perm()&0o007 != 0 {
			c.add("HOST-SHADOW", "", Location{Where: "/etc/shadow", Detail: fmt.Sprintf("Mode %04o", fi.Mode().Perm())}, "engine", "Read the file's permission bits.")
		}
	}
	if b, err := os.ReadFile("/proc/sys/kernel/randomize_va_space"); err == nil {
		c.saw(1, "HOST-ASLR")
		if v := strings.TrimSpace(string(b)); v != "2" {
			c.add("HOST-ASLR", "", Location{Where: "kernel.randomize_va_space", Detail: "Value is " + v}, "engine", "Read the kernel setting.")
		}
	}
	jobs := []string{"/etc/crontab"}
	for _, g := range []string{"/etc/cron.d/*", "/etc/cron.daily/*", "/etc/cron.hourly/*", "/etc/cron.weekly/*", "/etc/cron.monthly/*", "/etc/systemd/system/*.service", "/etc/systemd/system/*.timer"} {
		jobs = append(jobs, glob(g)...)
	}
	for _, f := range jobs {
		if fi, err := os.Stat(f); err == nil && fi.Mode().IsRegular() {
			c.saw(1, "HOST-CRON")
			if fi.Mode().Perm()&0o002 != 0 {
				c.add("HOST-CRON", "", Location{Where: f, Detail: fmt.Sprintf("Mode %04o", fi.Mode().Perm())}, "engine", "Read the permission bits of scheduled jobs and local systemd units.")
			}
		}
	}
	deb, rpm := exists("/etc/debian_version"), exists("/etc/redhat-release")
	if deb || rpm {
		c.saw(1, "HOST-UPDATES")
		on := false
		if deb {
			for _, f := range glob("/etc/apt/apt.conf.d/*") {
				b, _ := os.ReadFile(f)
				if regexp.MustCompile(`(?m)^\s*APT::Periodic::Unattended-Upgrade\s+"[1-9]`).Match(b) {
					on = true
				}
			}
		} else {
			on = exec.Command("systemctl", "is-enabled", "--quiet", "dnf-automatic.timer").Run() == nil || exec.Command("systemctl", "is-enabled", "--quiet", "dnf-automatic-install.timer").Run() == nil
		}
		if !on {
			c.add("HOST-UPDATES", "", Location{Where: "package manager", Detail: "No enabled automatic update setting was found."}, "engine", "Looked for unattended-upgrades or dnf-automatic settings.")
		}
	}
}

func glob(p string) []string { m, _ := filepath.Glob(p); return m }
func exists(p string) bool   { _, err := os.Stat(p); return err == nil }

func firewall(c *collector) {
	if os.Geteuid() != 0 {
		c.skip["HOST-FIREWALL"] = "Reading firewall rules needs root."
		return
	}
	any := false
	filter := false
	if out, err := exec.Command("nft", "list", "ruleset").Output(); err == nil {
		any = true
		filter = regexp.MustCompile(`(?s)hook input[^}]*\b(drop|reject)\b`).Match(out)
	}
	if out, err := exec.Command("iptables", "-S", "INPUT").Output(); err == nil {
		any = true
		filter = filter || regexp.MustCompile(`-P INPUT DROP|-j (DROP|REJECT|ufw|INPUT_)`).Match(out)
	}
	if out, err := exec.Command("ufw", "status").Output(); err == nil {
		any = true
		filter = filter || strings.Contains(string(out), "Status: active")
	}
	if !any {
		c.skip["HOST-FIREWALL"] = "None of nft, iptables or ufw could be run, so the state is unknown."
		return
	}
	c.saw(1, "HOST-FIREWALL")
	if !filter {
		c.add("HOST-FIREWALL", "", Location{Where: "inbound rules", Detail: "No rule or policy that drops inbound traffic."}, "engine", "Listed nftables, iptables and ufw inbound rules.")
	}
}

func scanDocker(c *collector) {
	out, err := exec.Command("docker", "ps", "-q", "--no-trunc").CombinedOutput()
	if err != nil {
		c.skipArea("runtime", "Docker could not be queried: "+clip(string(out), 160))
		return
	}
	ids := strings.Fields(string(out))
	c.saw(len(ids), "DOCKER-LIVE")
	if len(ids) == 0 {
		return
	}
	b, err := exec.Command("docker", append([]string{"inspect"}, ids...)...).Output()
	if err != nil {
		c.errs["DOCKER-LIVE"] = "docker inspect failed."
		return
	}
	if err := liveContainers(c, b); err != nil {
		c.errs["DOCKER-LIVE"] = "docker inspect returned something unreadable."
	}
}

func liveContainers(c *collector, b []byte) error {
	var cs []struct {
		Name   string
		Config struct {
			User  string
			Image string
		}
		HostConfig struct {
			Privileged  bool
			NetworkMode string
			PidMode     string
			CapAdd      []string
			SecurityOpt []string
		}
		Mounts          []struct{ Source, Destination string }
		NetworkSettings struct {
			Ports map[string][]struct{ HostIp, HostPort string }
		}
	}
	if err := json.Unmarshal(b, &cs); err != nil {
		return err
	}
	for _, x := range cs {
		n := strings.TrimPrefix(x.Name, "/")
		add := func(d string) {
			c.add("DOCKER-LIVE", "", Location{Where: "container " + n, Detail: d}, "engine", "Read the live settings of every running container with docker inspect.")
		}
		if x.HostConfig.Privileged {
			add("Runs in privileged mode")
		}
		if x.HostConfig.NetworkMode == "host" {
			add("Uses the host's network")
		}
		if x.HostConfig.PidMode == "host" {
			add("Shares the host's process list")
		}
		for _, k := range x.HostConfig.CapAdd {
			if badCaps[strings.TrimPrefix(strings.ToUpper(k), "CAP_")] {
				add("Has the " + k + " capability")
			}
		}
		for _, k := range x.HostConfig.SecurityOpt {
			if strings.Contains(k, "unconfined") {
				add("Security profile off: " + k)
			}
		}
		for _, m := range x.Mounts {
			if strings.HasSuffix(m.Source, "docker.sock") {
				add("Can control Docker through " + m.Source)
			} else if hostMount.MatchString(m.Source) {
				add("Mounts " + m.Source + " from the host")
			}
		}
		ports := []string{}
		for p := range x.NetworkSettings.Ports {
			ports = append(ports, p)
		}
		sort.Strings(ports)
		for _, p := range ports {
			num, _ := strconv.Atoi(strings.SplitN(p, "/", 2)[0])
			for _, h := range x.NetworkSettings.Ports[p] {
				if svc := riskyPorts[num]; svc != "" && (h.HostIp == "0.0.0.0" || h.HostIp == "::" || h.HostIp == "") {
					add(fmt.Sprintf("Publishes %s (%s) on all addresses as port %s", p, svc, h.HostPort))
					break
				}
			}
		}
		if u := strings.SplitN(x.Config.User, ":", 2)[0]; u == "" || u == "root" || u == "0" {
			add("Main process starts as root. Many official images drop privileges afterwards; check with docker top")
		}
	}
	return nil
}
