<div align="center">

<img src="docs/banner.png" alt="Perimeter Check: a pixel-art guard with crossed arms beside a terminal listing security findings" width="100%">

# `[perimeter-check]`

`you@host:~# psaudit scan --path . # no mercy`

**A security audit for your own projects that can't be sweet-talked.**
A compiled engine finds the problems. Claude explains them. You get a report you can work through.

[![build](https://github.com/rh1gmus/perimeter-check/actions/workflows/release.yml/badge.svg)](https://github.com/rh1gmus/perimeter-check/actions/workflows/release.yml)
[![release](https://img.shields.io/github/v/release/rh1gmus/perimeter-check?style=flat-square&color=f2b632&label=release)](https://github.com/rh1gmus/perimeter-check/releases/latest)
![Claude skill](https://img.shields.io/badge/Claude-skill-D97757?style=flat-square&logo=claude&logoColor=white)
![engine](https://img.shields.io/badge/engine-Go-00ADD8?style=flat-square&logo=go&logoColor=white)
![platform](https://img.shields.io/badge/platform-Linux%20x86--64%20%7C%20ARM64-333?style=flat-square&logo=linux&logoColor=white)
![checks](https://img.shields.io/badge/checks-88-ac1028?style=flat-square)
[![license](https://img.shields.io/badge/license-MIT-2ea043?style=flat-square)](LICENSE)

[Install](#install) · [What it checks](#what-it-checks) · [How it stays honest](#how-it-stays-honest) · [Engine only](#use-the-engine-without-claude)

</div>

![Working through a report: opening a critical finding, reading the fix and sources, ticking it off, then seeing what was not checked](docs/demo.gif)

---

## What it is

Ask an AI "is my project secure?" and you get a confident answer you can't check. Perimeter Check splits the job. `psaudit`, a compiled scanner, collects the evidence, sets every severity from a fixed table and writes the report. Claude reads the code for what a scanner can't see, such as one user opening another user's invoice, and its notes are labelled as opinion.

Ask it to mark a critical finding as low and the rating stays where it is. You can accept the risk, with your reason on record.

> [!IMPORTANT]
> Use it only on systems you own or have permission to test.

## The report

![An open drawer on a critical finding, with the evidence, the fix and how to check it](docs/drawer.png)

One HTML file, no network requests, light and dark.

- **A work plan in order**, from "stop what is exposed now" to "tidy up", with progress that survives a reload and exports to a file
- **A drawer per finding**: why it matters, how it was found, the exact line, the fix, how to check the fix, and sources
- **Copy as ticket text**, for pasting into your ticket system
- **What was checked**, and a plain list of what wasn't
- **Proof of fixes**: scan again, compare, and see what is confirmed fixed, still open or not retested

## Install

**Claude Code**

```
/plugin marketplace add rh1gmus/perimeter-check
/plugin install perimeter-check@perimeter-check
```

Then ask for a security audit, or run `/perimeter-check:project-security-audit`.

**Claude app**

Download `project-security-audit.skill` from the [latest release](https://github.com/rh1gmus/perimeter-check/releases/latest) and upload it where you manage skills, if your plan and organization allow that. It includes the engine, so nothing else is downloaded.

**By hand**

```bash
git clone https://github.com/rh1gmus/perimeter-check
cp -r perimeter-check/plugins/perimeter-check/skills/project-security-audit ~/.claude/skills/
```

## What it checks

| Area | Examples |
|---|---|
| **Secrets** | Provider keys, private keys, passwords in code, committed `.env` files, git history |
| **Code** | SQL, shell and script injection, unsafe deserialization, disabled TLS checks, weak password hashing |
| **Containers** | Privileged mode, Docker socket mounts, database ports open to the world, secrets baked into images |
| **CI** | Untrusted pull request code with secrets, script injection, unpinned actions |
| **AI agents** | Blanket command approval, unpinned MCP servers, hidden Unicode, text aimed at AI reviewers |
| **Files** | World-writable paths, setuid files, loose permissions on secrets, stray backups and binaries |
| **Host** (`--host`) | Listening ports, SSH settings, firewall, sudo rules, scheduled jobs |
| **Web** (`--url`) | Headers, cookies, CORS, TLS versions, certificates, exposed private files |
| **Dependencies** | Missing lock files, and known vulnerabilities through Trivy and OSV-Scanner |

It also drives [Trivy](https://github.com/aquasecurity/trivy), [Gitleaks](https://github.com/gitleaks/gitleaks), [OSV-Scanner](https://github.com/google/osv-scanner), [Semgrep](https://github.com/semgrep/semgrep) and [Lynis](https://github.com/CISOfy/lynis) if you want them. Versions are pinned, and Claude asks before installing any. Attack-style testing with [ZAP](https://www.zaproxy.org/) is off until you name the target and who authorised it.

## How it stays honest

| Temptation | What stops it |
|---|---|
| Lowering a rating to please you | Severity is fixed in the engine. Notes that try to change one are refused. |
| Inventing a finding | Claude must quote the code. The engine checks the quote against the file. |
| Editing the results | The evidence is sealed with SHA-256, and an edited file is refused. |
| Hiding a skipped check | Skipped and failed checks are counted at the top of the report. |
| Calling something fixed | Only the same check, run again over the same ground, can confirm a fix. |
| Leaking your secrets | Secret values are hidden before they reach the evidence or the report. |

The seal is not a signature: someone with this source could make a new one. `psaudit verify --rescan` is the stronger check, because it repeats the scan and compares.

## Use the engine without Claude

```bash
curl -fsSLO https://github.com/rh1gmus/perimeter-check/releases/download/v1.0.0/psaudit-linux-amd64
sha256sum psaudit-linux-amd64    # compare with SHA256SUMS in this repository
chmod +x psaudit-linux-amd64
sudo ./psaudit-linux-amd64 scan --path /srv/project --host --docker --out evidence.json
./psaudit-linux-amd64 report --evidence evidence.json --out report.html
```

Both files describe your weak points, so keep them private.

## Why you can trust the binary

The repository holds source and hashes, not binaries. On first use `scripts/psaudit.sh` downloads the engine from this repository's release, checks it against `scripts/SHA256SUMS`, and keeps it in `~/.cache/psaudit`. It refuses a file that does not match. With no release to reach, it builds from `src/` if the right Go version is installed.

The release workflow rebuilds the engine from source and stops if the result differs from the committed hashes, so you can check a release the same way: run `scripts/build.sh` with the Go version in `scripts/GO_VERSION`.

## Status

Version 1.0.0, and early. These have **not** been run end to end yet: vulnerability lookups with Trivy and OSV-Scanner, Semgrep scans, Lynis, live container checks, and the ZAP scan. The ARM64 build compiles but has not been run. Found something wrong? [Open an issue](https://github.com/rh1gmus/perimeter-check/issues).

A clean result means the checks that ran found nothing. It does not mean the project is secure.

## Layout

| Path | What it is |
|---|---|
| `.claude-plugin/marketplace.json` | Lets Claude Code install from this repository |
| `plugins/perimeter-check/` | The plugin |
| `plugins/perimeter-check/skills/project-security-audit/` | The skill: instructions, launcher, engine source, test cases |
| `.github/workflows/release.yml` | Builds, tests, verifies and publishes |

## Releasing a new version

1. Edit the source or `src/rules.yaml`.
2. Change `TAG` in the skill's `scripts/release.conf` and the download address in `SKILL.md`, and `version` in `plugin.json`.
3. Run `scripts/build.sh`, which updates `SHA256SUMS`, and commit.
4. Push a matching tag, such as `v1.0.1`. The workflow does the rest.

## License

[MIT](LICENSE). The engine includes [go-yaml](https://github.com/go-yaml/yaml), under MIT and Apache 2.0; its license is in `src/third_party/yaml`. Outside scanners are downloaded separately and keep their own licenses.

---

<div align="center">
<img src="docs/rhigmus.png" width="64" alt="Pixel-art portrait of rh1gmus"><br>
<sub>Built by <a href="https://github.com/rh1gmus">rh1gmus</a> with Claude. Nobody gets in without a scan.</sub>
</div>
