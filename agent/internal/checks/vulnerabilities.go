package checks

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/kiyesi/kiyesi/agent/internal/budget"
	"github.com/kiyesi/kiyesi/agent/internal/system"
)

type vulnerabilitiesCheck struct{}

func (vulnerabilitiesCheck) ID() string { return "vulnerabilities" }

var trivyVersionRE = regexp.MustCompile(`Version:\s*v?(\d+)\.(\d+)\.(\d+)`)

// compromisedTrivy reports the releases taken over in March 2026 (CVE-2026-33634).
func compromisedTrivy(major, minor, patch int) bool {
	return major == 0 && minor == 69 && patch >= 4 && patch <= 6
}

// trivyArgs never update the database: a scan downloads nothing.
var trivyArgs = []string{
	"--skip-db-update", "--skip-java-db-update", "--offline-scan", "--skip-check-update",
	"--scanners", "vuln", "--severity", "CRITICAL", "--ignore-unfixed",
	"--format", "json", "--quiet",
}

// trivyCache is where the server's own Trivy database lives, refreshed by
// a separate nightly job so a scan never downloads it.
const trivyCache = "/var/lib/kiyesi/trivy"

func (c vulnerabilitiesCheck) Run(ctx context.Context, env *Env) Result {
	// The last answer is reused only while nothing it depends on changed: an
	// update installed, a restart into a new kernel or a rebuilt image is
	// checked again at once, so a fixed finding does not linger.
	cs, _ := env.Containers(ctx)
	stamp := ScanStamp(env.Sys.FS, cs)
	if r, ok := env.rememberedWhile(c.ID(), stamp); ok {
		return r
	}
	// The agent close to its memory limit: the scan, the heaviest check,
	// waits for its next turn rather than slow the server.
	if budget.Skip(budget.Vulnerabilities) {
		return Skip("busy", nil)
	}
	r := c.run(ctx, env)
	env.rememberWhile(c.ID(), stamp, r)
	return r
}

// packageDatabases are where each system keeps its list of installed packages.
var packageDatabases = []string{
	"var/lib/dpkg/status",
	"lib/apk/db/installed",
	"var/lib/rpm/rpmdb.sqlite",
	"var/lib/rpm/Packages",
}

// ScanStamp sums up what the vulnerability scan's answer depends on: the
// package databases (size and time), the running kernel and the images of
// the running containers. It changes when an update is installed, the
// server restarts into a new kernel or an image is rebuilt. It reads no
// package list: a stat of a few files, cheap enough for every minute.
func ScanStamp(fsys fs.FS, containers []system.Container) string {
	h := sha256.New()
	if b, err := fs.ReadFile(fsys, "proc/sys/kernel/osrelease"); err == nil {
		fmt.Fprintf(h, "kernel %s\n", strings.TrimSpace(string(b)))
	}
	for _, p := range packageDatabases {
		if fi, err := fs.Stat(fsys, p); err == nil {
			fmt.Fprintf(h, "%s %d %d\n", p, fi.Size(), fi.ModTime().UnixNano())
		}
	}
	var images []string
	for _, c := range containers {
		if c.Status != "running" {
			continue
		}
		id := c.ImageID
		if id == "" {
			id = c.Image
		}
		images = append(images, c.Image+" "+id)
	}
	sort.Strings(images)
	for _, img := range images {
		fmt.Fprintf(h, "image %s\n", img)
	}
	return hex.EncodeToString(h.Sum(nil))[:24]
}

func (vulnerabilitiesCheck) run(ctx context.Context, env *Env) Result {
	if !env.Sys.Exec.Has("trivy") {
		return Skip("not-installed", nil)
	}
	out, err := env.Sys.Exec.Run(ctx, "trivy", "--version")
	if err != nil {
		return Skip("failed", map[string]string{"reason": err.Error()})
	}
	m := trivyVersionRE.FindStringSubmatch(string(out))
	if m == nil {
		return Skip("failed", map[string]string{"reason": "could not read the Trivy version"})
	}
	major, _ := strconv.Atoi(m[1])
	minor, _ := strconv.Atoi(m[2])
	patch, _ := strconv.Atoi(m[3])
	if compromisedTrivy(major, minor, patch) {
		return Skip("bad-version", map[string]string{"version": m[1] + "." + m[2] + "." + m[3]})
	}

	common := trivyArgs
	if _, err := fs.Stat(env.Sys.FS, strings.TrimPrefix(trivyCache, "/")+"/db/trivy.db"); err == nil {
		common = append([]string{"--cache-dir", trivyCache}, trivyArgs...)
	}
	var found []Finding
	args := append([]string{"rootfs", "--pkg-types", "os"}, common...)
	flaws, err := runTrivy(ctx, env, append(args, "/"))
	if r, stop := trivyProblem(err); stop {
		return r
	}
	if len(flaws) > 0 {
		found = append(found, systemFinding(env, flaws))
	}

	cs, err := env.Containers(ctx)
	if errors.Is(err, system.ErrNeedsRoot) && len(found) == 0 {
		return NeedsRoot()
	}
	images := map[string]bool{}
	for _, c := range cs {
		if c.Status == "running" {
			images[c.Image] = true
		}
	}
	names := make([]string, 0, len(images))
	for img := range images {
		names = append(names, img)
	}
	sort.Strings(names)
	for _, img := range names {
		args := append([]string{"image"}, common...)
		flaws, err := runTrivy(ctx, env, append(args, img))
		if r, stop := trivyProblem(err); stop {
			return r
		}
		// The image's own system packages, and the libraries of the app
		// in it (npm, Go, Python...): each is fixed in its own place.
		var packages, libraries []flaw
		for _, f := range flaws {
			if f.Class == "lang-pkgs" {
				libraries = append(libraries, f)
			} else {
				packages = append(packages, f)
			}
		}
		for _, part := range []struct {
			key   string
			flaws []flaw
		}{{"image", packages}, {"library", libraries}} {
			if len(part.flaws) == 0 {
				continue
			}
			vars := map[string]string{"count": strconv.Itoa(len(part.flaws)), "image": img, "flaws": flawWords(part.flaws), "name": imageName(img)}
			if part.key == "library" {
				vars["upgrade"], vars["where"] = upgradeWords(part.flaws), manifestWords(part.flaws)
			}
			f := Found(part.key, vars)
			// An image published by someone else is updated by them, or
			// patched on top; one built here is rebuilt.
			if publishedImage(img) {
				f.Variant = "published"
			}
			found = append(found, f)
		}
	}
	if len(found) > 0 {
		return Fail(found...)
	}
	return Pass(nil)
}

// trivyProblem turns Trivy's errors into skips. A missing database is its
// own reason, because the fix is to download it once, outside a scan.
func trivyProblem(err error) (Result, bool) {
	if err == nil {
		return Result{}, false
	}
	msg := err.Error()
	if strings.Contains(msg, "--skip-db-update cannot be specified on the first run") ||
		strings.Contains(msg, "first run cannot skip downloading DB") ||
		strings.Contains(msg, "no such file or directory") && strings.Contains(msg, "trivy.db") {
		return Skip("no-database", nil), true
	}
	if len(msg) > 160 {
		msg = msg[:160]
	}
	return Skip("failed", map[string]string{"reason": msg}), true
}

// kernelPkgRE finds the kernel version a package belongs to, such as
// linux-headers-6.8.0-146-generic: 6.8.0-146.
var kernelPkgRE = regexp.MustCompile(`^linux-(?:headers|image|image-unsigned|modules|modules-extra|tools|cloud-tools|buildinfo)-(\d+\.\d+\.\d+-\d+)`)

// runningKernel is the running kernel's version without its flavour
// (6.8.0-147 for 6.8.0-147-generic), or "" when it cannot be read.
func runningKernel(env *Env) string {
	b, err := fs.ReadFile(env.Sys.FS, "proc/sys/kernel/osrelease")
	if err != nil {
		return ""
	}
	m := regexp.MustCompile(`^(\d+\.\d+\.\d+-\d+)`).FindStringSubmatch(strings.TrimSpace(string(b)))
	if m == nil {
		return ""
	}
	return m[1]
}

// flaw is one critical vulnerability with a fix: the package it is in,
// the version installed and the first version that fixes it, and whether
// the package is the system's or an app's library (Class, Type).
type flaw struct{ ID, Pkg, Installed, Fixed, Class, Type string }

// systemFinding is the server's own flaws. When every one is in the running
// kernel and a newer kernel is already installed, the updates are done:
// what is left is a restart, and the finding says so.
func systemFinding(env *Env, flaws []flaw) Finding {
	vars := map[string]string{"count": strconv.Itoa(len(flaws)), "flaws": flawWords(flaws)}
	running := runningKernel(env)
	if running == "" {
		return Found("system", vars)
	}
	for _, f := range flaws {
		if m := kernelPkgRE.FindStringSubmatch(f.Pkg); m == nil || m[1] != running {
			return Found("system", vars)
		}
	}
	newer := installedKernelAfter(env, running)
	if newer == "" {
		return Found("system", vars)
	}
	vars["running"], vars["newer"] = running, newer
	return Found("restart", vars)
}

// installedKernelAfter is the newest kernel installed that is newer than the
// running one, from /boot, or from the list Ubuntu and Debian keep of the
// packages waiting for a restart; "" when there is none.
func installedKernelAfter(env *Env, running string) string {
	var seen []string
	if entries, err := fs.ReadDir(env.Sys.FS, "boot"); err == nil {
		for _, e := range entries {
			if m := bootKernelRE.FindStringSubmatch(e.Name()); m != nil {
				seen = append(seen, m[1])
			}
		}
	}
	for _, p := range []string{"run/reboot-required.pkgs", "var/run/reboot-required.pkgs"} {
		if b, err := fs.ReadFile(env.Sys.FS, p); err == nil {
			for _, line := range strings.Split(string(b), "\n") {
				if m := kernelPkgRE.FindStringSubmatch(strings.TrimSpace(line)); m != nil {
					seen = append(seen, m[1])
				}
			}
		}
	}
	best := ""
	for _, v := range seen {
		if kernelNewer(v, running) && (best == "" || kernelNewer(v, best)) {
			best = v
		}
	}
	return best
}

var bootKernelRE = regexp.MustCompile(`^vmlinuz-(\d+\.\d+\.\d+-\d+)`)

// kernelNewer compares two kernel versions such as 6.8.0-155 and 6.8.0-147.
func kernelNewer(a, b string) bool {
	num := func(v string) []int {
		var out []int
		for _, p := range strings.FieldsFunc(v, func(r rune) bool { return r == '.' || r == '-' }) {
			n, _ := strconv.Atoi(p)
			out = append(out, n)
		}
		return out
	}
	x, y := num(a), num(b)
	for i := 0; i < len(x) && i < len(y); i++ {
		if x[i] != y[i] {
			return x[i] > y[i]
		}
	}
	return len(x) > len(y)
}

// upgradeWords says which libraries to move to which version, at most three:
// "mongodb to 7.8.0".
func upgradeWords(fs []flaw) string {
	var parts []string
	seen := map[string]bool{}
	for _, f := range fs {
		w := f.Pkg + " to " + f.Fixed
		if seen[w] {
			continue
		}
		seen[w] = true
		parts = append(parts, w)
	}
	if len(parts) > 3 {
		parts = append(parts[:3], fmt.Sprintf("and %d more", len(parts)-3))
	}
	return strings.Join(parts, ", ")
}

// manifestByType names where an ecosystem's libraries are listed, by Trivy's type.
var manifestByType = map[string]string{
	"npm": "package.json and its lock file", "yarn": "package.json and its lock file",
	"pnpm": "package.json and its lock file", "node-pkg": "package.json and its lock file",
	"bun":   "package.json and its lock file",
	"gomod": "go.mod (go get, then go mod tidy)", "gobinary": "go.mod (go get, then go mod tidy)",
	"pip": "requirements.txt or pyproject.toml", "pipenv": "Pipfile", "poetry": "pyproject.toml",
	"uv": "pyproject.toml", "python-pkg": "requirements.txt or pyproject.toml",
	"cargo": "Cargo.toml", "rust-binary": "Cargo.toml",
	"composer": "composer.json", "composer-vendor": "composer.json",
	"bundler": "Gemfile", "gemspec": "Gemfile",
	"jar": "pom.xml or build.gradle", "pom": "pom.xml", "gradle": "build.gradle",
	"nuget": "the project file", "dotnet-core": "the project file", "packages-props": "the project file",
}

// manifestWords names the files to change for these libraries.
func manifestWords(fs []flaw) string {
	var parts []string
	seen := map[string]bool{}
	for _, f := range fs {
		w := manifestByType[f.Type]
		if w == "" {
			w = "the app's dependency file"
		}
		if !seen[w] {
			seen[w] = true
			parts = append(parts, w)
		}
	}
	return strings.Join(parts, "; ")
}

// flawWords names the flaws, at most three, so the person knows which
// package to upgrade and to what: "brotli-libs 1.2.0-r0 to 1.2.1-r0
// (CVE-2026-111497)".
func flawWords(fs []flaw) string {
	var parts []string
	for i, f := range fs {
		if i == 3 {
			parts = append(parts, fmt.Sprintf("and %d more", len(fs)-3))
			break
		}
		parts = append(parts, fmt.Sprintf("%s %s to %s (%s)", f.Pkg, f.Installed, f.Fixed, f.ID))
	}
	return strings.Join(parts, ", ")
}

// imageName is an image without its digest: what to pull again.
func imageName(img string) string {
	name, _, _ := strings.Cut(img, "@")
	return name
}

// publishedImage tells an image someone else publishes on Docker Hub's
// official list or under a vendor's name (caddy, nginx, postgres,
// bitnami/redis) from one built here (a local name, or one in the team's
// own registry). Docker Hub names have no registry host before the first
// slash; a host has a dot or a port, or is localhost.
func publishedImage(img string) bool {
	name := imageName(img)
	// Tagged local: built on this server, so there is nothing to pull.
	if strings.HasSuffix(name, ":local") {
		return false
	}
	first, _, hasSlash := strings.Cut(name, "/")
	if !hasSlash {
		return true
	}
	if strings.ContainsAny(first, ".:") || first == "localhost" {
		return strings.HasPrefix(name, "docker.io/") || strings.HasPrefix(name, "index.docker.io/")
	}
	return true
}

func runTrivy(ctx context.Context, env *Env, args []string) ([]flaw, error) {
	out, err := env.Sys.Exec.Run(ctx, "trivy", args...)
	if err != nil {
		return nil, err
	}
	var report struct {
		Results []struct {
			// os-pkgs (the system's) or lang-pkgs (an app's libraries), and
			// for those the ecosystem: npm, gomod, pip...
			Class           string `json:"Class"`
			Type            string `json:"Type"`
			Vulnerabilities []struct {
				VulnerabilityID  string `json:"VulnerabilityID"`
				PkgName          string `json:"PkgName"`
				InstalledVersion string `json:"InstalledVersion"`
				FixedVersion     string `json:"FixedVersion"`
			} `json:"Vulnerabilities"`
		} `json:"Results"`
	}
	if err := json.Unmarshal(out, &report); err != nil {
		return nil, errors.New("trivy's answer was not the expected JSON")
	}
	// An old kernel left installed after an update is not running, and
	// sudo apt-get autoremove removes it: it is not counted.
	running := runningKernel(env)
	seen := map[string]bool{}
	var out2 []flaw
	for _, r := range report.Results {
		for _, v := range r.Vulnerabilities {
			if m := kernelPkgRE.FindStringSubmatch(v.PkgName); m != nil && running != "" && m[1] != running {
				continue
			}
			if v.FixedVersion != "" && !seen[v.VulnerabilityID] {
				seen[v.VulnerabilityID] = true
				out2 = append(out2, flaw{ID: v.VulnerabilityID, Pkg: v.PkgName, Installed: v.InstalledVersion, Fixed: v.FixedVersion, Class: r.Class, Type: r.Type})
			}
		}
	}
	return out2, nil
}
