package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
)

const (
	doctorMaxEntries   = 20000
	doctorMaxShown     = 20
	doctorClockSkewMax = 120 * time.Second
)

var (
	doctorNowFunc      = func() time.Time { return time.Now().UTC() }
	doctorLookPathFunc = exec.LookPath
)

func init() {
	register("doctor", doctorCmd)
}

type doctorProblem struct {
	path  string
	why   string
	isDir bool
}

type doctorCheck struct {
	Name    string `json:"name"`
	Status  string `json:"status"`
	Message string `json:"message"`
	Fix     string `json:"fix"`
}

type doctorCounts struct {
	OK   int `json:"ok"`
	Warn int `json:"warn"`
	Fail int `json:"fail"`
	Skip int `json:"skip"`
}

type doctorReport struct {
	OK       bool          `json:"ok"`
	ReadOnly bool          `json:"read_only"`
	Summary  string        `json:"summary"`
	Counts   doctorCounts  `json:"counts"`
	Checks   []doctorCheck `json:"checks"`
}

func doctorTreeRoots() []string {
	oldCfg, newCfg := cli.CfgDirs()
	candidates := []string{oldCfg, newCfg, cli.StateA4sx()}
	if cli.Win() {
		local := os.Getenv("LOCALAPPDATA")
		if local == "" {
			local = filepath.Join(cli.Home(), "AppData", "Local")
		}
		candidates = append(candidates, filepath.Join(local, "a4sx-run"))
	}
	var out []string
	seen := map[string]bool{}
	for _, c := range candidates {
		if c == "" || !filepath.IsAbs(c) {
			continue
		}
		abs, err := filepath.Abs(c)
		if err != nil {
			continue
		}
		clean := filepath.Clean(abs)
		key := clean
		if cli.Win() {
			key = strings.ToLower(clean)
		}
		if !seen[key] {
			seen[key] = true
			out = append(out, clean)
		}
	}
	return out
}

func relWithinOS(goos, base, target string, allowEqual bool) bool {
	if goos == "windows" {
		cleanBase := filepath.Clean(base)
		cleanTarget := filepath.Clean(target)
		lb := strings.ToLower(strings.ReplaceAll(cleanBase, "/", `\`))
		lt := strings.ToLower(strings.ReplaceAll(cleanTarget, "/", `\`))
		if lb == lt {
			return allowEqual
		}
		prefix := lb
		if !strings.HasSuffix(prefix, `\`) {
			prefix += `\`
		}
		return strings.HasPrefix(lt, prefix)
	}
	// Use POSIX slash-based, case-sensitive comparison regardless of host OS
	// (on Windows, filepath.Rel compares path components case-insensitively).
	cb := path.Clean(strings.ReplaceAll(base, `\`, "/"))
	ct := path.Clean(strings.ReplaceAll(target, `\`, "/"))
	if cb == ct {
		return allowEqual
	}
	prefix := cb
	if !strings.HasSuffix(prefix, "/") {
		prefix += "/"
	}
	return strings.HasPrefix(ct, prefix)
}

func doctorTargetAllowed(want string, roots []string) bool {
	fi, err := os.Lstat(want)
	if err != nil || !fi.IsDir() || doctorSkipEntry(want, fi) {
		return false
	}
	wantReal, err := filepath.EvalSymlinks(want)
	if err != nil {
		return false
	}
	wantReal = filepath.Clean(wantReal)
	for _, r := range roots {
		rfi, err := os.Lstat(r)
		if err != nil || !rfi.IsDir() || doctorSkipEntry(r, rfi) {
			continue
		}
		rReal := filepath.Clean(r)
		if resolved, err := filepath.EvalSymlinks(r); err == nil {
			rReal = filepath.Clean(resolved)
		}
		if relWithinOS(runtime.GOOS, rReal, wantReal, true) {
			return true
		}
	}
	return false
}

func doctorWalk(root string) []doctorProblem {
	var out []doctorProblem
	todo := []string{root}
	seen := 0
	for len(todo) > 0 && seen < doctorMaxEntries {
		p := todo[len(todo)-1]
		todo = todo[:len(todo)-1]
		fi, err := os.Lstat(p)
		if err != nil {
			continue
		}
		seen++
		if doctorSkipEntry(p, fi) {
			continue
		}
		isDir := fi.IsDir()
		if why := doctorEntryProblem(p, fi, isDir); why != "" {
			out = append(out, doctorProblem{path: p, why: why, isDir: isDir})
		}
		if isDir {
			entries, err := os.ReadDir(p)
			if err != nil {
				continue
			}
			names := make([]string, 0, len(entries))
			for _, e := range entries {
				names = append(names, filepath.Join(p, e.Name()))
			}
			sort.Sort(sort.Reverse(sort.StringSlice(names)))
			todo = append(todo, names...)
		}
	}
	return out
}

func doctorFormatPath(p string) string {
	if cli.Win() {
		return p
	}
	return cli.Tilde(p)
}

func doctorCheckServer() (doctorCheck, string, string, bool) {
	base, err := cli.LoadLibBase()
	if err != nil {
		return doctorCheck{
			Name:    "server",
			Status:  "fail",
			Message: cli.Format(cli.DoctorServerBadBase, "err", cli.Clean(err.Error(), 160)),
			Fix:     cli.Format(cli.DoctorServerBadBaseFix, "file", doctorFormatPath(filepath.Join(cli.CfgDir(), "amdx.json"))),
		}, "", "", false
	}
	r := cli.Call(cli.Request{
		Method:  "GET",
		Base:    base,
		Path:    "/healthz",
		Timeout: 1500 * time.Millisecond,
	})
	dateHdr := ""
	if r.Headers != nil {
		dateHdr = strings.TrimSpace(r.Headers.Get("Date"))
	}
	if r.Status == 200 {
		ver := ""
		if v, ok := cli.Get(r.Body, "version"); ok {
			ver = serverVersion(v)
		}
		msg := cli.Format(cli.DoctorServerOK, "base", base)
		if ver != "" {
			msg = cli.Format(cli.DoctorServerOKVersion, "base", base, "version", ver)
		}
		return doctorCheck{
			Name:    "server",
			Status:  "ok",
			Message: msg,
		}, base, dateHdr, true
	}
	reason := fmt.Sprintf("HTTP %d", r.Status)
	if r.Status == 0 {
		reason = "network_error"
		if errObj, ok := cli.Get(r.Body, "error"); ok {
			if m := cli.GetStr(errObj, "message"); m != "" {
				reason = cli.Clean(m, 160)
			}
		}
	}
	return doctorCheck{
		Name:    "server",
		Status:  "warn",
		Message: cli.Format(cli.DoctorServerUnreachable, "base", base, "err", reason),
		Fix:     cli.Format(cli.DoctorServerFix, "prog", cli.Prog),
	}, base, dateHdr, false
}

func doctorReadSessionToken() (tok string, envVar string, err error) {
	if v, val := cli.EnvSrc("SESSION"); val != "" {
		return strings.TrimSpace(val), v, nil
	}
	p := cli.SessionFile()
	fi, statErr := os.Lstat(p)
	if statErr != nil {
		if errors.Is(statErr, os.ErrNotExist) {
			return "", "", nil
		}
		return "", "", statErr
	}
	if !fi.Mode().IsRegular() {
		return "", "", errors.New("not_regular")
	}
	f, openErr := os.Open(p)
	if openErr != nil {
		return "", "", openErr
	}
	defer f.Close()
	b, readErr := io.ReadAll(io.LimitReader(f, 1<<16))
	if readErr != nil {
		return "", "", readErr
	}
	return strings.TrimSpace(string(b)), "", nil
}

func doctorCheckSignin(base string, serverReachable bool) doctorCheck {
	tok, envVar, err := doctorReadSessionToken()
	if err != nil {
		p := doctorFormatPath(cli.SessionFile())
		return doctorCheck{
			Name:    "signin",
			Status:  "fail",
			Message: cli.Format(cli.DoctorSigninUnreadable, "path", p, "err", cli.Clean(err.Error(), 120)),
			Fix:     cli.Format(cli.DoctorSigninUnreadableFix, "path", p, "prog", cli.Prog),
		}
	}
	if tok == "" {
		return doctorCheck{
			Name:    "signin",
			Status:  "warn",
			Message: cli.DoctorSigninNone,
			Fix:     cli.Format(cli.DoctorSigninNoneFix, "prog", cli.Prog),
		}
	}
	if envVar == "" {
		stored, sErr := cli.SigninBase()
		cur, cErr := cli.RegBase()
		if sErr == nil && cErr == nil && !cli.SameBase(stored, cur) {
			return doctorCheck{
				Name:    "signin",
				Status:  "warn",
				Message: cli.Format(cli.DoctorSigninElsewhere, "stored", cli.Clean(stored, 120), "cur", cli.Clean(cur, 120)),
				Fix:     cli.Format(cli.DoctorSigninElsewhereFix, "prog", cli.Prog, "cur", cli.Clean(cur, 120)),
			}
		}
	}
	if serverReachable && base != "" {
		r := cli.Call(cli.Request{
			Method:  "GET",
			Base:    base,
			Path:    "/auth/whoami",
			Token:   tok,
			Timeout: 1500 * time.Millisecond,
		})
		if r.Status == 401 || r.Status == 403 {
			return doctorCheck{
				Name:    "signin",
				Status:  "warn",
				Message: cli.DoctorSigninExpired,
				Fix:     cli.Format(cli.DoctorSigninExpiredFix, "prog", cli.Prog),
			}
		}
		if r.Status == 200 {
			user := cli.GetStr(r.Body, "email")
			if user == "" {
				user = cli.GetStr(r.Body, "user")
			}
			if user != "" {
				return doctorCheck{
					Name:    "signin",
					Status:  "ok",
					Message: cli.Format(cli.DoctorSigninOKUser, "user", cli.Clean(user, 120), "base", base),
				}
			}
		}
	}
	if envVar != "" {
		return doctorCheck{
			Name:    "signin",
			Status:  "ok",
			Message: cli.Format(cli.DoctorSigninEnvOK, "var", envVar),
		}
	}
	return doctorCheck{
		Name:    "signin",
		Status:  "ok",
		Message: cli.Format(cli.DoctorSigninOK, "base", base),
	}
}

func doctorCheckPermissions(scanRoots, allRoots []string) (doctorCheck, []doctorProblem) {
	var problems []doctorProblem
	for _, r := range scanRoots {
		problems = append(problems, doctorWalk(r)...)
	}
	if len(problems) > 0 {
		return doctorCheck{
			Name:    "permissions",
			Status:  "fail",
			Message: cli.Format(cli.DoctorPermsFailSummary, "count", strconv.Itoa(len(problems))),
			Fix:     cli.Format(cli.DoctorPermsFixOneLine, "prog", cli.Prog),
		}, problems
	}
	shown := scanRoots
	if len(shown) == 0 {
		shown = allRoots
	}
	return doctorCheck{
		Name:    "permissions",
		Status:  "ok",
		Message: cli.Format(cli.DoctorCleanText, "prog", cli.Prog, "roots", strings.Join(shown, ", ")),
	}, nil
}

func doctorCheckConfig() doctorCheck {
	candidates := []string{
		cli.ConfigPath(),
		filepath.Join(cli.CfgDir(), "amdx.json"),
		filepath.Join(cli.CfgDir(), "mesh", "cells.json"),
	}
	checked := 0
	var bad []string
	seen := map[string]bool{}
	for _, p := range candidates {
		if p == "" {
			continue
		}
		clean := filepath.Clean(p)
		if seen[clean] {
			continue
		}
		seen[clean] = true
		fi, err := os.Lstat(clean)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			bad = append(bad, fmt.Sprintf("%s (%s)", doctorFormatPath(clean), cli.Clean(err.Error(), 80)))
			continue
		}
		checked++
		if !fi.Mode().IsRegular() {
			bad = append(bad, fmt.Sprintf("%s (not regular)", doctorFormatPath(clean)))
			continue
		}
		raw, err := os.ReadFile(clean)
		if err != nil {
			bad = append(bad, fmt.Sprintf("%s (%s)", doctorFormatPath(clean), cli.Clean(err.Error(), 80)))
			continue
		}
		var obj map[string]any
		if err := json.Unmarshal(raw, &obj); err != nil || obj == nil {
			bad = append(bad, fmt.Sprintf("%s (invalid JSON)", doctorFormatPath(clean)))
		}
	}
	if len(bad) > 0 {
		return doctorCheck{
			Name:    "config",
			Status:  "fail",
			Message: cli.Format(cli.DoctorConfigBroken, "detail", strings.Join(bad, "; ")),
			Fix:     cli.Format(cli.DoctorConfigBrokenFix, "prog", cli.Prog),
		}
	}
	if checked == 0 {
		return doctorCheck{
			Name:    "config",
			Status:  "ok",
			Message: cli.DoctorConfigDefaults,
		}
	}
	return doctorCheck{
		Name:    "config",
		Status:  "ok",
		Message: cli.DoctorConfigOK,
	}
}

func doctorReadPIDFromFile(p string) (int, bool) {
	raw, err := os.ReadFile(p)
	if err != nil || len(raw) == 0 || len(raw) > 4096 {
		return 0, false
	}
	s := strings.TrimSpace(string(raw))
	if n, err := strconv.Atoi(s); err == nil && n > 0 {
		return n, true
	}
	var obj map[string]any
	if err := json.Unmarshal(raw, &obj); err == nil && obj != nil {
		if pv, ok := obj["pid"]; ok {
			switch x := pv.(type) {
			case float64:
				if int(x) > 0 {
					return int(x), true
				}
			case string:
				if n, err := strconv.Atoi(strings.TrimSpace(x)); err == nil && n > 0 {
					return n, true
				}
			}
		}
	}
	return 0, false
}

func doctorCheckLocks() doctorCheck {
	deadProxies := 0
	staleLocks := 0

	// 1. Dead proxy entries in the island's registry (if an island is configured)
	if isl, err := cli.Island(); err == nil && isl != "" {
		if regDir, _ := pf.DefaultRegistry(isl); regDir != "" {
			if ents, err := os.ReadDir(regDir); err == nil {
				limit := len(ents)
				if limit > 256 {
					limit = 256
				}
				for _, e := range ents[:limit] {
					if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
						continue
					}
					fp := filepath.Join(regDir, e.Name())
					raw, err := os.ReadFile(fp)
					if err != nil {
						continue
					}
					var obj map[string]any
					if err := json.Unmarshal(raw, &obj); err != nil {
						deadProxies++
						continue
					}
					pid := 0
					if pv, ok := obj["pid"].(float64); ok {
						pid = int(pv)
					}
					procStart, _ := obj["proc_start"].(string)
					if pid <= 0 {
						deadProxies++
						continue
					}
					pfacts := procLookupFunc(pid)
					if pfacts == nil || (procStart != "" && pfacts.Start != procStart) {
						deadProxies++
					}
				}
			}
		}
	}

	// 2. Stale .pid / .lock files in CfgDir and StateA4sx (shallow, read-only)
	dirs := []string{
		cli.CfgDir(),
		filepath.Join(cli.CfgDir(), "mesh"),
		cli.StateA4sx(),
		filepath.Join(cli.StateA4sx(), "mesh"),
		filepath.Join(cli.StateA4sx(), "host"),
	}
	seenDir := map[string]bool{}
	for _, d := range dirs {
		if d == "" {
			continue
		}
		clean := filepath.Clean(d)
		if seenDir[clean] {
			continue
		}
		seenDir[clean] = true
		ents, err := os.ReadDir(clean)
		if err != nil {
			continue
		}
		for _, e := range ents {
			if e.IsDir() {
				continue
			}
			name := e.Name()
			if !strings.HasSuffix(name, ".pid") && !strings.HasSuffix(name, ".lock") {
				continue
			}
			fp := filepath.Join(clean, name)
			fi, err := os.Lstat(fp)
			if err != nil || !fi.Mode().IsRegular() {
				continue
			}
			if pid, ok := doctorReadPIDFromFile(fp); ok {
				if procLookupFunc(pid) == nil {
					staleLocks++
				}
			}
		}
	}

	if deadProxies > 0 || staleLocks > 0 {
		var parts []string
		if deadProxies > 0 {
			parts = append(parts, fmt.Sprintf("%d dead proxy", deadProxies))
		}
		if staleLocks > 0 {
			parts = append(parts, fmt.Sprintf("%d stale lock/pid", staleLocks))
		}
		return doctorCheck{
			Name:    "locks",
			Status:  "warn",
			Message: cli.Format(cli.DoctorLocksFound, "detail", strings.Join(parts, ", ")),
			Fix:     cli.Format(cli.DoctorLocksFix, "prog", cli.Prog),
		}
	}
	return doctorCheck{
		Name:    "locks",
		Status:  "ok",
		Message: cli.DoctorLocksOK,
	}
}

func doctorDirExists(p string) bool {
	if p == "" {
		return false
	}
	fi, err := os.Stat(p)
	return err == nil && fi.IsDir()
}

func doctorCheckHarnesses() doctorCheck {
	home := cli.Home()
	appData := os.Getenv("APPDATA")
	type spec struct {
		name string
		bins []string
		dirs []string
	}
	var claudeDesktopDirs, chatgptDirs []string
	switch runtime.GOOS {
	case "darwin":
		if home != "" {
			claudeDesktopDirs = []string{filepath.Join(home, "Library", "Application Support", "Claude")}
			chatgptDirs = []string{filepath.Join(home, "Library", "Application Support", "ChatGPT")}
		}
	case "windows":
		if appData != "" {
			claudeDesktopDirs = []string{filepath.Join(appData, "Claude")}
			chatgptDirs = []string{filepath.Join(appData, "ChatGPT")}
		}
	default:
		if home != "" {
			claudeDesktopDirs = []string{filepath.Join(home, ".config", "Claude")}
		}
	}
	specs := []spec{
		{name: "claude-code", bins: []string{"claude"}, dirs: []string{filepath.Join(home, ".claude")}},
		{name: "codex", bins: []string{"codex"}, dirs: []string{filepath.Join(home, ".codex")}},
		{name: "opencode", bins: []string{"opencode"}, dirs: []string{filepath.Join(home, ".config", "opencode")}},
		{name: "cursor", bins: []string{"cursor"}, dirs: []string{filepath.Join(home, ".cursor")}},
		{name: "grok", bins: []string{"grok"}, dirs: []string{filepath.Join(home, ".grok")}},
		{name: "antigravity", bins: []string{"agy"}, dirs: []string{filepath.Join(home, ".gemini", "antigravity")}},
		{name: "claude-desktop", dirs: claudeDesktopDirs},
		{name: "chatgpt", dirs: chatgptDirs},
	}
	var found []string
	for _, sp := range specs {
		hit := false
		for _, b := range sp.bins {
			if _, err := doctorLookPathFunc(b); err == nil {
				hit = true
				break
			}
		}
		if !hit && home != "" {
			for _, d := range sp.dirs {
				if doctorDirExists(d) {
					hit = true
					break
				}
			}
		}
		if hit {
			found = append(found, sp.name)
		}
	}
	if len(found) == 0 {
		return doctorCheck{
			Name:    "harnesses",
			Status:  "warn",
			Message: cli.DoctorHarnessesNone,
			Fix:     cli.DoctorHarnessesNoneFix,
		}
	}
	return doctorCheck{
		Name:    "harnesses",
		Status:  "ok",
		Message: cli.Format(cli.DoctorHarnessesOK, "list", strings.Join(found, ", ")),
	}
}

func doctorCheckClock(dateHdr string) doctorCheck {
	if dateHdr == "" {
		return doctorCheck{
			Name:    "clock",
			Status:  "skip",
			Message: cli.DoctorClockSkip,
		}
	}
	serverTime, err := http.ParseTime(dateHdr)
	if err != nil {
		return doctorCheck{
			Name:    "clock",
			Status:  "skip",
			Message: cli.DoctorClockSkip,
		}
	}
	now := doctorNowFunc().UTC()
	diff := now.Sub(serverTime.UTC())
	absDiff := diff
	if absDiff < 0 {
		absDiff = -absDiff
	}
	secs := strconv.FormatInt(int64(absDiff.Round(time.Second)/time.Second), 10)
	if absDiff > doctorClockSkewMax {
		tmpl := cli.DoctorClockAhead
		if diff < 0 {
			tmpl = cli.DoctorClockBehind
		}
		return doctorCheck{
			Name:    "clock",
			Status:  "fail",
			Message: cli.Format(tmpl, "offset", secs),
			Fix:     cli.Format(cli.DoctorClockFix, "prog", cli.Prog),
		}
	}
	return doctorCheck{
		Name:    "clock",
		Status:  "ok",
		Message: cli.Format(cli.DoctorClockOK, "offset", secs),
	}
}

func doctorCmd(s cli.Streams, argv []string) (int, error) {
	a, err := cli.Parse(cli.Spec{
		Prog:  cli.Prog + " doctor",
		Bools: []string{"--fix-permissions", "--json"},
		Pos:   []string{"path?"},
	}, argv)
	if err != nil {
		return 0, err
	}

	allRoots := doctorTreeRoots()
	if len(allRoots) == 0 {
		fmt.Fprintln(s.Err, cli.Prog+": "+cli.DoctorNoHomeText)
		return 1, nil
	}
	var scanRoots []string
	for _, r := range allRoots {
		if fi, err := os.Lstat(r); err == nil && fi.IsDir() && !doctorSkipEntry(r, fi) {
			scanRoots = append(scanRoots, r)
		}
	}

	if rawPtr := a.Pos["path"]; rawPtr != nil {
		rawPath := *rawPtr
		if strings.TrimSpace(rawPath) == "" {
			fmt.Fprintln(s.Err, cli.Format(cli.DoctorOutsideText,
				"prog", cli.Prog,
				"path", rawPath,
				"roots", strings.Join(allRoots, ", "),
			))
			return 2, nil
		}
		want, err := filepath.Abs(rawPath)
		if err != nil || !doctorTargetAllowed(want, allRoots) {
			if want == "" {
				want = rawPath
			}
			fmt.Fprintln(s.Err, cli.Format(cli.DoctorOutsideText,
				"prog", cli.Prog,
				"path", want,
				"roots", strings.Join(allRoots, ", "),
			))
			return 2, nil
		}
		scanRoots = []string{filepath.Clean(want)}
	}

	fixPerms := a.Bool("--fix-permissions")
	asJSON := a.Bool("--json")

	if fixPerms {
		for _, r := range scanRoots {
			for _, prob := range doctorWalk(r) {
				if err := doctorFixEntry(prob.path, prob.isDir); err != nil {
					fmt.Fprintln(s.Err, cli.Format(cli.DoctorFixFailedLine,
						"prog", cli.Prog,
						"path", doctorFormatPath(prob.path),
						"err", cli.Clean(err.Error(), 200),
					))
				} else {
					fmt.Fprintln(s.Err, cli.Format(cli.DoctorFixedLine,
						"prog", cli.Prog,
						"path", doctorFormatPath(prob.path),
					))
				}
			}
		}
	}

	srvCheck, base, dateHdr, serverReachable := doctorCheckServer()
	signinCheck := doctorCheckSignin(base, serverReachable)
	permsCheck, permProblems := doctorCheckPermissions(scanRoots, allRoots)
	cfgCheck := doctorCheckConfig()
	locksCheck := doctorCheckLocks()
	harnessCheck := doctorCheckHarnesses()
	clockCheck := doctorCheckClock(dateHdr)

	checks := []doctorCheck{
		srvCheck,
		signinCheck,
		permsCheck,
		cfgCheck,
		locksCheck,
		harnessCheck,
		clockCheck,
	}

	var counts doctorCounts
	for _, c := range checks {
		switch c.Status {
		case "ok":
			counts.OK++
		case "warn":
			counts.Warn++
		case "fail":
			counts.Fail++
		case "skip":
			counts.Skip++
		}
	}

	summary := cli.DoctorSummaryAllOK
	if counts.Fail > 0 {
		summary = cli.Format(cli.DoctorSummaryHasFailures, "fail", strconv.Itoa(counts.Fail))
	} else if counts.Warn > 0 {
		summary = cli.Format(cli.DoctorSummaryHasWarnings, "warn", strconv.Itoa(counts.Warn))
	}

	rep := doctorReport{
		OK:       counts.Fail == 0,
		ReadOnly: !fixPerms,
		Summary:  summary,
		Counts:   counts,
		Checks:   checks,
	}

	if asJSON {
		enc := json.NewEncoder(s.Out)
		enc.SetIndent("", "  ")
		_ = enc.Encode(rep)
		if counts.Fail > 0 {
			return 1, nil
		}
		return 0, nil
	}

	if len(permProblems) > 0 {
		fmt.Fprintln(s.Err, cli.Format(cli.DoctorProblemsHeader, "prog", cli.Prog))
		limit := len(permProblems)
		if limit > doctorMaxShown {
			limit = doctorMaxShown
		}
		for _, prob := range permProblems[:limit] {
			fmt.Fprintf(s.Err, "  %s: %s\n", doctorFormatPath(prob.path), prob.why)
		}
		if len(permProblems) > doctorMaxShown {
			fmt.Fprintf(s.Err, "  ... +%d\n", len(permProblems)-doctorMaxShown)
		}
		fmt.Fprintln(s.Err, cli.Format(cli.DoctorFixHintText, "prog", cli.Prog))
	}

	fmt.Fprintln(s.Out, cli.Format(cli.DoctorSummaryHeader, "prog", cli.Prog))
	for _, c := range checks {
		tag := strings.ToUpper(c.Status)
		fmt.Fprintf(s.Out, "  [%-4s] %s: %s\n", tag, c.Name, c.Message)
		if c.Fix != "" {
			fmt.Fprintf(s.Out, "         Fix: %s\n", c.Fix)
		}
	}
	fmt.Fprintln(s.Out, cli.Format(cli.DoctorSummaryFooter,
		"ok", strconv.Itoa(counts.OK),
		"warn", strconv.Itoa(counts.Warn),
		"fail", strconv.Itoa(counts.Fail),
	))

	if counts.Fail > 0 {
		return 1, nil
	}
	return 0, nil
}
