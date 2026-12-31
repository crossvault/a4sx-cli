package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
)

type doctorTestRT struct {
	handler func(req *http.Request) (*http.Response, error)
}

func (d *doctorTestRT) RoundTrip(req *http.Request) (*http.Response, error) {
	return d.handler(req)
}

func doctorJSONResp(req *http.Request, status int, body string, dateHeader string) *http.Response {
	h := http.Header{"Content-Type": {"application/json"}}
	if dateHeader != "" {
		h.Set("Date", dateHeader)
	}
	return &http.Response{
		StatusCode: status,
		Header:     h,
		Body:       io.NopCloser(strings.NewReader(body)),
		Request:    req,
	}
}

type doctorJSONOutput struct {
	OK       bool   `json:"ok"`
	ReadOnly bool   `json:"read_only"`
	Summary  string `json:"summary"`
	Counts   struct {
		OK   int `json:"ok"`
		Warn int `json:"warn"`
		Fail int `json:"fail"`
		Skip int `json:"skip"`
	} `json:"counts"`
	Checks []struct {
		Name    string `json:"name"`
		Status  string `json:"status"`
		Message string `json:"message"`
		Fix     string `json:"fix"`
	} `json:"checks"`
}

func findCheck(t *testing.T, doc doctorJSONOutput, name string) (status, msg, fix string) {
	t.Helper()
	for _, c := range doc.Checks {
		if c.Name == name {
			return c.Status, c.Message, c.Fix
		}
	}
	t.Fatalf("missing check %q in %+v", name, doc.Checks)
	return "", "", ""
}

func setupDoctorEnv(t *testing.T) (cfgDir, stateDir string, now time.Time) {
	t.Helper()
	isolateMain(t)
	now = time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)

	oldNow := doctorNowFunc
	doctorNowFunc = func() time.Time { return now }
	t.Cleanup(func() { doctorNowFunc = oldNow })

	oldLook := doctorLookPathFunc
	doctorLookPathFunc = func(name string) (string, error) {
		return "", errors.New("not found")
	}
	t.Cleanup(func() { doctorLookPathFunc = oldLook })

	oldProc := procLookupFunc
	procLookupFunc = func(pid int) *cli.ProcFacts { return nil }
	t.Cleanup(func() { procLookupFunc = oldProc })

	cfgDir = cli.CfgDir()
	stateDir = cli.StateA4sx()
	if err := os.MkdirAll(cfgDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	return cfgDir, stateDir, now
}

func TestV27_5DoctorPreflightAllHealthyJSONAndHuman(t *testing.T) {
	cfgDir, _, now := setupDoctorEnv(t)

	if err := os.WriteFile(filepath.Join(cfgDir, "config.json"), []byte(`{"ipc":{"island":"test-isl"}}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cli.SessionFile(), []byte("tok-secret-should-not-leak\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	doctorLookPathFunc = func(name string) (string, error) {
		if name == "claude" {
			return "/usr/local/bin/claude", nil
		}
		return "", errors.New("not found")
	}

	oldRT := cli.Transport
	cli.Transport = &doctorTestRT{handler: func(req *http.Request) (*http.Response, error) {
		switch req.URL.Path {
		case "/healthz":
			return doctorJSONResp(req, 200, `{"ok":true,"version":"0.870.0"}`, now.Format(http.TimeFormat)), nil
		case "/auth/whoami":
			return doctorJSONResp(req, 200, `{"email":"alice@example.com"}`, now.Format(http.TimeFormat)), nil
		default:
			return doctorJSONResp(req, 404, `{}`, now.Format(http.TimeFormat)), nil
		}
	}}
	t.Cleanup(func() { cli.Transport = oldRT })

	// JSON mode
	var out, errb bytes.Buffer
	rc := run(cli.Streams{Out: &out, Err: &errb}, []string{"doctor", "--json"})
	if rc != 0 {
		t.Fatalf("doctor --json rc=%d out=%q err=%q", rc, out.String(), errb.String())
	}
	if strings.Contains(out.String(), "tok-secret-should-not-leak") {
		t.Fatalf("doctor --json leaked session token!")
	}
	var doc doctorJSONOutput
	if err := json.Unmarshal(out.Bytes(), &doc); err != nil {
		t.Fatalf("invalid json: %v\nraw: %s", err, out.String())
	}
	if !doc.OK || !doc.ReadOnly || doc.Counts.Fail != 0 || doc.Counts.OK != 7 {
		t.Fatalf("unexpected summary: %+v", doc)
	}
	for _, name := range []string{"server", "signin", "permissions", "config", "locks", "harnesses", "clock"} {
		st, msg, _ := findCheck(t, doc, name)
		if st != "ok" {
			t.Errorf("check %q status=%q (msg=%q), want ok", name, st, msg)
		}
	}

	// Human mode
	out.Reset()
	errb.Reset()
	rc = run(cli.Streams{Out: &out, Err: &errb}, []string{"doctor"})
	if rc != 0 {
		t.Fatalf("doctor human rc=%d out=%q err=%q", rc, out.String(), errb.String())
	}
	text := out.String()
	if strings.Contains(text, "tok-secret-should-not-leak") {
		t.Fatalf("doctor human leaked session token!")
	}
	for _, want := range []string{"server", "signin", "permissions", "config", "locks", "harnesses", "clock", "private to you", "claude-code"} {
		if !strings.Contains(text, want) {
			t.Errorf("doctor human output missing %q:\n%s", want, text)
		}
	}
}

func TestV27_5DoctorPreflightIssuesAndReadOnly(t *testing.T) {
	cfgDir, stateDir, now := setupDoctorEnv(t)

	badCfg := filepath.Join(cfgDir, "config.json")
	badCfgBytes := []byte("{broken json\n")
	if err := os.WriteFile(badCfg, badCfgBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	stalePid := filepath.Join(stateDir, "agent-host.pid")
	if err := os.WriteFile(stalePid, []byte("999999\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	meshDir := filepath.Join(cfgDir, "mesh")
	if err := os.MkdirAll(meshDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(meshDir, "default-island"), []byte("isl1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	regDir, _ := pf.DefaultRegistry("isl1")
	if err := os.MkdirAll(regDir, 0o700); err != nil {
		t.Fatal(err)
	}
	deadProxy := filepath.Join(regDir, "dead-proxy.json")
	if err := os.WriteFile(deadProxy, []byte(`{"pid":888888,"proc_start":"12345","name":"cell1"}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	wideFile := filepath.Join(cfgDir, "amdx.json")
	if err := os.WriteFile(wideFile, []byte(`{}`+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		_ = os.Chmod(wideFile, 0o644)
	}

	skewed := now.Add(600 * time.Second)
	oldRT := cli.Transport
	cli.Transport = &doctorTestRT{handler: func(req *http.Request) (*http.Response, error) {
		return doctorJSONResp(req, 200, `{"ok":true}`, skewed.Format(http.TimeFormat)), nil
	}}
	t.Cleanup(func() { cli.Transport = oldRT })

	var out, errb bytes.Buffer
	rc := run(cli.Streams{Out: &out, Err: &errb}, []string{"doctor", "--json"})
	if rc != 1 {
		t.Fatalf("doctor --json with failures: rc=%d want 1 (out=%q err=%q)", rc, out.String(), errb.String())
	}
	var doc doctorJSONOutput
	if err := json.Unmarshal(out.Bytes(), &doc); err != nil {
		t.Fatalf("invalid json: %v\nraw: %s", err, out.String())
	}
	if doc.OK || !doc.ReadOnly {
		t.Fatalf("expected ok=false read_only=true, got %+v", doc)
	}

	if st, _, fix := findCheck(t, doc, "signin"); st != "warn" || fix == "" {
		t.Errorf("signin: got status=%q fix=%q, want warn + fix", st, fix)
	}
	if st, _, fix := findCheck(t, doc, "config"); st != "fail" || fix == "" {
		t.Errorf("config: got status=%q fix=%q, want fail + fix", st, fix)
	}
	if st, _, fix := findCheck(t, doc, "locks"); st != "warn" || fix == "" {
		t.Errorf("locks: got status=%q fix=%q, want warn + fix", st, fix)
	}
	if st, _, fix := findCheck(t, doc, "harnesses"); st != "warn" || fix == "" {
		t.Errorf("harnesses: got status=%q fix=%q, want warn + fix", st, fix)
	}
	if st, _, fix := findCheck(t, doc, "clock"); st != "fail" || fix == "" {
		t.Errorf("clock: got status=%q fix=%q, want fail + fix", st, fix)
	}

	// Read-only guarantee: nothing was mutated or deleted!
	gotBad, err := os.ReadFile(badCfg)
	if err != nil || !bytes.Equal(gotBad, badCfgBytes) {
		t.Errorf("corrupt config.json was modified!")
	}
	if _, err := os.Stat(stalePid); err != nil {
		t.Errorf("stale pid file was removed!")
	}
	if _, err := os.Stat(deadProxy); err != nil {
		t.Errorf("dead proxy file was removed!")
	}
	if runtime.GOOS != "windows" {
		fi, err := os.Lstat(wideFile)
		if err != nil || fi.Mode().Perm()&0o077 == 0 {
			t.Errorf("wideFile permissions were mutated without --fix-permissions!")
		}
	}
}

func TestV27_5DoctorServerUnreachableAndExpiredSignin(t *testing.T) {
	_, _, now := setupDoctorEnv(t)

	oldRT := cli.Transport
	cli.Transport = &doctorTestRT{handler: func(req *http.Request) (*http.Response, error) {
		return nil, errors.New("connection refused")
	}}
	t.Cleanup(func() { cli.Transport = oldRT })

	var out, errb bytes.Buffer
	rc := run(cli.Streams{Out: &out, Err: &errb}, []string{"doctor", "--json"})
	if rc != 0 {
		t.Fatalf("doctor --json offline: rc=%d want 0 (out=%q err=%q)", rc, out.String(), errb.String())
	}
	var doc doctorJSONOutput
	if err := json.Unmarshal(out.Bytes(), &doc); err != nil {
		t.Fatalf("invalid json: %v", err)
	}
	if st, _, fix := findCheck(t, doc, "server"); st != "warn" || fix == "" {
		t.Errorf("server offline: got status=%q fix=%q, want warn + fix", st, fix)
	}
	if st, _, _ := findCheck(t, doc, "clock"); st != "skip" {
		t.Errorf("clock offline: got status=%q, want skip", st)
	}

	if err := os.WriteFile(cli.SessionFile(), []byte("expired-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cli.Transport = &doctorTestRT{handler: func(req *http.Request) (*http.Response, error) {
		if req.URL.Path == "/healthz" {
			return doctorJSONResp(req, 200, `{"ok":true}`, now.Format(http.TimeFormat)), nil
		}
		return doctorJSONResp(req, 401, `{"error":{"code":"unauthorized"}}`, now.Format(http.TimeFormat)), nil
	}}
	out.Reset()
	errb.Reset()
	rc = run(cli.Streams{Out: &out, Err: &errb}, []string{"doctor", "--json"})
	if rc != 0 {
		t.Fatalf("doctor --json expired signin: rc=%d want 0", rc)
	}
	doc = doctorJSONOutput{}
	if err := json.Unmarshal(out.Bytes(), &doc); err != nil {
		t.Fatalf("invalid json: %v", err)
	}
	if st, msg, fix := findCheck(t, doc, "signin"); st != "warn" || !strings.Contains(strings.ToLower(msg), "expired") || fix == "" {
		t.Errorf("signin expired: got status=%q msg=%q fix=%q", st, msg, fix)
	}
}
