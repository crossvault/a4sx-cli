package main

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/supportbundle"
)

func TestBugreportPreviewAndZeroNetworkDefault(t *testing.T) {
	isolateMain(t)
	origProbe := bugreportProbeFn
	t.Cleanup(func() { bugreportProbeFn = origProbe })

	probeCalled := false
	bugreportProbeFn = func(context.Context) supportbundle.ProbeResult {
		probeCalled = true
		return supportbundle.ProbeResult{DNSOK: true, TLSOK: true, HTTPStatus: 200, Latency: 20 * time.Millisecond}
	}

	var out, errb bytes.Buffer
	rc := run(cli.Streams{Out: &out, Err: &errb}, []string{"bugreport", "--preview"})
	if rc != 0 || errb.Len() != 0 {
		t.Fatalf("bugreport --preview: rc=%d err=%q", rc, errb.String())
	}
	if probeCalled {
		t.Fatalf("ProbeFn must NOT be called without --probe")
	}
	if !strings.Contains(out.String(), "a4sx Support Summary") || !strings.Contains(out.String(), "[doctor_summary]") {
		t.Fatalf("expected summary.txt with [doctor_summary], got:\n%s", out.String())
	}
}

func TestBugreportJSONAndProbe(t *testing.T) {
	isolateMain(t)
	origProbe := bugreportProbeFn
	t.Cleanup(func() { bugreportProbeFn = origProbe })

	probeCalls := 0
	bugreportProbeFn = func(context.Context) supportbundle.ProbeResult {
		probeCalls++
		return supportbundle.ProbeResult{DNSOK: true, TLSOK: true, HTTPStatus: 200, Latency: 25 * time.Millisecond}
	}

	var out, errb bytes.Buffer
	rc := run(cli.Streams{Out: &out, Err: &errb}, []string{"bugreport", "--json", "--probe"})
	if rc != 0 || errb.Len() != 0 {
		t.Fatalf("bugreport --json --probe: rc=%d err=%q", rc, errb.String())
	}
	if probeCalls != 1 {
		t.Fatalf("expected 1 probe call, got %d", probeCalls)
	}
	var summary supportbundle.Summary
	if err := json.Unmarshal(out.Bytes(), &summary); err != nil {
		t.Fatalf("invalid summary.json: %v\n%s", err, out.String())
	}
	if !summary.ConnectivityProbes.Enabled || summary.ConnectivityProbes.PublicEndpoint.HTTPStatus != 200 {
		t.Fatalf("expected enabled probe HTTP 200, got %+v", summary.ConnectivityProbes)
	}
	if summary.DoctorSummary == nil || summary.DoctorSummary.RelayPreflightClass != supportbundle.ErrOK {
		t.Fatalf("expected DoctorSummary.RelayPreflightClass=ok, got %+v", summary.DoctorSummary)
	}
}

func TestBugreportOutWrites0600ExactFourFiles(t *testing.T) {
	isolateMain(t)
	origProbe := bugreportProbeFn
	t.Cleanup(func() { bugreportProbeFn = origProbe })
	bugreportProbeFn = func(context.Context) supportbundle.ProbeResult {
		t.Fatalf("ProbeFn must NOT be called without --probe")
		return supportbundle.ProbeResult{}
	}

	outZip := filepath.Join(t.TempDir(), "report.zip")
	var out, errb bytes.Buffer
	rc := run(cli.Streams{Out: &out, Err: &errb}, []string{"bugreport", "--out", outZip})
	if rc != 0 || errb.Len() != 0 {
		t.Fatalf("bugreport --out: rc=%d err=%q", rc, errb.String())
	}
	for _, want := range []string{"sha256:", "bytes:", "README.txt", "manifest.json", "summary.json", "summary.txt"} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("stdout missing %q:\n%s", want, out.String())
		}
	}

	fi, err := os.Stat(outZip)
	if err != nil {
		t.Fatalf("stat %s: %v", outZip, err)
	}
	if runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 perms, got %o", fi.Mode().Perm())
	}

	raw, err := os.ReadFile(outZip)
	if err != nil {
		t.Fatalf("read %s: %v", outZip, err)
	}
	zr, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
	if err != nil {
		t.Fatalf("open zip: %v", err)
	}
	var gotNames []string
	for _, f := range zr.File {
		gotNames = append(gotNames, f.Name)
	}
	sort.Strings(gotNames)
	wantNames := append([]string(nil), supportbundle.AllowedFiles...)
	sort.Strings(wantNames)
	if strings.Join(gotNames, ",") != strings.Join(wantNames, ",") {
		t.Fatalf("zip entries mismatch: got %v want %v", gotNames, wantNames)
	}
}

func TestBugreportFailClosedPrivacyRefusedExit3(t *testing.T) {
	isolateMain(t)
	origBuild := bugreportBuildFn
	t.Cleanup(func() { bugreportBuildFn = origBuild })
	bugreportBuildFn = func(supportbundle.Options) (*supportbundle.Bundle, error) {
		return nil, supportbundle.ErrPrivacyRefused
	}

	outZip := filepath.Join(t.TempDir(), "should-not-exist.zip")
	var out, errb bytes.Buffer
	rc := run(cli.Streams{Out: &out, Err: &errb}, []string{"bugreport", "--out", outZip})
	if rc != 3 {
		t.Fatalf("expected exit code 3 on ErrPrivacyRefused, got %d (out=%q err=%q)", rc, out.String(), errb.String())
	}
	if out.Len() != 0 {
		t.Fatalf("expected 0 bytes on stdout on privacy refusal, got %q", out.String())
	}
	if !strings.Contains(errb.String(), supportbundle.RefusalMessage) {
		t.Fatalf("expected RefusalMessage on stderr, got %q", errb.String())
	}
	if _, err := os.Stat(outZip); !os.IsNotExist(err) {
		t.Fatalf("output file must not exist on privacy refusal, stat err=%v", err)
	}
}

func TestBugreportUsageErrors(t *testing.T) {
	isolateMain(t)
	for _, argv := range [][]string{
		{"bugreport", "--unknown"},
		{"bugreport", "--out"},
		{"bugreport", "--preview", "--out", "x.zip"},
	} {
		var out, errb bytes.Buffer
		if rc := run(cli.Streams{Out: &out, Err: &errb}, argv); rc != 2 {
			t.Errorf("%v: expected exit 2, got %d (out=%q err=%q)", argv, rc, out.String(), errb.String())
		}
	}
}
