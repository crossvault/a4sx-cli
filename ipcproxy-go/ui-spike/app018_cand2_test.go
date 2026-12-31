package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestApp018Cand2B_HideDuplicateGlossarySignedOut(t *testing.T) {
	appRaw, err := os.ReadFile(filepath.Join("assets", "app.js"))
	if err != nil {
		t.Fatalf("read assets/app.js: %v", err)
	}
	appSrc := string(appRaw)

	idxRaw, err := os.ReadFile(filepath.Join("assets", "index.html"))
	if err != nil {
		t.Fatalf("read assets/index.html: %v", err)
	}
	idxSrc := string(idxRaw)

	if !strings.Contains(idxSrc, `id="signin-glossary"`) {
		t.Errorf("index.html missing #signin-glossary inside sign-in card")
	}
	if !strings.Contains(idxSrc, `id="home-terms-glossary"`) {
		t.Errorf("index.html missing #home-terms-glossary")
	}

	wantHide := `  const homeTermsGlossary = $("#home-terms-glossary");` + "\n" +
		`  if (homeTermsGlossary) homeTermsGlossary.hidden = showSignIn;`
	if !strings.Contains(appSrc, wantHide) {
		t.Errorf("renderAuthUI must hide #home-terms-glossary while signed out and show it when signed in")
	}
}
