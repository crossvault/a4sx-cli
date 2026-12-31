package main

import (
	"regexp"
	"strings"
	"testing"
)

// Enter presses the main button in every dialog with a text field, and never in the one that confirms deleting something.
func TestEnterPressesTheMainButton(t *testing.T) {
	js, err := assetsFS.ReadFile("assets/app.js")
	if err != nil {
		t.Fatal(err)
	}
	html, err := assetsFS.ReadFile("assets/index.html")
	if err != nil {
		t.Fatal(err)
	}
	_, rest, ok := strings.Cut(string(js), "const ENTER_DIALOGS = {")
	if !ok {
		t.Fatal("ENTER_DIALOGS not found")
	}
	list, _, _ := strings.Cut(rest, "};")
	button := map[string]string{}
	for _, m := range regexp.MustCompile(`"([^"]+)": "([^"]+)"`).FindAllStringSubmatch(list, -1) {
		button[m[1]] = m[2]
	}
	withField := 0
	for _, part := range strings.Split(string(html), "<!-- MODAL: ")[1:] {
		m := regexp.MustCompile(`<div id="([^"]+)" class="modal-backdrop"`).FindStringSubmatch(part)
		if m == nil || !strings.Contains(part, `<input id="`) || !strings.Contains(part, `type="text"`) {
			continue
		}
		id := m[1]
		if id == "modal-confirm" {
			if button[id] != "" {
				t.Error("Enter confirms deleting something")
			}
			continue
		}
		withField++
		if button[id] == "" {
			t.Errorf("Enter does nothing in #%s", id)
		} else if !strings.Contains(part, `<button id="`+button[id]+`" class="btn btn-primary"`) {
			t.Errorf("#%s: %q isn't its main button", id, button[id])
		}
	}
	if withField != len(button) || withField == 0 {
		t.Errorf("%d dialogs with a text field, %d in ENTER_DIALOGS", withField, len(button))
	}
	for _, want := range []string{"e.repeat || e.isComposing || e.keyCode === 229", "if (!btn.disabled && !btn.hidden) btn.click();"} {
		if !strings.Contains(string(js), want) {
			t.Errorf("missing: %s", want)
		}
	}
}
