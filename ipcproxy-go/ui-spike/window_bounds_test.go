package main

import "testing"

func TestClampWindowBounds(t *testing.T) {
	t.Setenv(envAppLayout4, "")
	cases := []struct {
		name           string
		workW, workH   int
		wantW, wantH   int
		wantMW, wantMH int
	}{
		{"unknown screen", 0, 0, 1240, 800, 300, 320},
		{"1080p 100%", 1920, 1032, 1240, 800, 300, 320},
		{"1280x720 100%", 1280, 672, 1240, 672, 300, 320},
		{"1366x768 100%", 1366, 720, 1240, 720, 300, 320},
		{"1280x720 200%", 640, 336, 640, 336, 300, 320},
		{"1366x768 200%", 683, 360, 683, 360, 300, 320},
		{"tiny display", 480, 280, 480, 280, 300, 280},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			w, h, mw, mh := clampWindowBounds(tc.workW, tc.workH)
			if w != tc.wantW || h != tc.wantH || mw != tc.wantMW || mh != tc.wantMH {
				t.Fatalf("clampWindowBounds(%d, %d) = (%d, %d, min %d, %d), want (%d, %d, min %d, %d)",
					tc.workW, tc.workH, w, h, mw, mh, tc.wantW, tc.wantH, tc.wantMW, tc.wantMH)
			}
		})
	}
}
