package main

import "github.com/wailsapp/wails/v3/pkg/application"

const (
	defaultWindowWidth     = 1240
	defaultWindowHeight    = 800
	defaultWindowMinWidth  = 540
	defaultWindowMinHeight = 320
)

// clampWindowBounds fits the initial and minimum window sizes inside the
// given logical work area (e.g. 1280x672 or 640x336 at 200% scaling).
// Non-positive dimensions fall back to the defaults without clamping.
func clampWindowBounds(workW, workH int) (width, height, minWidth, minHeight int) {
	width, height = defaultWindowWidth, defaultWindowHeight
	minWidth, minHeight = windowMinWidth(), defaultWindowMinHeight
	if workW > 0 && width > workW {
		width = workW
	}
	if workH > 0 && height > workH {
		height = workH
	}
	if minWidth > width {
		minWidth = width
	}
	if minHeight > height {
		minHeight = height
	}
	return width, height, minWidth, minHeight
}

// initialWindowBounds reads the primary screen WorkArea when available so
// small laptops (1280x720, 1366x768) and 200%-scaled displays never overflow.
func initialWindowBounds(app *application.App) (width, height, minWidth, minHeight int) {
	if app != nil && app.Screen != nil {
		if s := app.Screen.GetPrimary(); s != nil && s.WorkArea.Width > 0 && s.WorkArea.Height > 0 {
			return clampWindowBounds(s.WorkArea.Width, s.WorkArea.Height)
		}
	}
	return clampWindowBounds(0, 0)
}
