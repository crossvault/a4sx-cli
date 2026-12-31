package main

import (
	"bytes"
	_ "embed"
	"image"
	"image/color"
	"image/png"
	"math"
	"sync"
	"sync/atomic"
)

//go:generate go run ./cmd/genwinres -arch amd64 -icon icon.png -out rsrc_windows_amd64.syso

//go:embed icon.png
var logoPNG []byte

// Status colours of the tray dot (the prototype's): signed in with cells running, signed in without, can't reach
// a4sx, starting.
var dotColours = map[string]color.NRGBA{
	"ok": {46, 160, 67, 255}, "warn": {219, 154, 4, 255}, "err": {207, 34, 46, 255}, "off": {140, 140, 140, 255},
}

// trayIconSize returns the pixel dimension for the platform's tray/menu-bar icon:
// 44x44 (@2x Retina for 22pt macOS NSStatusItem) on darwin, 32x32 elsewhere.
func trayIconSize(goos string) int {
	if goos == "darwin" {
		return 44
	}
	return 32
}

// trayIconForPlatform renders the tray icon at the native high-DPI size for goos.
func trayIconForPlatform(goos, dot string) []byte {
	return trayIcon(trayIconSize(goos), dot)
}

type trayIconCacheKey struct {
	size int
	dot  string
}

var (
	trayIconCacheMu sync.RWMutex
	trayIconCache   = make(map[trayIconCacheKey][]byte, 8)
	trayIconRenders atomic.Int64
)

func resetTrayIconCache() {
	trayIconCacheMu.Lock()
	trayIconCache = make(map[trayIconCacheKey][]byte, 8)
	trayIconCacheMu.Unlock()
	trayIconRenders.Store(0)
}

// trayIcon is the logo (white background made transparent, cropped to the mark) at n x n with a status dot at the
// bottom right, as PNG bytes. dot "" draws the plain logo (window icon). Rendered bytes are cached by (size, dot)
// so periodic tray refreshes do not re-decode and re-encode the PNG.
func trayIcon(n int, dot string) []byte {
	key := trayIconCacheKey{size: n, dot: dot}
	trayIconCacheMu.RLock()
	if cached, ok := trayIconCache[key]; ok {
		trayIconCacheMu.RUnlock()
		return cached
	}
	trayIconCacheMu.RUnlock()

	pngBytes := renderTrayIcon(n, dot)
	if pngBytes == nil {
		return nil
	}
	trayIconCacheMu.Lock()
	if cached, ok := trayIconCache[key]; ok {
		trayIconCacheMu.Unlock()
		return cached
	}
	trayIconCache[key] = pngBytes
	trayIconCacheMu.Unlock()
	return pngBytes
}

func renderTrayIcon(n int, dot string) []byte {
	trayIconRenders.Add(1)
	src, err := png.Decode(bytes.NewReader(logoPNG))
	if err != nil {
		return nil
	}
	b := src.Bounds()
	ink := func(c color.Color) float64 { // how much of the mark a pixel is: 0 white/transparent .. 1 full ink
		r, g, bl, a := c.RGBA()
		if a == 0 {
			return 0
		}
		lum := (float64(r) + float64(g) + float64(bl)) / 3 / 65535
		return math.Max(0, math.Min(1, (1-lum)*1.6)) * float64(a) / 65535
	}
	// the mark's bounding box and colour
	x0, y0, x1, y1 := b.Max.X, b.Max.Y, b.Min.X, b.Min.Y
	var sr, sg, sb, cnt float64
	for y := b.Min.Y; y < b.Max.Y; y++ {
		for x := b.Min.X; x < b.Max.X; x++ {
			c := src.At(x, y)
			if ink(c) > 0.3 {
				x0, y0, x1, y1 = min(x0, x), min(y0, y), max(x1, x), max(y1, y)
				r, g, bl, _ := c.RGBA()
				sr, sg, sb, cnt = sr+float64(r>>8), sg+float64(g>>8), sb+float64(bl>>8), cnt+1
			}
		}
	}
	if cnt == 0 {
		x0, y0, x1, y1 = b.Min.X, b.Min.Y, b.Max.X-1, b.Max.Y-1
		sr, sg, sb, cnt = 35, 90, 210, 1
	}
	inkRGB := color.NRGBA{uint8(sr / cnt), uint8(sg / cnt), uint8(sb / cnt), 255}
	side := float64(max(x1-x0, y1-y0)) * 1.12
	cx, cy := float64(x0+x1)/2, float64(y0+y1)/2
	out := image.NewNRGBA(image.Rect(0, 0, n, n))
	const ss = 4 // supersampling
	for oy := 0; oy < n; oy++ {
		for ox := 0; ox < n; ox++ {
			acc := 0.0
			for sy := 0; sy < ss; sy++ {
				for sx := 0; sx < ss; sx++ {
					px := int(cx - side/2 + (float64(ox)+(float64(sx)+.5)/ss)*side/float64(n))
					py := int(cy - side/2 + (float64(oy)+(float64(sy)+.5)/ss)*side/float64(n))
					if px >= b.Min.X && px < b.Max.X && py >= b.Min.Y && py < b.Max.Y {
						acc += ink(src.At(px, py))
					}
				}
			}
			c := inkRGB
			c.A = uint8(math.Round(255 * acc / ss / ss))
			out.SetNRGBA(ox, oy, c)
		}
	}
	if dc, ok := dotColours[dot]; ok {
		r := float64(n) * 0.22
		dx, dy := float64(n)-r-0.5, float64(n)-r-0.5
		ring := math.Max(1, float64(n)/16)
		for y := 0; y < n; y++ {
			for x := 0; x < n; x++ {
				d := math.Hypot(float64(x)-dx, float64(y)-dy)
				switch {
				case d <= r:
					out.SetNRGBA(x, y, dc)
				case d <= r+ring:
					out.SetNRGBA(x, y, color.NRGBA{255, 255, 255, 255})
				}
			}
		}
	}
	var buf bytes.Buffer
	if png.Encode(&buf, out) != nil {
		return nil
	}
	return buf.Bytes()
}
