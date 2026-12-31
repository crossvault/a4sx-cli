# UI Screenshot Diff Tool (`tools/windows/ui-diff`)

Zero-dependency visual-regression comparator for Windows UI self-test PNG captures (e.g. `W5` app self-test runs or manual before/after comparisons). Uses pure Python stdlib (`struct`, `zlib`, `json`, `html`) — no Pillow, numpy, or external tools required.

## Features

- Pure stdlib PNG decoder/encoder for **8-bit RGB** (color type 2) and **RGBA** (color type 6) across all five PNG filter types (`0` None, `1` Sub, `2` Up, `3` Average, `4` Paeth).
- Validates PNG signature, chunk CRCs, chunk ordering, and rejects interlaced or unsupported PNGs with a plain error (exit code `2`).
- Supports **ignore-region masks** (global and per-frame bounding boxes for dynamic clocks, PIDs, timestamps, or spinners).
- Fast byte-identical short-circuit and row-level skip when images match.
- Generates diff PNGs for every failing frame (`side-by-side` Baseline | Red-Overlay | Candidate, or `overlay` only), structured `report.json`, and a strictly HTML-escaped, zero-JS, CSP-friendly `report.html`.
- Handles dimension mismatches, missing baseline frames, and extra candidate frames (pass by default, fail with `--fail-on-extra`).

## Usage

```powershell
python tools/windows/ui-diff/png_diff.py `
  --baseline .\artifacts\baseline `
  --candidate .\artifacts\candidate `
  --out .\artifacts\diff-report `
  --masks .\masks.json `
  --pixel-tol 2 `
  --max-diff-pct 0.1
```

### CLI Options

| Flag | Default | Description |
| --- | --- | --- |
| `--baseline` | *(required)* | Directory containing baseline `.png` files (scanned recursively). |
| `--candidate` | *(required)* | Directory containing candidate `.png` files (scanned recursively). |
| `--out` | *(required)* | Output directory where `report.json`, `report.html`, and `diffs/` are written. |
| `--masks` | none | Optional JSON file defining ignored bounding boxes. |
| `--pixel-tol` | `0` | Per-channel delta tolerance (`0`–`255`). Pixels with `max(|dR|,|dG|,|dB|[,|dA|]) <= tol` are ignored. |
| `--max-diff-pct` | `0.0` | Maximum allowed changed percentage of *unmasked* pixels (`0`–`100`). |
| `--fail-on-extra` | off | Fail if candidate contains `.png` files missing from baseline. |
| `--diff-mode` | `side-by-side` | Diff image layout: `side-by-side` (Baseline \| Overlay \| Candidate) or `overlay`. |

### Exit Codes

- `0` — Pass (no regressions detected).
- `1` — Regression detected (pixel diff over threshold, dimension mismatch, missing frame, or extra frame with `--fail-on-extra`).
- `2` — Bad input (invalid CLI args, missing directory, malformed masks JSON, corrupt/interlaced/unsupported PNG, or output write error).

## Masks JSON Schema

```json
{
  "global": [
    { "x": 0, "y": 0, "w": 240, "h": 28, "label": "title-bar-clock" }
  ],
  "frames": {
    "settings/status.png": [
      { "x": 120, "y": 64, "w": 90, "h": 18, "label": "pid" }
    ]
  }
}
```

- A top-level JSON array of `{x, y, w, h, label?}` objects is also accepted and treated as `global`.
- Frame keys use forward slashes relative to `--baseline` / `--candidate` (backslashes are normalized automatically).
- All coordinates must be integers (`x >= 0`, `y >= 0`, `w > 0`, `h > 0`); rectangles extending past an image edge are clamped safely.

## Outputs

- `<out>/report.json` — Machine-readable summary (`schema_version: 1`, per-frame `status`, `changed_pixels`, `diff_pct`, `max_channel_delta`, `diff_bbox`, `mask_regions`, `diff_image`).
- `<out>/report.html` — Self-contained plain HTML report with strict CSP (`default-src 'none'; img-src 'self'; style-src 'unsafe-inline'`), zero JavaScript, and HTML-escaped dynamic content.
- `<out>/diffs/<rel_path>.png` — Visual highlight image for every failing or dimension-mismatched frame.

## Running Tests

```powershell
python tools/windows/ui-diff/test_png_diff.py
```

## Integration Notes (W5 / CI)

This tool complements `tools/app_selftest_win/img_diff.py` (from `W5`, which handles RGB/RGBA/Gray/GrayA/Palette decoding and redmean perceptual diffing):

- Use `tools/windows/ui-diff/png_diff.py` when you need **ignore-region masks JSON** (clock/PID/timestamp regions), **`--fail-on-extra`** frame enforcement, **strict exit codes** (`0` pass, `1` regression, `2` bad input / corrupt / interlaced PNG), **side-by-side / overlay diff PNGs**, and a **CSP-safe, zero-JS self-contained `report.html`** for CI artifacts.
- Run after a W5 UI self-test captures screenshots into a candidate directory, pointing `--baseline` at the golden screenshots directory and `--out` at the run artifact folder.
- Upload `report.html`, `report.json`, and `diffs/` as CI artifacts on exit code `1`.
- Treat exit code `2` as a harness/capture error rather than a visual regression.
- If a capture pipeline writes mixed RGB and RGBA frames, RGB pixels are promoted with `alpha = 255` before comparing all 4 channels.
