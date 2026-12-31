package supportbundle

import (
	"archive/zip"
	"bytes"
	"fmt"
	"os"
)

var allowedFileSet = map[string]bool{
	"README.txt":    true,
	"manifest.json": true,
	"summary.json":  true,
	"summary.txt":   true,
}

// packZip builds a deterministic, comment-free, extra-field-free Deflate ZIP containing
// strictly AllowedFiles with NormalizedZIPTime and regular 0600 file mode bits.
func packZip(files map[string][]byte) ([]byte, int, error) {
	if len(files) != len(AllowedFiles) {
		return nil, 0, fmt.Errorf("supportbundle: expected %d files, got %d", len(AllowedFiles), len(files))
	}
	total := 0
	for _, name := range AllowedFiles {
		data, ok := files[name]
		if !ok {
			return nil, 0, fmt.Errorf("supportbundle: missing required file %q", name)
		}
		total += len(data)
		if total > MaxArchiveBytes {
			return nil, 0, fmt.Errorf("supportbundle: archive exceeds %d byte limit", MaxArchiveBytes)
		}
	}
	for name := range files {
		if !allowedFileSet[name] {
			return nil, 0, fmt.Errorf("supportbundle: disallowed file %q", name)
		}
	}

	// MS-DOS date/time encoding for NormalizedZIPTime (2020-01-01T00:00:00Z)
	// avoids Go archive/zip emitting the 0x5455 extended-timestamp Extra field.
	dosDate := uint16((NormalizedZIPTime.Year()-1980)<<9 | int(NormalizedZIPTime.Month())<<5 | NormalizedZIPTime.Day())
	dosTime := uint16(NormalizedZIPTime.Hour()<<11 | NormalizedZIPTime.Minute()<<5 | NormalizedZIPTime.Second()/2)

	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, name := range AllowedFiles {
		hdr := &zip.FileHeader{
			Name:         name,
			Method:       zip.Deflate,
			ModifiedDate: dosDate,
			ModifiedTime: dosTime,
			Extra:        nil,
			Comment:      "",
		}
		hdr.SetMode(os.FileMode(0o600)) // regular file, no symlink bits
		w, err := zw.CreateHeader(hdr)
		if err != nil {
			_ = zw.Close()
			return nil, 0, err
		}
		if _, err := w.Write(files[name]); err != nil {
			_ = zw.Close()
			return nil, 0, err
		}
	}
	if err := zw.Close(); err != nil {
		return nil, 0, err
	}
	return buf.Bytes(), total, nil
}
