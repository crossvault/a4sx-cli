package main

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"crypto/aes"
	"crypto/cipher"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/sessionbackup"
)

const (
	protectedFileFormatV2      = "a4sx.protected-file/2"
	protectedFileMagicV2       = "A4SXPF2\x00"
	protectedFileChunkSize     = 1 << 20 // 1 MiB plaintext chunk before AEAD framing
	protectedFileCopyBufSz     = 256 << 10
	protectedFileMaxHeader     = 1 << 16 // 64 KiB header sanity cap
	protectedFileMinIterations = 100000
	protectedFileMaxIterations = 5000000

	protectedRecordEOF  byte = 0x00
	protectedRecordMeta byte = 0x01
	protectedRecordFile byte = 0x02
)

func validateProtectedFileIterations(iters int) error {
	if iters < protectedFileMinIterations || iters > protectedFileMaxIterations {
		return fmt.Errorf("protected backup file key iterations (%d) are outside the allowed range (%d-%d)",
			iters, protectedFileMinIterations, protectedFileMaxIterations)
	}
	return nil
}

type protectedFileV2Header struct {
	Format       string `json:"format"`
	KDF          string `json:"kdf"`
	Iterations   int    `json:"iterations"`
	SaltB64      string `json:"salt_b64"`
	BaseNonceB64 string `json:"base_nonce_b64"`
	ChunkSize    int    `json:"chunk_size"`
}

type protectedFileStreamMeta struct {
	Format   string                 `json:"format"`
	Kind     string                 `json:"kind"`
	SavedAt  string                 `json:"saved_at"`
	Metadata sessionbackup.Metadata `json:"metadata"`
}

type protectedChunkWriter struct {
	dst       io.Writer
	gcm       cipher.AEAD
	baseNonce []byte
	buf       []byte
	chunkIdx  uint64
	closed    bool
	bytesOut  int64
}

func newProtectedChunkWriter(dst io.Writer, gcm cipher.AEAD, baseNonce []byte, chunkSize int) *protectedChunkWriter {
	if chunkSize <= 0 {
		chunkSize = protectedFileChunkSize
	}
	return &protectedChunkWriter{
		dst:       dst,
		gcm:       gcm,
		baseNonce: append([]byte(nil), baseNonce...),
		buf:       make([]byte, 0, chunkSize),
	}
}

func (w *protectedChunkWriter) chunkNonce(idx uint64) []byte {
	nonce := make([]byte, len(w.baseNonce))
	copy(nonce, w.baseNonce)
	var ctr [8]byte
	binary.BigEndian.PutUint64(ctr[:], idx)
	off := len(nonce) - 8
	for i := 0; i < 8; i++ {
		nonce[off+i] ^= ctr[i]
	}
	return nonce
}

func (w *protectedChunkWriter) chunkAAD(idx uint64, final bool) []byte {
	var aad [9]byte
	if final {
		aad[0] = 1
	}
	binary.BigEndian.PutUint64(aad[1:], idx)
	return aad[:]
}

func (w *protectedChunkWriter) flushChunk(final bool) error {
	nonce := w.chunkNonce(w.chunkIdx)
	aad := w.chunkAAD(w.chunkIdx, final)
	ct := w.gcm.Seal(nil, nonce, w.buf, aad)
	var lenBuf [4]byte
	binary.BigEndian.PutUint32(lenBuf[:], uint32(len(ct)))
	if _, err := w.dst.Write(lenBuf[:]); err != nil {
		return err
	}
	if _, err := w.dst.Write(ct); err != nil {
		return err
	}
	w.bytesOut += int64(4 + len(ct))
	w.buf = w.buf[:0]
	w.chunkIdx++
	return nil
}

func (w *protectedChunkWriter) Write(p []byte) (int, error) {
	if w.closed {
		return 0, errors.New("protected chunk writer already closed")
	}
	written := 0
	for len(p) > 0 {
		avail := cap(w.buf) - len(w.buf)
		if avail == 0 {
			if err := w.flushChunk(false); err != nil {
				return written, err
			}
			avail = cap(w.buf)
		}
		n := len(p)
		if n > avail {
			n = avail
		}
		w.buf = append(w.buf, p[:n]...)
		p = p[n:]
		written += n
	}
	return written, nil
}

func (w *protectedChunkWriter) Close() error {
	if w.closed {
		return nil
	}
	w.closed = true
	return w.flushChunk(true)
}

type protectedChunkReader struct {
	src       io.Reader
	gcm       cipher.AEAD
	baseNonce []byte
	plain     []byte
	pos       int
	chunkIdx  uint64
	sawFinal  bool
	lenBuf    [4]byte
}

func newProtectedChunkReader(src io.Reader, gcm cipher.AEAD, baseNonce []byte) *protectedChunkReader {
	return &protectedChunkReader{
		src:       src,
		gcm:       gcm,
		baseNonce: append([]byte(nil), baseNonce...),
	}
}

func (r *protectedChunkReader) chunkNonce(idx uint64) []byte {
	nonce := make([]byte, len(r.baseNonce))
	copy(nonce, r.baseNonce)
	var ctr [8]byte
	binary.BigEndian.PutUint64(ctr[:], idx)
	off := len(nonce) - 8
	for i := 0; i < 8; i++ {
		nonce[off+i] ^= ctr[i]
	}
	return nonce
}

func (r *protectedChunkReader) chunkAAD(idx uint64, final bool) []byte {
	var aad [9]byte
	if final {
		aad[0] = 1
	}
	binary.BigEndian.PutUint64(aad[1:], idx)
	return aad[:]
}

func (r *protectedChunkReader) readNextChunk() error {
	if r.sawFinal {
		return io.EOF
	}
	if _, err := io.ReadFull(r.src, r.lenBuf[:]); err != nil {
		if errors.Is(err, io.EOF) {
			return errors.New("protected backup file is truncated")
		}
		return err
	}
	ctLen := binary.BigEndian.Uint32(r.lenBuf[:])
	if ctLen < uint32(r.gcm.Overhead()) || ctLen > uint32(protectedFileChunkSize+r.gcm.Overhead()+1024) {
		return errors.New("protected backup file chunk size is invalid")
	}
	ct := make([]byte, ctLen)
	if _, err := io.ReadFull(r.src, ct); err != nil {
		return errors.New("protected backup file is truncated")
	}

	nonce := r.chunkNonce(r.chunkIdx)
	pt, err := r.gcm.Open(nil, nonce, ct, r.chunkAAD(r.chunkIdx, false))
	if err == nil {
		r.plain = pt
		r.pos = 0
		r.chunkIdx++
		return nil
	}
	pt, errFinal := r.gcm.Open(nil, nonce, ct, r.chunkAAD(r.chunkIdx, true))
	if errFinal != nil {
		return errors.New("wrong password or damaged protected backup file")
	}
	// Reject any trailing bytes after the authenticated final chunk.
	var extra [1]byte
	if n, err := r.src.Read(extra[:]); n > 0 || (err != nil && !errors.Is(err, io.EOF)) {
		return errors.New("protected backup file has unexpected trailing data")
	}
	r.plain = pt
	r.pos = 0
	r.chunkIdx++
	r.sawFinal = true
	return nil
}

func (r *protectedChunkReader) Read(p []byte) (int, error) {
	for r.pos >= len(r.plain) {
		if err := r.readNextChunk(); err != nil {
			return 0, err
		}
	}
	n := copy(p, r.plain[r.pos:])
	r.pos += n
	return n, nil
}

type protectedSourceFile struct {
	Path string
	Size int64
}

// inspectProtectedSources validates every source file before any output file or folder is created.
// It refuses unreadable files and refuses oversized files with a clear sentence stating both the
// chat size and the local saved copy limit.
func inspectProtectedSources(files []string, inlineBytes int64, limitBytes int64) (sources []protectedSourceFile, unreadable []string, tooLargeErr string) {
	if limitBytes <= 0 {
		limitBytes = sessionbackup.MaxLocalSavedCopyBytes
	}
	var totalBytes int64 = inlineBytes
	for _, fp := range files {
		f, err := pf.OpenRegularRead(fp)
		if err != nil {
			unreadable = append(unreadable, filepath.Base(fp))
			continue
		}
		fi, serr := f.Stat()
		_ = f.Close()
		if serr != nil {
			unreadable = append(unreadable, filepath.Base(fp))
			continue
		}
		sz := fi.Size()
		if sz > limitBytes {
			return nil, nil, sessionbackup.FormatLocalCopyTooLargeError(sz, limitBytes)
		}
		totalBytes += sz
		if totalBytes > limitBytes {
			return nil, nil, sessionbackup.FormatLocalCopyTooLargeError(totalBytes, limitBytes)
		}
		sources = append(sources, protectedSourceFile{
			Path: fp,
			Size: sz,
		})
	}
	if totalBytes > limitBytes {
		return nil, nil, sessionbackup.FormatLocalCopyTooLargeError(totalBytes, limitBytes)
	}
	return sources, unreadable, ""
}

// writeProtectedFileV2Stream streams gzip-compressed, chunked AES-256-GCM encrypted records
// directly to dst without holding the full chat in memory.
func writeProtectedFileV2Stream(dst io.Writer, meta protectedFileStreamMeta, sources []protectedSourceFile, inline []byte, password string) (int64, error) {
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return 0, err
	}
	key, err := pbkdf2.Key(sha256.New, password, salt, protectedFileIterations, 32)
	if err != nil {
		return 0, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return 0, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return 0, err
	}
	baseNonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(baseNonce); err != nil {
		return 0, err
	}

	hdr := protectedFileV2Header{
		Format:       protectedFileFormatV2,
		KDF:          protectedFileKDF,
		Iterations:   protectedFileIterations,
		SaltB64:      base64.StdEncoding.EncodeToString(salt),
		BaseNonceB64: base64.StdEncoding.EncodeToString(baseNonce),
		ChunkSize:    protectedFileChunkSize,
	}
	hdrBytes, err := json.Marshal(hdr)
	if err != nil {
		return 0, err
	}

	var bytesWritten int64
	if _, err := dst.Write([]byte(protectedFileMagicV2)); err != nil {
		return 0, err
	}
	bytesWritten += int64(len(protectedFileMagicV2))

	var len4 [4]byte
	binary.BigEndian.PutUint32(len4[:], uint32(len(hdrBytes)))
	if _, err := dst.Write(len4[:]); err != nil {
		return 0, err
	}
	bytesWritten += 4
	if _, err := dst.Write(hdrBytes); err != nil {
		return 0, err
	}
	bytesWritten += int64(len(hdrBytes))

	cw := newProtectedChunkWriter(dst, gcm, baseNonce, protectedFileChunkSize)
	gz, err := gzip.NewWriterLevel(cw, gzip.BestSpeed)
	if err != nil {
		return 0, err
	}

	metaBytes, err := json.Marshal(meta)
	if err != nil {
		_ = gz.Close()
		return 0, err
	}
	if _, err := gz.Write([]byte{protectedRecordMeta}); err != nil {
		_ = gz.Close()
		return 0, err
	}
	binary.BigEndian.PutUint32(len4[:], uint32(len(metaBytes)))
	if _, err := gz.Write(len4[:]); err != nil {
		_ = gz.Close()
		return 0, err
	}
	if _, err := gz.Write(metaBytes); err != nil {
		_ = gz.Close()
		return 0, err
	}

	copyBuf := make([]byte, protectedFileCopyBufSz)
	var len8 [8]byte
	writeFileRecord := func(path string, expectedSize int64, r io.Reader) error {
		pathBytes := []byte(path)
		if _, err := gz.Write([]byte{protectedRecordFile}); err != nil {
			return err
		}
		binary.BigEndian.PutUint32(len4[:], uint32(len(pathBytes)))
		if _, err := gz.Write(len4[:]); err != nil {
			return err
		}
		if _, err := gz.Write(pathBytes); err != nil {
			return err
		}
		binary.BigEndian.PutUint64(len8[:], uint64(expectedSize))
		if _, err := gz.Write(len8[:]); err != nil {
			return err
		}
		n, err := io.CopyBuffer(gz, r, copyBuf)
		if err != nil {
			return err
		}
		if n != expectedSize {
			return fmt.Errorf("file %q changed size while saving (expected %d bytes, copied %d bytes)", filepath.Base(path), expectedSize, n)
		}
		return nil
	}

	for _, sf := range sources {
		f, err := pf.OpenRegularRead(sf.Path)
		if err != nil {
			_ = gz.Close()
			return 0, err
		}
		err = writeFileRecord(sf.Path, sf.Size, io.LimitReader(f, sf.Size))
		_ = f.Close()
		if err != nil {
			_ = gz.Close()
			return 0, err
		}
	}

	if len(inline) > 0 {
		if err := writeFileRecord("inline-state.jsonl", int64(len(inline)), bytes.NewReader(inline)); err != nil {
			_ = gz.Close()
			return 0, err
		}
	}

	if _, err := gz.Write([]byte{protectedRecordEOF}); err != nil {
		_ = gz.Close()
		return 0, err
	}
	if err := gz.Close(); err != nil {
		return 0, err
	}
	if err := cw.Close(); err != nil {
		return 0, err
	}
	bytesWritten += cw.bytesOut
	return bytesWritten, nil
}

// decryptProtectedFileStream decrypts either a v2 streaming backup or a legacy v1 JSON envelope
// without holding a v2 backup in memory. For each recovered file, onFile is called with a reader
// yielding the exact original bytes.
func decryptProtectedFileStream(srcPath, password string, onFile func(origPath string, size int64, r io.Reader) error) (protectedFileStreamMeta, error) {
	f, err := os.Open(srcPath)
	if err != nil {
		return protectedFileStreamMeta{}, err
	}
	defer f.Close()

	br := bufio.NewReaderSize(f, protectedFileCopyBufSz)
	magic, err := br.Peek(len(protectedFileMagicV2))
	if err == nil && string(magic) == protectedFileMagicV2 {
		return decryptProtectedFileV2(br, password, onFile)
	}
	return decryptProtectedFileV1(br, password, onFile)
}

func decryptProtectedFileV2(br *bufio.Reader, password string, onFile func(origPath string, size int64, r io.Reader) error) (protectedFileStreamMeta, error) {
	var magic [len(protectedFileMagicV2)]byte
	if _, err := io.ReadFull(br, magic[:]); err != nil {
		return protectedFileStreamMeta{}, err
	}
	var len4 [4]byte
	if _, err := io.ReadFull(br, len4[:]); err != nil {
		return protectedFileStreamMeta{}, errors.New("protected backup file header is truncated")
	}
	hdrLen := binary.BigEndian.Uint32(len4[:])
	if hdrLen == 0 || hdrLen > protectedFileMaxHeader {
		return protectedFileStreamMeta{}, errors.New("protected backup file header is invalid")
	}
	hdrBytes := make([]byte, hdrLen)
	if _, err := io.ReadFull(br, hdrBytes); err != nil {
		return protectedFileStreamMeta{}, errors.New("protected backup file header is truncated")
	}
	var hdr protectedFileV2Header
	if err := json.Unmarshal(hdrBytes, &hdr); err != nil {
		return protectedFileStreamMeta{}, errors.New("protected backup file header is unreadable")
	}
	if hdr.Format != protectedFileFormatV2 || hdr.KDF != protectedFileKDF {
		return protectedFileStreamMeta{}, errors.New("unsupported protected backup file format")
	}
	if err := validateProtectedFileIterations(hdr.Iterations); err != nil {
		return protectedFileStreamMeta{}, err
	}
	salt, err := base64.StdEncoding.DecodeString(hdr.SaltB64)
	if err != nil {
		return protectedFileStreamMeta{}, err
	}
	baseNonce, err := base64.StdEncoding.DecodeString(hdr.BaseNonceB64)
	if err != nil {
		return protectedFileStreamMeta{}, err
	}
	key, err := pbkdf2.Key(sha256.New, password, salt, hdr.Iterations, 32)
	if err != nil {
		return protectedFileStreamMeta{}, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return protectedFileStreamMeta{}, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return protectedFileStreamMeta{}, err
	}
	if len(baseNonce) != gcm.NonceSize() {
		return protectedFileStreamMeta{}, errors.New("invalid protected backup nonce")
	}

	cr := newProtectedChunkReader(br, gcm, baseNonce)
	gz, err := gzip.NewReader(cr)
	if err != nil {
		return protectedFileStreamMeta{}, err
	}
	defer gz.Close()

	var meta protectedFileStreamMeta
	var sawMeta, sawEOF bool
	var recType [1]byte
	var len8 [8]byte
	discardBuf := make([]byte, 32<<10)

	for {
		if _, err := io.ReadFull(gz, recType[:]); err != nil {
			return protectedFileStreamMeta{}, errors.New("protected backup archive ended early")
		}
		switch recType[0] {
		case protectedRecordMeta:
			if _, err := io.ReadFull(gz, len4[:]); err != nil {
				return protectedFileStreamMeta{}, err
			}
			mLen := binary.BigEndian.Uint32(len4[:])
			if mLen > 16<<20 {
				return protectedFileStreamMeta{}, errors.New("protected backup metadata is too large")
			}
			mb := make([]byte, mLen)
			if _, err := io.ReadFull(gz, mb); err != nil {
				return protectedFileStreamMeta{}, err
			}
			if err := json.Unmarshal(mb, &meta); err != nil {
				return protectedFileStreamMeta{}, err
			}
			sawMeta = true
		case protectedRecordFile:
			if _, err := io.ReadFull(gz, len4[:]); err != nil {
				return protectedFileStreamMeta{}, err
			}
			pLen := binary.BigEndian.Uint32(len4[:])
			if pLen > 64<<10 {
				return protectedFileStreamMeta{}, errors.New("protected backup file path is too long")
			}
			pb := make([]byte, pLen)
			if _, err := io.ReadFull(gz, pb); err != nil {
				return protectedFileStreamMeta{}, err
			}
			if _, err := io.ReadFull(gz, len8[:]); err != nil {
				return protectedFileStreamMeta{}, err
			}
			size := int64(binary.BigEndian.Uint64(len8[:]))
			if size < 0 {
				return protectedFileStreamMeta{}, errors.New("protected backup file size is invalid")
			}
			lr := io.LimitReader(gz, size).(*io.LimitedReader)
			if onFile != nil {
				if err := onFile(string(pb), size, lr); err != nil {
					return protectedFileStreamMeta{}, err
				}
			}
			if lr.N > 0 {
				if _, err := io.CopyBuffer(io.Discard, lr, discardBuf); err != nil {
					return protectedFileStreamMeta{}, err
				}
			}
		case protectedRecordEOF:
			sawEOF = true
		default:
			return protectedFileStreamMeta{}, fmt.Errorf("unknown protected backup record type 0x%02x", recType[0])
		}
		if sawEOF {
			break
		}
	}
	if !sawMeta {
		return protectedFileStreamMeta{}, errors.New("protected backup file is missing metadata")
	}
	// Ensure we consume the gzip trailer and verify the authenticated final chunk.
	if _, err := io.CopyBuffer(io.Discard, gz, discardBuf); err != nil {
		return protectedFileStreamMeta{}, err
	}
	if err := gz.Close(); err != nil {
		return protectedFileStreamMeta{}, err
	}
	if !cr.sawFinal {
		if _, err := io.CopyBuffer(io.Discard, cr, discardBuf); err != nil {
			return protectedFileStreamMeta{}, err
		}
	}
	if !cr.sawFinal {
		return protectedFileStreamMeta{}, errors.New("protected backup file is truncated")
	}
	return meta, nil
}

func decryptProtectedFileV1(br *bufio.Reader, password string, onFile func(origPath string, size int64, r io.Reader) error) (protectedFileStreamMeta, error) {
	raw, err := io.ReadAll(io.LimitReader(br, sessionbackup.MaxLocalSavedCopyBytes+1))
	if err != nil {
		return protectedFileStreamMeta{}, err
	}
	var env protectedFileEnvelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return protectedFileStreamMeta{}, err
	}
	if env.Format != protectedFileFormatV1 || env.KDF != protectedFileKDF {
		return protectedFileStreamMeta{}, errors.New("unsupported protected backup file format")
	}
	if err := validateProtectedFileIterations(env.Iterations); err != nil {
		return protectedFileStreamMeta{}, err
	}
	salt, err := base64.StdEncoding.DecodeString(env.SaltB64)
	if err != nil {
		return protectedFileStreamMeta{}, err
	}
	nonce, err := base64.StdEncoding.DecodeString(env.NonceB64)
	if err != nil {
		return protectedFileStreamMeta{}, err
	}
	ct, err := base64.StdEncoding.DecodeString(env.CiphertextB64)
	if err != nil {
		return protectedFileStreamMeta{}, err
	}
	key, err := pbkdf2.Key(sha256.New, password, salt, env.Iterations, 32)
	if err != nil {
		return protectedFileStreamMeta{}, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return protectedFileStreamMeta{}, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return protectedFileStreamMeta{}, err
	}
	plain, err := gcm.Open(nil, nonce, ct, nil)
	if err != nil {
		return protectedFileStreamMeta{}, errors.New("wrong password or damaged protected backup file")
	}
	var payload protectedFilePayload
	if err := json.Unmarshal(plain, &payload); err != nil {
		return protectedFileStreamMeta{}, err
	}
	if onFile != nil {
		for _, entry := range payload.Files {
			data := []byte(entry.Content)
			if err := onFile(entry.Path, int64(len(data)), bytes.NewReader(data)); err != nil {
				return protectedFileStreamMeta{}, err
			}
		}
	}
	return protectedFileStreamMeta{
		Format:   payload.Format,
		Kind:     payload.Kind,
		SavedAt:  payload.SavedAt,
		Metadata: payload.Metadata,
	}, nil
}

// sanitizeProtectedExtractName returns a safe single-segment filename derived from
// an archive entry path. It never preserves directories, drive letters, or traversal segments.
func sanitizeProtectedExtractName(origPath string) string {
	// Normalize both POSIX and Windows separators before taking the basename.
	norm := strings.ReplaceAll(origPath, `\`, "/")
	if idx := strings.LastIndex(norm, "/"); idx >= 0 {
		norm = norm[idx+1:]
	}
	if idx := strings.LastIndex(norm, ":"); idx >= 0 {
		norm = norm[idx+1:]
	}
	norm = strings.TrimSpace(norm)
	if norm == "" || norm == "." || norm == ".." {
		return "recovered-file"
	}
	var b strings.Builder
	for _, r := range norm {
		switch {
		case (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' || r == '.':
			b.WriteRune(r)
		default:
			b.WriteByte('_')
		}
	}
	out := strings.Trim(b.String(), ". ")
	if out == "" {
		return "recovered-file"
	}
	return out
}

// extractProtectedFileSafely decrypts srcPath into a brand-new private temp directory (0700)
// inside destParent, NEVER writing to any stored path from inside the encrypted archive.
// Only after decryptProtectedFileStream returns nil is the temp directory renamed to a new
// final folder and returned; on any error the temp directory is removed completely.
func extractProtectedFileSafely(srcPath, password, destParent string) (protectedFileStreamMeta, string, []string, error) {
	if strings.TrimSpace(destParent) == "" {
		destParent = filepath.Dir(srcPath)
	}
	if err := os.MkdirAll(destParent, 0o700); err != nil {
		return protectedFileStreamMeta{}, "", nil, err
	}
	tmpDir, err := os.MkdirTemp(destParent, ".a4sx-restore-*")
	if err != nil {
		return protectedFileStreamMeta{}, "", nil, err
	}
	_ = os.Chmod(tmpDir, 0o700)
	committed := false
	defer func() {
		if !committed {
			_ = os.RemoveAll(tmpDir)
		}
	}()

	var extracted []string
	used := make(map[string]int)
	copyBuf := make([]byte, protectedFileCopyBufSz)

	meta, err := decryptProtectedFileStream(srcPath, password, func(origPath string, size int64, r io.Reader) error {
		safeName := sanitizeProtectedExtractName(origPath)
		if count := used[safeName]; count > 0 {
			ext := filepath.Ext(safeName)
			stem := strings.TrimSuffix(safeName, ext)
			used[safeName] = count + 1
			safeName = fmt.Sprintf("%s-%d%s", stem, count+1, ext)
		} else {
			used[safeName] = 1
		}
		dst := filepath.Join(tmpDir, safeName)
		out, err := pf.OpenNoFollow(dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err != nil {
			return err
		}
		n, copyErr := io.CopyBuffer(out, r, copyBuf)
		if copyErr != nil {
			_ = out.Close()
			return copyErr
		}
		if n != size {
			_ = out.Close()
			return errors.New("protected backup file entry size mismatch")
		}
		if err := out.Sync(); err != nil {
			_ = out.Close()
			return err
		}
		if err := out.Close(); err != nil {
			return err
		}
		extracted = append(extracted, safeName)
		return nil
	})
	if err != nil {
		return protectedFileStreamMeta{}, "", nil, err
	}

	baseFolder := sanitizeProtectedFileName(meta.Metadata.Name)
	if baseFolder == "" {
		baseFolder = "restored-backup"
	}
	finalDir := filepath.Join(destParent, baseFolder)
	if _, err := os.Lstat(finalDir); err == nil {
		var suffix [4]byte
		_, _ = rand.Read(suffix[:])
		finalDir = filepath.Join(destParent, fmt.Sprintf("%s-%x", baseFolder, suffix))
	}
	if err := os.Rename(tmpDir, finalDir); err != nil {
		return protectedFileStreamMeta{}, "", nil, err
	}
	committed = true
	return meta, finalDir, extracted, nil
}
