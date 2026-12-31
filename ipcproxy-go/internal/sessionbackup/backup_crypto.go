package sessionbackup

import (
	"bytes"
	"compress/gzip"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
)

const (
	// BackupCryptoEnvVar gates all K7 Step 1 client-side backup crypto operations.
	// It defaults to OFF; existing local backup behavior is unchanged when unset/false.
	BackupCryptoEnvVar = "A4SX_SERVER_BACKUP_CRYPTO"

	// BackupKeySize is the 256-bit master backup key size in bytes.
	BackupKeySize = 32
	// BackupKeyIDSize is the truncated domain-separated key identifier length in bytes.
	BackupKeyIDSize = 16
	// BackupGCMNonceSize is the standard 96-bit AES-GCM nonce size in bytes.
	BackupGCMNonceSize = 12
	// BackupGCMTagSize is the standard 128-bit AES-GCM authentication tag size in bytes.
	BackupGCMTagSize = 16
	// WrappedKeySaltSize is the random salt length in bytes for Recovery Key KDF derivation.
	WrappedKeySaltSize = 32
	// BackupPayloadSaltSize is the per-backup random HKDF salt length in bytes.
	BackupPayloadSaltSize = 32

	// RecoveryKeyGroupCount is the number of dash-separated groups in a Recovery Key.
	RecoveryKeyGroupCount = 8
	// RecoveryKeyGroupLen is the number of characters in each Recovery Key group.
	RecoveryKeyGroupLen = 4
	// RecoveryKeyRawLen is the normalized character length (32 chars).
	RecoveryKeyRawLen = RecoveryKeyGroupCount * RecoveryKeyGroupLen

	// recoveryKeyAlphabet excludes 0, O, 1, I, and L (31 unambiguous uppercase symbols).
	// Entropy = 32 * log2(31) = 158.53 bits (> 128 bits minimum).
	recoveryKeyAlphabet = "23456789ABCDEFGHJKMNPQRSTUVWXYZ"

	// WrappedKeyMagic identifies a K7 Step 1 wrapped backup key envelope.
	// Distinct from #5039 A4SXPK01 (packed payload) and #5046 A4SXEN01 (passphrase envelope).
	WrappedKeyMagic = "A4SXKW01"
	// WrappedKeyFormatV1 is the JSON schema identifier for wrapped backup key envelopes.
	WrappedKeyFormatV1 = "a4sx.backup-key-wrap/1"
	// WrappedKeyVersion1 is the current wrapped key envelope format version.
	WrappedKeyVersion1 uint8 = 1
	// WrappedKeyPurpose binds wrapped-key AEAD AAD to key wrapping only.
	WrappedKeyPurpose = "wrap-backup-key"
	// WrappedKeyKDFPBKDF2 identifies stdlib PBKDF2-HMAC-SHA256 (zero external Go deps).
	WrappedKeyKDFPBKDF2 = "pbkdf2-sha256"

	// DefaultRecoveryPBKDF2Iterations follows OWASP PBKDF2-HMAC-SHA256 guidance (600,000).
	// ipcproxy-go/go.mod carries zero crypto dependencies, so Argon2id is deferred until
	// golang.org/x/crypto is approved; the envelope KDF field allows seamless future upgrade.
	DefaultRecoveryPBKDF2Iterations uint32 = 600000
	// MinRecoveryPBKDF2Iterations rejects weak KDF iteration counts on unwrap.
	MinRecoveryPBKDF2Iterations uint32 = 100000
	// MaxRecoveryPBKDF2Iterations caps untrusted KDF iteration counts against CPU DoS.
	MaxRecoveryPBKDF2Iterations uint32 = 5000000

	// LocalKeyFileFormatV1 is the JSON schema identifier for the local 0600 backupKey file.
	LocalKeyFileFormatV1 = "a4sx.backup-local-key/1"
	// SetupStateFormatV1 is the JSON schema identifier for non-secret confirmation state.
	SetupStateFormatV1 = "a4sx.backup-crypto-state/1"

	// BackupPayloadMagic identifies a K7 Step 1 encrypted backup payload blob.
	BackupPayloadMagic = "A4SXBK01"
	// BackupPayloadFormatV1 is the domain identifier for encrypted backup payloads.
	BackupPayloadFormatV1 = "a4sx.backup-payload/1"
	// BackupPayloadVersion1 is the current encrypted backup payload format version.
	BackupPayloadVersion1 uint8 = 1
	// BackupPayloadCodecGzip selects stdlib compress/gzip compression before encryption.
	BackupPayloadCodecGzip uint8 = 1
	// BackupPayloadPurpose binds payload AEAD AAD to backup payload encryption only.
	BackupPayloadPurpose = "encrypt-backup-payload"

	// DefaultMaxBackupPlaintextBytes caps decompressed plaintext size against gzip bombs (256 MiB).
	DefaultMaxBackupPlaintextBytes int64 = 256 * 1024 * 1024

	maxBackupIDLen   = 128
	maxKeyFileBytes  = 4096
	maxMetaFileBytes = 16384
	maxConfirmBytes  = 64

	hkdfInfoKeyID      = "a4sx.k7.key-id.v1"
	hkdfInfoConfirmMAC = "a4sx.k7.confirm-mac.v1"
	hkdfInfoPayloadKey = "a4sx.k7.backup-payload-key.v1"
	aadDomainKeyWrap   = "a4sx.backup-key-wrap"
	aadDomainPayload   = "a4sx.backup-payload"
	domainConfirmGroup = "a4sx.k7.confirm-group.v1"
)

var (
	// ErrBackupCryptoDisabled indicates A4SX_SERVER_BACKUP_CRYPTO is OFF (default).
	ErrBackupCryptoDisabled = errors.New("backup crypto disabled")
	// ErrKeyAlreadyExists indicates CreateExclusive refused to overwrite an existing local key.
	ErrKeyAlreadyExists = errors.New("key already exists")
	// ErrInvalidBackupKey indicates a backup master key is not 32 bytes or mismatches KeyID.
	ErrInvalidBackupKey = errors.New("invalid backup key")
	// ErrInvalidRecoveryKey indicates malformed length or invalid/ambiguous Recovery Key chars.
	ErrInvalidRecoveryKey = errors.New("invalid recovery key")
	// ErrInvalidWrappedKey indicates malformed, incomplete, or unknown wrapped key fields.
	ErrInvalidWrappedKey = errors.New("invalid wrapped key")
	// ErrBackupDecryptFailed indicates AEAD authentication or verification failure.
	ErrBackupDecryptFailed = errors.New("backup decrypt failed")
	// ErrInvalidConfirmation indicates missing, duplicate, wrong, or malformed confirmation groups.
	ErrInvalidConfirmation = errors.New("invalid confirmation groups")
	// ErrAlreadyConfirmed indicates setup confirmation was already completed.
	ErrAlreadyConfirmed = errors.New("already confirmed")
	// ErrInvalidWrapEpoch indicates an invalid (zero or overflowed) wrap generation/epoch.
	ErrInvalidWrapEpoch = errors.New("invalid wrap epoch")
	// ErrStaleWrapEpoch indicates a wrapped envelope epoch is older than required.
	ErrStaleWrapEpoch = errors.New("stale wrap epoch")
	// ErrInvalidBackupID indicates an empty, oversized, or unsafe backup ID.
	ErrInvalidBackupID = errors.New("invalid backup id")
	// ErrCorruptBackupPayload indicates malformed header, codec, or gzip stream.
	ErrCorruptBackupPayload = errors.New("corrupt backup payload")
	// ErrBackupPayloadTooLarge indicates decompressed plaintext exceeds the configured limit.
	ErrBackupPayloadTooLarge = errors.New("payload too large")
	// ErrUnsafeKeyFile indicates insecure permissions, symlink, reparse point, or hardlink.
	ErrUnsafeKeyFile = errors.New("unsafe key file")
	// ErrInvalidSetupState indicates missing or inconsistent crypto setup state.
	ErrInvalidSetupState = errors.New("invalid setup state")
)

// IsBackupCryptoEnabled reports whether K7 Step 1 client-side backup crypto is enabled.
// Default is false (OFF) unless A4SX_SERVER_BACKUP_CRYPTO is set to 1/true/yes/on.
func IsBackupCryptoEnabled() bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv(BackupCryptoEnvVar))) {
	case "1", "true", "yes", "on":
		return true
	default:
		return false
	}
}

func requireBackupCryptoEnabled() error {
	if !IsBackupCryptoEnabled() {
		return ErrBackupCryptoDisabled
	}
	return nil
}

// LocalKeyStore persists the user's 256-bit backup master key locally without transmitting it.
// Future desktop/CLI integrations can provide OS credential store implementations (Keychain,
// Windows Credential Manager, Secret Service) behind this interface.
// CreateExclusive must refuse to overwrite any existing entry (readable or unreadable).
// Replace is strictly for explicit user-initiated key replacement.
type LocalKeyStore interface {
	CreateExclusive(key []byte) error
	Replace(key []byte) error
	Load() ([]byte, error)
	Delete() error
}

type localKeyFileDoc struct {
	Format string `json:"format"`
	KeyID  string `json:"key_id"`
	KeyB64 string `json:"key_b64"`
}

// PrivateFileKeyStore stores the 256-bit backup master key in a local 0600 private file.
type PrivateFileKeyStore struct {
	Path string
}

func marshalLocalKeyDoc(keyID string, key []byte) ([]byte, error) {
	doc := localKeyFileDoc{
		Format: LocalKeyFileFormatV1,
		KeyID:  keyID,
		KeyB64: base64.StdEncoding.EncodeToString(key),
	}
	raw, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(raw, '\n'), nil
}

// CreateExclusive creates Path with O_CREATE|O_EXCL and mode 0600 inside a private 0700 dir.
// It fails with ErrKeyAlreadyExists if anything already exists at Path (whether readable,
// unreadable, or corrupt), leaving the existing entry untouched.
func (s *PrivateFileKeyStore) CreateExclusive(key []byte) error {
	if err := requireBackupCryptoEnabled(); err != nil {
		return err
	}
	if s == nil {
		return ErrUnsafeKeyFile
	}
	keyID, err := DeriveKeyID(key)
	if err != nil {
		return err
	}
	if err := checkNoSymlinkPath(s.Path); err != nil {
		return fmt.Errorf("%w: %v", ErrUnsafeKeyFile, err)
	}
	if _, err := os.Lstat(s.Path); err == nil {
		return ErrKeyAlreadyExists
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("%w: %v", ErrUnsafeKeyFile, err)
	}
	if err := pf.MakedirsPrivate(filepath.Dir(s.Path)); err != nil {
		return fmt.Errorf("%w: %v", ErrUnsafeKeyFile, err)
	}
	raw, err := marshalLocalKeyDoc(keyID, key)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(s.Path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			return ErrKeyAlreadyExists
		}
		return fmt.Errorf("%w: %v", ErrUnsafeKeyFile, err)
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(s.Path)
		}
	}()
	if _, err := f.Write(raw); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if runtime.GOOS != "windows" {
		if err := os.Chmod(s.Path, 0o600); err != nil {
			return err
		}
	}
	cleanup = false
	return nil
}

// Replace explicitly overwrites Path atomically inside a private 0700 directory with mode 0600.
// Never call Replace during initial setup; use CreateExclusive so existing keys cannot be lost.
func (s *PrivateFileKeyStore) Replace(key []byte) error {
	if err := requireBackupCryptoEnabled(); err != nil {
		return err
	}
	if s == nil {
		return ErrUnsafeKeyFile
	}
	keyID, err := DeriveKeyID(key)
	if err != nil {
		return err
	}
	raw, err := marshalLocalKeyDoc(keyID, key)
	if err != nil {
		return err
	}
	return writePrivateCryptoFile(s.Path, raw)
}

// Load reads and validates the 256-bit backup master key from Path.
// It rejects symlinks, reparse points, hardlinks, and group/world-accessible Unix modes.
func (s *PrivateFileKeyStore) Load() ([]byte, error) {
	if err := requireBackupCryptoEnabled(); err != nil {
		return nil, err
	}
	if s == nil {
		return nil, ErrUnsafeKeyFile
	}
	raw, err := readPrivateCryptoFile(s.Path, maxKeyFileBytes)
	if err != nil {
		return nil, err
	}
	var doc localKeyFileDoc
	if err := decodeStrictJSON(raw, &doc); err != nil {
		return nil, ErrInvalidBackupKey
	}
	if doc.Format != LocalKeyFileFormatV1 || !isValidKeyIDHex(doc.KeyID) {
		return nil, ErrInvalidBackupKey
	}
	key, err := base64.StdEncoding.Strict().DecodeString(doc.KeyB64)
	if err != nil || len(key) != BackupKeySize {
		clear(key)
		return nil, ErrInvalidBackupKey
	}
	gotID, err := DeriveKeyID(key)
	if err != nil || subtle.ConstantTimeCompare([]byte(gotID), []byte(doc.KeyID)) != 1 {
		clear(key)
		return nil, ErrInvalidBackupKey
	}
	return key, nil
}

// Delete removes the local key file if present, refusing unsafe symlink paths.
func (s *PrivateFileKeyStore) Delete() error {
	if err := requireBackupCryptoEnabled(); err != nil {
		return err
	}
	if s == nil {
		return ErrUnsafeKeyFile
	}
	if err := checkNoSymlinkPath(s.Path); err != nil {
		return fmt.Errorf("%w: %v", ErrUnsafeKeyFile, err)
	}
	if err := os.Remove(s.Path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

// WrappedKeyEnvelope holds a Recovery-Key-wrapped backup master key and non-secret parameters.
// It contains neither the plaintext backupKey nor the Recovery Key.
type WrappedKeyEnvelope struct {
	Magic         string `json:"magic"`
	Format        string `json:"format"`
	Version       uint8  `json:"version"`
	Purpose       string `json:"purpose"`
	SlotKind      string `json:"slot_kind"`
	SlotID        string `json:"slot_id"`
	KeyID         string `json:"key_id"`
	WrapEpoch     uint64 `json:"wrap_epoch"`
	KDF           string `json:"kdf"`
	Iterations    uint32 `json:"iterations"`
	SaltB64       string `json:"salt_b64"`
	NonceB64      string `json:"nonce_b64"`
	CiphertextB64 string `json:"ciphertext_b64"`
	WarningCopy   string `json:"warning_copy,omitempty"`
}

// SetupState tracks non-secret K7 Step 1 setup and confirmation status.
// ConfirmMACs are HMAC-SHA256 tags keyed by a backupKey-derived subkey so they leak
// zero Recovery Key bits without the locally held backupKey.
type SetupState struct {
	Format        string    `json:"format"`
	KeyID         string    `json:"key_id"`
	WrapEpoch     uint64    `json:"wrap_epoch"`
	Confirmed     bool      `json:"confirmed"`
	ConfirmGroups [2]int    `json:"confirm_groups"`
	ConfirmMACs   [2]string `json:"confirm_macs,omitempty"`
}

// IsReadyForUpload reports whether K7 Step 1 setup is confirmed and backup crypto is enabled.
func (st *SetupState) IsReadyForUpload() bool {
	if !IsBackupCryptoEnabled() || st == nil {
		return false
	}
	return st.Format == SetupStateFormatV1 && st.Confirmed && st.WrapEpoch >= 1 && isValidKeyIDHex(st.KeyID)
}

// SetupSession is returned once when initializing K7 Step 1 backup encryption on a device.
// RecoveryKey is cleared automatically when Confirm succeeds.
type SetupSession struct {
	KeyID       string
	RecoveryKey string
	WarningCopy string
	Wrapped     *WrappedKeyEnvelope
	Manifest    *BackupKeyManifest
	State       *SetupState
}

// Confirm verifies the two distinct prompted Recovery Key groups against backupKey
// and clears RecoveryKey and ConfirmMACs once confirmed.
func (ss *SetupSession) Confirm(backupKey []byte, groupA, groupB string) error {
	if ss == nil || ss.State == nil {
		return ErrInvalidSetupState
	}
	if err := ConfirmBackupSetup(ss.State, backupKey, groupA, groupB); err != nil {
		return err
	}
	ss.RecoveryKey = ""
	return nil
}

// RotationResult is returned when minting a new Recovery Key from a working device's backupKey.
// Persist NextManifest (or Wrapped) and NextState ONLY AFTER the two confirmation groups for
// NewRecoveryKey are verified (never before, so the person cannot lose the old key before
// writing down the new one). Because backupKey does not change during slot rotation, an old
// Recovery Key paired with an old copy of the manifest can still decrypt existing backups;
// locking out a lost or stolen computer requires replacing backupKey itself.
type RotationResult struct {
	KeyID          string
	NewRecoveryKey string
	WarningCopy    string
	PreviousEpoch  uint64
	NewEpoch       uint64
	Wrapped        *WrappedKeyEnvelope
	NextManifest   *BackupKeyManifest
	NextState      *SetupState
}

// GenerateBackupKey generates a fresh 256-bit backup master key using crypto/rand.
func GenerateBackupKey() ([]byte, error) {
	if err := requireBackupCryptoEnabled(); err != nil {
		return nil, err
	}
	key := make([]byte, BackupKeySize)
	if _, err := io.ReadFull(rand.Reader, key); err != nil {
		clear(key)
		return nil, err
	}
	return key, nil
}

func deriveKeyIDBytes(backupKey []byte) ([]byte, error) {
	if len(backupKey) != BackupKeySize {
		return nil, ErrInvalidBackupKey
	}
	return hkdf.Key(sha256.New, backupKey, nil, hkdfInfoKeyID, BackupKeyIDSize)
}

// DeriveKeyID computes a domain-separated 16-byte (32-hex-char) identifier for backupKey.
func DeriveKeyID(backupKey []byte) (string, error) {
	id, err := deriveKeyIDBytes(backupKey)
	if err != nil {
		return "", err
	}
	defer clear(id)
	return hex.EncodeToString(id), nil
}

func isValidKeyIDHex(s string) bool {
	if len(s) != BackupKeyIDSize*2 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func isRecoveryAlphabetChar(c byte) bool {
	return strings.IndexByte(recoveryKeyAlphabet, c) >= 0
}

// GenerateRecoveryKey generates an unambiguous 8x4 Recovery Key (158.53 bits of entropy)
// formatted as XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX with no 0/O/1/I/L characters.
func GenerateRecoveryKey() (string, error) {
	if err := requireBackupCryptoEnabled(); err != nil {
		return "", err
	}
	const alphabetLen = len(recoveryKeyAlphabet) // 31
	const maxUnbiased = (256 / alphabetLen) * alphabetLen
	var raw [RecoveryKeyRawLen]byte
	var one [1]byte
	for i := 0; i < RecoveryKeyRawLen; {
		if _, err := io.ReadFull(rand.Reader, one[:]); err != nil {
			clear(raw[:])
			return "", err
		}
		if int(one[0]) >= maxUnbiased {
			continue
		}
		raw[i] = recoveryKeyAlphabet[int(one[0])%alphabetLen]
		i++
	}
	var b strings.Builder
	b.Grow(RecoveryKeyRawLen + RecoveryKeyGroupCount - 1)
	for g := 0; g < RecoveryKeyGroupCount; g++ {
		if g > 0 {
			b.WriteByte('-')
		}
		b.Write(raw[g*RecoveryKeyGroupLen : (g+1)*RecoveryKeyGroupLen])
	}
	clear(raw[:])
	return b.String(), nil
}

func normalizeRecoveryChars(input string, wantLen int) (string, error) {
	if len(input) > RecoveryKeyRawLen*4 && wantLen == RecoveryKeyRawLen {
		return "", ErrInvalidRecoveryKey
	}
	if len(input) > maxConfirmBytes && wantLen == RecoveryKeyGroupLen {
		return "", ErrInvalidConfirmation
	}
	var b strings.Builder
	b.Grow(wantLen)
	for i := 0; i < len(input); i++ {
		c := input[i]
		switch c {
		case ' ', '\t', '\r', '\n', '-':
			continue
		}
		if c >= 'a' && c <= 'z' {
			c -= 'a' - 'A'
		}
		if !isRecoveryAlphabetChar(c) {
			if wantLen == RecoveryKeyGroupLen {
				return "", ErrInvalidConfirmation
			}
			return "", ErrInvalidRecoveryKey
		}
		b.WriteByte(c)
		if b.Len() > wantLen {
			if wantLen == RecoveryKeyGroupLen {
				return "", ErrInvalidConfirmation
			}
			return "", ErrInvalidRecoveryKey
		}
	}
	if b.Len() != wantLen {
		if wantLen == RecoveryKeyGroupLen {
			return "", ErrInvalidConfirmation
		}
		return "", ErrInvalidRecoveryKey
	}
	return b.String(), nil
}

// NormalizeRecoveryKey uppercases a Recovery Key, strips ASCII spaces and dashes,
// and rejects wrong lengths or invalid/ambiguous characters (0/O/1/I/L).
func NormalizeRecoveryKey(input string) (string, error) {
	return normalizeRecoveryChars(input, RecoveryKeyRawLen)
}

// NormalizeRecoveryGroup normalizes a single 4-character Recovery Key confirmation group.
func NormalizeRecoveryGroup(input string) (string, error) {
	return normalizeRecoveryChars(input, RecoveryKeyGroupLen)
}

// SplitRecoveryKeyGroups returns the 8 normalized 4-character groups of recoveryKey.
func SplitRecoveryKeyGroups(recoveryKey string) ([RecoveryKeyGroupCount]string, error) {
	var groups [RecoveryKeyGroupCount]string
	norm, err := NormalizeRecoveryKey(recoveryKey)
	if err != nil {
		return groups, err
	}
	for i := 0; i < RecoveryKeyGroupCount; i++ {
		groups[i] = norm[i*RecoveryKeyGroupLen : (i+1)*RecoveryKeyGroupLen]
	}
	return groups, nil
}

func randomUniformByte(n int) (int, error) {
	maxUnbiased := (256 / n) * n
	var one [1]byte
	for {
		if _, err := io.ReadFull(rand.Reader, one[:]); err != nil {
			return 0, err
		}
		if int(one[0]) < maxUnbiased {
			return int(one[0]) % n, nil
		}
	}
}

// ChooseConfirmationGroups selects two distinct 0-based group indices in [0, 7], sorted ascending.
func ChooseConfirmationGroups() ([2]int, error) {
	first, err := randomUniformByte(RecoveryKeyGroupCount)
	if err != nil {
		return [2]int{}, err
	}
	second, err := randomUniformByte(RecoveryKeyGroupCount - 1)
	if err != nil {
		return [2]int{}, err
	}
	if second >= first {
		second++
	}
	if first > second {
		first, second = second, first
	}
	return [2]int{first, second}, nil
}

func validConfirmGroupPair(groups [2]int) bool {
	return groups[0] >= 0 && groups[0] < RecoveryKeyGroupCount &&
		groups[1] >= 0 && groups[1] < RecoveryKeyGroupCount &&
		groups[0] != groups[1]
}

func computeConfirmGroupMAC(backupKey []byte, wrapEpoch uint64, groupIdx int, normalizedGroup string) (string, error) {
	confirmKey, err := hkdf.Key(sha256.New, backupKey, nil, hkdfInfoConfirmMAC, BackupKeySize)
	if err != nil {
		return "", err
	}
	defer clear(confirmKey)
	mac := hmac.New(sha256.New, confirmKey)
	mac.Write([]byte(domainConfirmGroup))
	mac.Write([]byte{0})
	var epochBuf [8]byte
	binary.BigEndian.PutUint64(epochBuf[:], wrapEpoch)
	mac.Write(epochBuf[:])
	mac.Write([]byte{byte(groupIdx)})
	mac.Write([]byte(normalizedGroup))
	return hex.EncodeToString(mac.Sum(nil)), nil
}

func newPendingSetupState(backupKey []byte, keyID string, wrapEpoch uint64, recoveryKey string) (*SetupState, error) {
	groups, err := SplitRecoveryKeyGroups(recoveryKey)
	if err != nil {
		return nil, err
	}
	picked, err := ChooseConfirmationGroups()
	if err != nil {
		return nil, err
	}
	mac0, err := computeConfirmGroupMAC(backupKey, wrapEpoch, picked[0], groups[picked[0]])
	if err != nil {
		return nil, err
	}
	mac1, err := computeConfirmGroupMAC(backupKey, wrapEpoch, picked[1], groups[picked[1]])
	if err != nil {
		return nil, err
	}
	return &SetupState{
		Format:        SetupStateFormatV1,
		KeyID:         keyID,
		WrapEpoch:     wrapEpoch,
		Confirmed:     false,
		ConfirmGroups: picked,
		ConfirmMACs:   [2]string{mac0, mac1},
	}, nil
}

// NewSetupSession generates a backupKey, creates it exclusively via store (refusing if any
// key entry already exists, readable or unreadable), mints a one-time Recovery Key, wraps
// backupKey into a recovery_key slot at epoch 1 inside a new BackupKeyManifest, and builds a
// pending confirmation challenge for two distinct groups.
// On error, it deletes only the key entry it created itself.
func NewSetupSession(store LocalKeyStore) (*SetupSession, error) {
	if err := requireBackupCryptoEnabled(); err != nil {
		return nil, err
	}
	if store == nil {
		return nil, ErrUnsafeKeyFile
	}
	backupKey, err := GenerateBackupKey()
	if err != nil {
		return nil, err
	}
	defer clear(backupKey)
	if err := store.CreateExclusive(backupKey); err != nil {
		return nil, err
	}
	created := true
	defer func() {
		if created {
			_ = store.Delete()
		}
	}()
	recoveryKey, err := GenerateRecoveryKey()
	if err != nil {
		return nil, err
	}
	slot, wrapped, err := NewRecoveryKeySlot(backupKey, recoveryKey, "", 1)
	if err != nil {
		return nil, err
	}
	manifest, err := NewBackupKeyManifest(backupKey, slot)
	if err != nil {
		return nil, err
	}
	state, err := newPendingSetupState(backupKey, wrapped.KeyID, 1, recoveryKey)
	if err != nil {
		return nil, err
	}
	created = false
	return &SetupSession{
		KeyID:       wrapped.KeyID,
		RecoveryKey: recoveryKey,
		WarningCopy: BackupRecoveryKeyWarning,
		Wrapped:     wrapped,
		Manifest:    manifest,
		State:       state,
	}, nil
}

// ConfirmBackupSetup verifies the two distinct prompted Recovery Key groups against backupKey.
// On success, state.Confirmed is set to true and state.ConfirmMACs are cleared.
func ConfirmBackupSetup(state *SetupState, backupKey []byte, groupA, groupB string) error {
	if err := requireBackupCryptoEnabled(); err != nil {
		return err
	}
	if state == nil || state.Format != SetupStateFormatV1 || state.WrapEpoch < 1 || !isValidKeyIDHex(state.KeyID) {
		return ErrInvalidSetupState
	}
	if state.Confirmed {
		return ErrAlreadyConfirmed
	}
	if !validConfirmGroupPair(state.ConfirmGroups) || state.ConfirmMACs[0] == "" || state.ConfirmMACs[1] == "" {
		return ErrInvalidSetupState
	}
	gotID, err := DeriveKeyID(backupKey)
	if err != nil {
		return err
	}
	if subtle.ConstantTimeCompare([]byte(gotID), []byte(state.KeyID)) != 1 {
		return ErrInvalidBackupKey
	}
	normA, err := NormalizeRecoveryGroup(groupA)
	if err != nil {
		return ErrInvalidConfirmation
	}
	normB, err := NormalizeRecoveryGroup(groupB)
	if err != nil {
		return ErrInvalidConfirmation
	}
	macA, err := computeConfirmGroupMAC(backupKey, state.WrapEpoch, state.ConfirmGroups[0], normA)
	if err != nil {
		return err
	}
	macB, err := computeConfirmGroupMAC(backupKey, state.WrapEpoch, state.ConfirmGroups[1], normB)
	if err != nil {
		return err
	}
	okA := subtle.ConstantTimeCompare([]byte(macA), []byte(state.ConfirmMACs[0]))
	okB := subtle.ConstantTimeCompare([]byte(macB), []byte(state.ConfirmMACs[1]))
	if (okA & okB) != 1 {
		return ErrInvalidConfirmation
	}
	state.Confirmed = true
	state.ConfirmMACs = [2]string{}
	return nil
}

func buildKeyWrapAAD(format, purpose string, version uint8, slotKind, slotID string, wrapEpoch uint64, keyID, kdf string, iterations uint32, salt []byte) []byte {
	var b bytes.Buffer
	b.WriteString(aadDomainKeyWrap)
	b.WriteByte(0)
	b.WriteString(BackupKeyManifestFormatV1)
	b.WriteByte(0)
	b.WriteString(format)
	b.WriteByte(0)
	b.WriteString(purpose)
	b.WriteByte(0)
	b.WriteByte(version)
	b.WriteString(slotKind)
	b.WriteByte(0)
	b.WriteString(slotID)
	b.WriteByte(0)
	var u64 [8]byte
	binary.BigEndian.PutUint64(u64[:], wrapEpoch)
	b.Write(u64[:])
	b.WriteString(keyID)
	b.WriteByte(0)
	b.WriteString(kdf)
	b.WriteByte(0)
	var u32 [4]byte
	binary.BigEndian.PutUint32(u32[:], iterations)
	b.Write(u32[:])
	b.Write(salt)
	return b.Bytes()
}

func wrapBackupKeyForSlot(backupKey []byte, recoveryKey, slotID string, wrapEpoch uint64) (*WrappedKeyEnvelope, error) {
	if err := requireBackupCryptoEnabled(); err != nil {
		return nil, err
	}
	if wrapEpoch == 0 {
		return nil, ErrInvalidWrapEpoch
	}
	if err := validateSlotID(slotID); err != nil {
		return nil, err
	}
	keyID, err := DeriveKeyID(backupKey)
	if err != nil {
		return nil, err
	}
	normRK, err := NormalizeRecoveryKey(recoveryKey)
	if err != nil {
		return nil, err
	}
	salt := make([]byte, WrappedKeySaltSize)
	if _, err := io.ReadFull(rand.Reader, salt); err != nil {
		return nil, err
	}
	nonce := make([]byte, BackupGCMNonceSize)
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}
	kek, err := pbkdf2.Key(sha256.New, normRK, salt, int(DefaultRecoveryPBKDF2Iterations), BackupKeySize)
	if err != nil {
		return nil, err
	}
	defer clear(kek)
	block, err := aes.NewCipher(kek)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	aad := buildKeyWrapAAD(
		WrappedKeyFormatV1,
		WrappedKeyPurpose,
		WrappedKeyVersion1,
		SlotKindRecoveryKey,
		slotID,
		wrapEpoch,
		keyID,
		WrappedKeyKDFPBKDF2,
		DefaultRecoveryPBKDF2Iterations,
		salt,
	)
	ct := gcm.Seal(nil, nonce, backupKey, aad)
	return &WrappedKeyEnvelope{
		Magic:         WrappedKeyMagic,
		Format:        WrappedKeyFormatV1,
		Version:       WrappedKeyVersion1,
		Purpose:       WrappedKeyPurpose,
		SlotKind:      SlotKindRecoveryKey,
		SlotID:        slotID,
		KeyID:         keyID,
		WrapEpoch:     wrapEpoch,
		KDF:           WrappedKeyKDFPBKDF2,
		Iterations:    DefaultRecoveryPBKDF2Iterations,
		SaltB64:       base64.StdEncoding.EncodeToString(salt),
		NonceB64:      base64.StdEncoding.EncodeToString(nonce),
		CiphertextB64: base64.StdEncoding.EncodeToString(ct),
		WarningCopy:   BackupRecoveryKeyWarning,
	}, nil
}

// WrapBackupKey wraps backupKey under recoveryKey inside a recovery_key slot envelope
// using PBKDF2-HMAC-SHA256 (600,000 iterations), a 32-byte random salt, a 96-bit random
// nonce, and AES-256-GCM with domain-separated slot AAD.
func WrapBackupKey(backupKey []byte, recoveryKey string, wrapEpoch uint64) (*WrappedKeyEnvelope, error) {
	if err := requireBackupCryptoEnabled(); err != nil {
		return nil, err
	}
	slotID, err := generateSlotID("rk")
	if err != nil {
		return nil, err
	}
	return wrapBackupKeyForSlot(backupKey, recoveryKey, slotID, wrapEpoch)
}

// ValidateWrappedEnvelopeEpoch refuses envelopes whose wrap generation is older than minEpoch.
func ValidateWrappedEnvelopeEpoch(env *WrappedKeyEnvelope, minEpoch uint64) error {
	if env == nil || env.WrapEpoch == 0 {
		return ErrInvalidWrapEpoch
	}
	if env.WrapEpoch < minEpoch {
		return ErrStaleWrapEpoch
	}
	return nil
}

// UnwrapBackupKey derives the wrapping key from recoveryKey and decrypts env with strict
// format, slot-binding, iteration-bound, AAD, and KeyID verification.
func UnwrapBackupKey(recoveryKey string, env *WrappedKeyEnvelope) ([]byte, error) {
	if err := requireBackupCryptoEnabled(); err != nil {
		return nil, err
	}
	if env == nil {
		return nil, ErrInvalidWrappedKey
	}
	if env.Magic != WrappedKeyMagic ||
		env.Format != WrappedKeyFormatV1 ||
		env.Version != WrappedKeyVersion1 ||
		env.Purpose != WrappedKeyPurpose ||
		env.SlotKind != SlotKindRecoveryKey ||
		validateSlotID(env.SlotID) != nil ||
		env.KDF != WrappedKeyKDFPBKDF2 ||
		!isValidKeyIDHex(env.KeyID) ||
		env.WrapEpoch == 0 ||
		env.Iterations < MinRecoveryPBKDF2Iterations ||
		env.Iterations > MaxRecoveryPBKDF2Iterations {
		return nil, ErrInvalidWrappedKey
	}
	salt, err := base64.StdEncoding.Strict().DecodeString(env.SaltB64)
	if err != nil || len(salt) != WrappedKeySaltSize {
		return nil, ErrInvalidWrappedKey
	}
	nonce, err := base64.StdEncoding.Strict().DecodeString(env.NonceB64)
	if err != nil || len(nonce) != BackupGCMNonceSize {
		return nil, ErrInvalidWrappedKey
	}
	ct, err := base64.StdEncoding.Strict().DecodeString(env.CiphertextB64)
	if err != nil || len(ct) != BackupKeySize+BackupGCMTagSize {
		return nil, ErrInvalidWrappedKey
	}
	normRK, err := NormalizeRecoveryKey(recoveryKey)
	if err != nil {
		return nil, err
	}
	kek, err := pbkdf2.Key(sha256.New, normRK, salt, int(env.Iterations), BackupKeySize)
	if err != nil {
		return nil, err
	}
	defer clear(kek)
	block, err := aes.NewCipher(kek)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	aad := buildKeyWrapAAD(
		env.Format,
		env.Purpose,
		env.Version,
		env.SlotKind,
		env.SlotID,
		env.WrapEpoch,
		env.KeyID,
		env.KDF,
		env.Iterations,
		salt,
	)
	backupKey, err := gcm.Open(nil, nonce, ct, aad)
	if err != nil || len(backupKey) != BackupKeySize {
		clear(backupKey)
		return nil, ErrBackupDecryptFailed
	}
	gotID, err := DeriveKeyID(backupKey)
	if err != nil || subtle.ConstantTimeCompare([]byte(gotID), []byte(env.KeyID)) != 1 {
		clear(backupKey)
		return nil, ErrBackupDecryptFailed
	}
	return backupKey, nil
}

func validateBackupID(backupID string) error {
	if backupID == "" || len(backupID) > maxBackupIDLen {
		return ErrInvalidBackupID
	}
	for i := 0; i < len(backupID); i++ {
		c := backupID[i]
		ok := (c >= 'A' && c <= 'Z') ||
			(c >= 'a' && c <= 'z') ||
			(c >= '0' && c <= '9') ||
			c == '.' || c == '_' || c == ':' || c == '-'
		if !ok {
			return ErrInvalidBackupID
		}
	}
	return nil
}

func derivePayloadSubkey(backupKey, salt []byte, backupID string) ([]byte, error) {
	info := hkdfInfoPayloadKey + "\x00" + backupID
	return hkdf.Key(sha256.New, backupKey, salt, info, BackupKeySize)
}

func buildPayloadAAD(headerWithoutNonce []byte) []byte {
	aad := make([]byte, 0, len(aadDomainPayload)+1+len(BackupPayloadFormatV1)+1+len(BackupPayloadPurpose)+1+len(headerWithoutNonce))
	aad = append(aad, aadDomainPayload...)
	aad = append(aad, 0)
	aad = append(aad, BackupPayloadFormatV1...)
	aad = append(aad, 0)
	aad = append(aad, BackupPayloadPurpose...)
	aad = append(aad, 0)
	aad = append(aad, headerWithoutNonce...)
	return aad
}

// EncryptBackupPayload compresses plaintext with gzip (metadata stripped) and seals it with
// AES-256-GCM using a per-backup HKDF-SHA256 subkey (fresh random 32-byte salt + backupID),
// random 96-bit nonce, and domain-separated AAD binding format, purpose, version, codec,
// backupID, keyID, and salt. Plaintext larger than DefaultMaxBackupPlaintextBytes (256 MiB)
// is refused so no backup is written that default restore cannot open.
func EncryptBackupPayload(backupKey []byte, backupID string, plaintext []byte) ([]byte, error) {
	return EncryptBackupPayloadWithLimit(backupKey, backupID, plaintext, DefaultMaxBackupPlaintextBytes)
}

// EncryptBackupPayloadWithLimit compresses and seals plaintext, refusing inputs larger than
// maxPlaintextBytes with ErrBackupPayloadTooLarge before compressing.
func EncryptBackupPayloadWithLimit(backupKey []byte, backupID string, plaintext []byte, maxPlaintextBytes int64) ([]byte, error) {
	if err := requireBackupCryptoEnabled(); err != nil {
		return nil, err
	}
	if maxPlaintextBytes <= 0 || int64(len(plaintext)) > maxPlaintextBytes {
		return nil, ErrBackupPayloadTooLarge
	}
	keyIDBytes, err := deriveKeyIDBytes(backupKey)
	if err != nil {
		return nil, err
	}
	defer clear(keyIDBytes)
	if err := validateBackupID(backupID); err != nil {
		return nil, err
	}
	var gzBuf bytes.Buffer
	gzw, err := gzip.NewWriterLevel(&gzBuf, gzip.BestCompression)
	if err != nil {
		return nil, err
	}
	gzw.Header = gzip.Header{
		ModTime: time.Time{},
		OS:      255,
	}
	if _, err := gzw.Write(plaintext); err != nil {
		_ = gzw.Close()
		return nil, err
	}
	if err := gzw.Close(); err != nil {
		return nil, err
	}
	subkeySalt := make([]byte, BackupPayloadSaltSize)
	if _, err := io.ReadFull(rand.Reader, subkeySalt); err != nil {
		return nil, err
	}
	nonce := make([]byte, BackupGCMNonceSize)
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}
	subkey, err := derivePayloadSubkey(backupKey, subkeySalt, backupID)
	if err != nil {
		return nil, err
	}
	defer clear(subkey)

	headerNoNonceLen := len(BackupPayloadMagic) + 1 + 1 + 2 + len(backupID) + BackupKeyIDSize + BackupPayloadSaltSize
	out := make([]byte, 0, headerNoNonceLen+BackupGCMNonceSize+gzBuf.Len()+BackupGCMTagSize)
	out = append(out, BackupPayloadMagic...)
	out = append(out, BackupPayloadVersion1, BackupPayloadCodecGzip)
	var idLen [2]byte
	binary.BigEndian.PutUint16(idLen[:], uint16(len(backupID)))
	out = append(out, idLen[:]...)
	out = append(out, backupID...)
	out = append(out, keyIDBytes...)
	out = append(out, subkeySalt...)

	aad := buildPayloadAAD(out)
	out = append(out, nonce...)

	block, err := aes.NewCipher(subkey)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	out = gcm.Seal(out, nonce, gzBuf.Bytes(), aad)
	return out, nil
}

// DecryptBackupPayload verifies, decrypts, and decompresses a K7 Step 1 encrypted backup blob
// using DefaultMaxBackupPlaintextBytes as the decompression bound.
func DecryptBackupPayload(backupKey []byte, backupID string, blob []byte) ([]byte, error) {
	return DecryptBackupPayloadWithLimit(backupKey, backupID, blob, DefaultMaxBackupPlaintextBytes)
}

// DecryptBackupPayloadWithLimit verifies, decrypts, and decompresses a K7 Step 1 encrypted
// backup blob, rejecting payloads whose decompressed size exceeds maxPlaintextBytes or that
// contain multistream/trailing gzip data.
func DecryptBackupPayloadWithLimit(backupKey []byte, backupID string, blob []byte, maxPlaintextBytes int64) ([]byte, error) {
	if err := requireBackupCryptoEnabled(); err != nil {
		return nil, err
	}
	keyIDBytes, err := deriveKeyIDBytes(backupKey)
	if err != nil {
		return nil, err
	}
	defer clear(keyIDBytes)
	if err := validateBackupID(backupID); err != nil {
		return nil, err
	}
	if maxPlaintextBytes <= 0 {
		return nil, ErrBackupPayloadTooLarge
	}

	minFixed := len(BackupPayloadMagic) + 1 + 1 + 2
	if len(blob) < minFixed {
		return nil, ErrCorruptBackupPayload
	}
	if string(blob[:len(BackupPayloadMagic)]) != BackupPayloadMagic {
		return nil, ErrCorruptBackupPayload
	}
	pos := len(BackupPayloadMagic)
	version := blob[pos]
	codec := blob[pos+1]
	idLen := int(binary.BigEndian.Uint16(blob[pos+2 : pos+4]))
	pos += 4
	if version != BackupPayloadVersion1 || codec != BackupPayloadCodecGzip || idLen == 0 || idLen > maxBackupIDLen {
		return nil, ErrCorruptBackupPayload
	}
	headerNoNonceEnd := pos + idLen + BackupKeyIDSize + BackupPayloadSaltSize
	nonceEnd := headerNoNonceEnd + BackupGCMNonceSize
	if len(blob) < nonceEnd+BackupGCMTagSize {
		return nil, ErrCorruptBackupPayload
	}
	headerID := blob[pos : pos+idLen]
	headerKeyID := blob[pos+idLen : pos+idLen+BackupKeyIDSize]
	subkeySalt := blob[pos+idLen+BackupKeyIDSize : headerNoNonceEnd]
	nonce := blob[headerNoNonceEnd:nonceEnd]
	ct := blob[nonceEnd:]

	if subtle.ConstantTimeCompare(headerID, []byte(backupID)) != 1 {
		return nil, ErrBackupDecryptFailed
	}
	if subtle.ConstantTimeCompare(headerKeyID, keyIDBytes) != 1 {
		return nil, ErrBackupDecryptFailed
	}

	subkey, err := derivePayloadSubkey(backupKey, subkeySalt, backupID)
	if err != nil {
		return nil, err
	}
	defer clear(subkey)

	block, err := aes.NewCipher(subkey)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	aad := buildPayloadAAD(blob[:headerNoNonceEnd])
	gzBytes, err := gcm.Open(nil, nonce, ct, aad)
	if err != nil {
		clear(gzBytes)
		return nil, ErrBackupDecryptFailed
	}
	defer clear(gzBytes)

	gzReader := bytes.NewReader(gzBytes)
	gzr, err := gzip.NewReader(gzReader)
	if err != nil {
		return nil, ErrCorruptBackupPayload
	}
	defer func() { _ = gzr.Close() }()
	gzr.Multistream(false)

	plain, err := io.ReadAll(io.LimitReader(gzr, maxPlaintextBytes+1))
	if err != nil {
		clear(plain)
		return nil, ErrCorruptBackupPayload
	}
	if int64(len(plain)) > maxPlaintextBytes {
		clear(plain)
		return nil, ErrBackupPayloadTooLarge
	}
	if gzReader.Len() != 0 {
		clear(plain)
		return nil, ErrCorruptBackupPayload
	}
	return plain, nil
}

// SaveWrappedKeyFile atomically writes env as JSON with mode 0600 (refusing symlinks).
func SaveWrappedKeyFile(path string, env *WrappedKeyEnvelope) error {
	if err := requireBackupCryptoEnabled(); err != nil {
		return err
	}
	if env == nil {
		return ErrInvalidWrappedKey
	}
	raw, err := json.MarshalIndent(env, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	return writePrivateCryptoFile(path, raw)
}

// LoadWrappedKeyFile reads a WrappedKeyEnvelope strictly from path (0600, no symlink/hardlink).
func LoadWrappedKeyFile(path string) (*WrappedKeyEnvelope, error) {
	if err := requireBackupCryptoEnabled(); err != nil {
		return nil, err
	}
	raw, err := readPrivateCryptoFile(path, maxMetaFileBytes)
	if err != nil {
		return nil, err
	}
	var env WrappedKeyEnvelope
	if err := decodeStrictJSON(raw, &env); err != nil {
		return nil, ErrInvalidWrappedKey
	}
	return &env, nil
}

// SaveSetupStateFile atomically writes state as JSON with mode 0600 (refusing symlinks).
func SaveSetupStateFile(path string, state *SetupState) error {
	if err := requireBackupCryptoEnabled(); err != nil {
		return err
	}
	if state == nil {
		return ErrInvalidSetupState
	}
	raw, err := json.MarshalIndent(state, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	return writePrivateCryptoFile(path, raw)
}

// LoadSetupStateFile reads a SetupState strictly from path (0600, no symlink/hardlink).
func LoadSetupStateFile(path string) (*SetupState, error) {
	if err := requireBackupCryptoEnabled(); err != nil {
		return nil, err
	}
	raw, err := readPrivateCryptoFile(path, maxMetaFileBytes)
	if err != nil {
		return nil, err
	}
	var state SetupState
	if err := decodeStrictJSON(raw, &state); err != nil {
		return nil, ErrInvalidSetupState
	}
	return &state, nil
}

func writePrivateCryptoFile(path string, data []byte) error {
	if err := checkNoSymlinkPath(path); err != nil {
		return fmt.Errorf("%w: %v", ErrUnsafeKeyFile, err)
	}
	if err := pf.MakedirsPrivate(filepath.Dir(path)); err != nil {
		return fmt.Errorf("%w: %v", ErrUnsafeKeyFile, err)
	}
	af, err := NewAtomicFile(path)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrUnsafeKeyFile, err)
	}
	if _, err := af.Write(data); err != nil {
		af.Abort()
		return err
	}
	if err := af.Commit(); err != nil {
		af.Abort()
		return err
	}
	if runtime.GOOS != "windows" {
		if err := os.Chmod(path, 0o600); err != nil {
			return err
		}
	}
	return nil
}

func readPrivateCryptoFile(path string, maxBytes int64) ([]byte, error) {
	f, err := openSafeRegularRead(path)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrUnsafeKeyFile, err)
	}
	defer func() { _ = f.Close() }()
	fi, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrUnsafeKeyFile, err)
	}
	if err := checkKeyFileMode(fi); err != nil {
		return nil, err
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(raw)) > maxBytes {
		return nil, ErrUnsafeKeyFile
	}
	return raw, nil
}

func decodeStrictJSON(raw []byte, dst any) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return errors.New("trailing json")
	}
	return nil
}
