package sessionbackup

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"math"
	"strings"
)

const (
	// BackupKeyManifestMagic identifies a K7 Step 1 multi-slot backup key manifest.
	BackupKeyManifestMagic = "A4SXKM01"
	// BackupKeyManifestFormatV1 is the JSON schema identifier for slot manifests.
	BackupKeyManifestFormatV1 = "a4sx.backup-key-manifest/1"
	// BackupKeyManifestVersion1 is the current slot manifest format version.
	BackupKeyManifestVersion1 uint8 = 1

	// SlotKindDevice wraps backupKey for one of the user's own computers (X25519).
	SlotKindDevice = "device"
	// SlotKindRecoveryKey wraps backupKey under the one-time Recovery Key.
	SlotKindRecoveryKey = "recovery_key"
	// SlotKindExternalKey wraps backupKey for a user/enterprise certificate or public key file.
	SlotKindExternalKey = "external_key"
	// ReservedSlotKindPasskey is reserved for a future step (not implemented in Step 1).
	ReservedSlotKindPasskey = "passkey"

	// SlotWrapFormatV1 is the JSON schema identifier for asymmetric slot wrappings.
	SlotWrapFormatV1 = "a4sx.backup-slot-wrap/1"
	// SlotWrapVersion1 is the current asymmetric slot wrapping format version.
	SlotWrapVersion1 uint8 = 1
	// SlotSchemeX25519 wraps backupKey using ephemeral X25519 ECDH + HKDF-SHA256 + AES-256-GCM.
	SlotSchemeX25519 = "x25519-hkdf-sha256-aes256gcm"
	// SlotSchemeRSAOAEP wraps a random 256-bit KEK with RSA-OAEP-SHA256 and seals backupKey with AES-256-GCM.
	SlotSchemeRSAOAEP = "rsa-oaep-sha256-aes256gcm"

	// MinRSASlotKeyBits is the minimum accepted RSA modulus size for external_key slots.
	MinRSASlotKeyBits = 2048

	maxSlotIDLen        = 64
	maxSlotKindLen      = 64
	maxManifestFileSize = 256 * 1024
	maxPEMInputBytes    = 64 * 1024

	hkdfInfoSlotKEK   = "a4sx.k7.slot-kek.v1"
	domainSlotWrap    = "a4sx.backup-slot-wrap"
	domainSlotOAEPLbl = "a4sx.k7.rsa-oaep-slot.v1"
)

var (
	// ErrInvalidKeyManifest indicates malformed or mismatched BackupKeyManifest metadata.
	ErrInvalidKeyManifest = errors.New("invalid key manifest")
	// ErrInvalidKeySlot indicates an invalid slot kind, id, epoch, or wrapping payload.
	ErrInvalidKeySlot = errors.New("invalid key slot")
	// ErrInvalidExternalKey indicates an unsupported, weak, malformed, or private PEM key input.
	ErrInvalidExternalKey = errors.New("invalid external key")
	// ErrNoMatchingKeySlot indicates no known compatible slot unlocked backupKey.
	ErrNoMatchingKeySlot = errors.New("no matching slot")
	// ErrLastKeySlot refuses removing the final known slot so a user cannot lock themselves out.
	ErrLastKeySlot = errors.New("last key slot")
)

// KeySlot stores one wrapped copy of the unchanging 256-bit backupKey.
// Wrapping stays as json.RawMessage so unknown future slot kinds are skipped cleanly
// without failing manifest decoding and are preserved verbatim across manifest updates.
type KeySlot struct {
	Kind     string          `json:"kind"`
	ID       string          `json:"id"`
	Epoch    uint64          `json:"epoch"`
	Label    string          `json:"label,omitempty"`
	Wrapping json.RawMessage `json:"wrapping"`
}

// BackupKeyManifest is the server-storable ring of wrapped backupKey slots.
// Only wrapped slots live here; backupKey and all private/recovery secrets stay client-side.
type BackupKeyManifest struct {
	Magic            string    `json:"magic"`
	Format           string    `json:"format"`
	Version          uint8     `json:"version"`
	KeyID            string    `json:"key_id"`
	MinRecoveryEpoch uint64    `json:"min_recovery_epoch"`
	Slots            []KeySlot `json:"slots"`
	WarningCopy      string    `json:"warning_copy,omitempty"`
}

// AsymmetricWrapEnvelope is the wrapping payload stored inside device and external_key slots.
type AsymmetricWrapEnvelope struct {
	Format        string `json:"format"`
	Version       uint8  `json:"version"`
	SlotKind      string `json:"slot_kind"`
	SlotID        string `json:"slot_id"`
	KeyID         string `json:"key_id"`
	Epoch         uint64 `json:"epoch"`
	Scheme        string `json:"scheme"`
	RecipientFP   string `json:"recipient_fp"`
	EphPubB64     string `json:"eph_pub_b64,omitempty"`
	EncKeyB64     string `json:"enc_key_b64,omitempty"`
	NonceB64      string `json:"nonce_b64"`
	CiphertextB64 string `json:"ciphertext_b64"`
}

func isKnownSlotKind(kind string) bool {
	switch kind {
	case SlotKindDevice, SlotKindRecoveryKey, SlotKindExternalKey:
		return true
	default:
		return false
	}
}

func validateSlotID(id string) error {
	if id == "" || len(id) > maxSlotIDLen {
		return ErrInvalidKeySlot
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		ok := (c >= 'A' && c <= 'Z') ||
			(c >= 'a' && c <= 'z') ||
			(c >= '0' && c <= '9') ||
			c == '_' || c == '-' || c == '.'
		if !ok {
			return ErrInvalidKeySlot
		}
	}
	return nil
}

func validateSlotEnvelopeBase(slot KeySlot) error {
	if slot.Kind == "" || len(slot.Kind) > maxSlotKindLen {
		return ErrInvalidKeySlot
	}
	for i := 0; i < len(slot.Kind); i++ {
		c := slot.Kind[i]
		ok := (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '-'
		if !ok {
			return ErrInvalidKeySlot
		}
	}
	if err := validateSlotID(slot.ID); err != nil {
		return err
	}
	if slot.Epoch == 0 || len(bytes.TrimSpace(slot.Wrapping)) == 0 {
		return ErrInvalidKeySlot
	}
	return nil
}

func generateSlotID(prefix string) (string, error) {
	var b [8]byte
	if _, err := io.ReadFull(rand.Reader, b[:]); err != nil {
		return "", err
	}
	return "slot_" + prefix + "_" + hex.EncodeToString(b[:]), nil
}

func validateManifest(m *BackupKeyManifest) error {
	if m == nil {
		return ErrInvalidKeyManifest
	}
	if m.Magic != BackupKeyManifestMagic ||
		m.Format != BackupKeyManifestFormatV1 ||
		m.Version != BackupKeyManifestVersion1 ||
		!isValidKeyIDHex(m.KeyID) {
		return ErrInvalidKeyManifest
	}
	seen := make(map[string]bool, len(m.Slots))
	for _, slot := range m.Slots {
		if err := validateSlotEnvelopeBase(slot); err != nil {
			return err
		}
		if seen[slot.ID] {
			return ErrInvalidKeySlot
		}
		seen[slot.ID] = true
	}
	return nil
}

// NewBackupKeyManifest creates a v1 multi-slot manifest bound to backupKey's KeyID.
func NewBackupKeyManifest(backupKey []byte, initialSlots ...KeySlot) (*BackupKeyManifest, error) {
	if err := requireBackupCryptoEnabled(); err != nil {
		return nil, err
	}
	keyID, err := DeriveKeyID(backupKey)
	if err != nil {
		return nil, err
	}
	m := &BackupKeyManifest{
		Magic:       BackupKeyManifestMagic,
		Format:      BackupKeyManifestFormatV1,
		Version:     BackupKeyManifestVersion1,
		KeyID:       keyID,
		WarningCopy: BackupRecoveryKeyWarning,
	}
	for _, slot := range initialSlots {
		if err := m.AddOrReplaceSlot(slot); err != nil {
			return nil, err
		}
	}
	return m, nil
}

// AddOrReplaceSlot inserts slot or replaces an existing slot with the same ID.
// Adding or replacing a slot never alters backupKey or any encrypted backup.
func (m *BackupKeyManifest) AddOrReplaceSlot(slot KeySlot) error {
	if err := requireBackupCryptoEnabled(); err != nil {
		return err
	}
	if m == nil || !isValidKeyIDHex(m.KeyID) {
		return ErrInvalidKeyManifest
	}
	if err := validateSlotEnvelopeBase(slot); err != nil {
		return err
	}
	cp := slot
	cp.Wrapping = append(json.RawMessage(nil), slot.Wrapping...)
	if cp.Kind == SlotKindRecoveryKey && cp.Epoch > m.MinRecoveryEpoch {
		m.MinRecoveryEpoch = cp.Epoch
	}
	for i := range m.Slots {
		if m.Slots[i].ID == cp.ID {
			m.Slots[i] = cp
			return nil
		}
	}
	m.Slots = append(m.Slots, cp)
	return nil
}

// RemoveSlot removes the slot matching slotID while preserving unknown future slots.
// It refuses to remove the final known unlock slot to prevent accidental lockout.
func (m *BackupKeyManifest) RemoveSlot(slotID string) error {
	if err := requireBackupCryptoEnabled(); err != nil {
		return err
	}
	if m == nil {
		return ErrInvalidKeyManifest
	}
	idx := -1
	knownCount := 0
	for i, s := range m.Slots {
		if isKnownSlotKind(s.Kind) {
			knownCount++
		}
		if s.ID == slotID {
			idx = i
		}
	}
	if idx < 0 {
		return ErrNoMatchingKeySlot
	}
	if isKnownSlotKind(m.Slots[idx].Kind) && knownCount <= 1 {
		return ErrLastKeySlot
	}
	m.Slots = append(m.Slots[:idx], m.Slots[idx+1:]...)
	return nil
}

// Clone returns a deep copy of the manifest, preserving all unknown future slots verbatim.
func (m *BackupKeyManifest) Clone() *BackupKeyManifest {
	if m == nil {
		return nil
	}
	cp := *m
	cp.Slots = make([]KeySlot, len(m.Slots))
	for i, s := range m.Slots {
		cp.Slots[i] = s
		cp.Slots[i].Wrapping = append(json.RawMessage(nil), s.Wrapping...)
	}
	return &cp
}

// KnownSlots returns slots whose kind this client understands.
func (m *BackupKeyManifest) KnownSlots() []KeySlot {
	if m == nil {
		return nil
	}
	var out []KeySlot
	for _, s := range m.Slots {
		if isKnownSlotKind(s.Kind) {
			out = append(out, s)
		}
	}
	return out
}

// UnknownSlots returns forward-compatible slots with unrecognized kinds skipped by this client.
func (m *BackupKeyManifest) UnknownSlots() []KeySlot {
	if m == nil {
		return nil
	}
	var out []KeySlot
	for _, s := range m.Slots {
		if !isKnownSlotKind(s.Kind) {
			out = append(out, s)
		}
	}
	return out
}

// NewRecoveryKeySlot wraps backupKey into a recovery_key slot with slot-bound AAD.
func NewRecoveryKeySlot(backupKey []byte, recoveryKey, slotID string, epoch uint64) (KeySlot, *WrappedKeyEnvelope, error) {
	if err := requireBackupCryptoEnabled(); err != nil {
		return KeySlot{}, nil, err
	}
	if slotID == "" {
		var err error
		slotID, err = generateSlotID("rk")
		if err != nil {
			return KeySlot{}, nil, err
		}
	}
	env, err := wrapBackupKeyForSlot(backupKey, recoveryKey, slotID, epoch)
	if err != nil {
		return KeySlot{}, nil, err
	}
	raw, err := json.Marshal(env)
	if err != nil {
		return KeySlot{}, nil, err
	}
	return KeySlot{
		Kind:     SlotKindRecoveryKey,
		ID:       slotID,
		Epoch:    epoch,
		Wrapping: raw,
	}, env, nil
}

// UnlockWithRecoveryKey scans manifest.Slots, skips unknown slot kinds and stale recovery_key
// epochs without error, and unlocks backupKey from the matching recovery_key slot.
func UnlockWithRecoveryKey(manifest *BackupKeyManifest, recoveryKey string) ([]byte, *KeySlot, error) {
	if err := requireBackupCryptoEnabled(); err != nil {
		return nil, nil, err
	}
	if err := validateManifest(manifest); err != nil {
		return nil, nil, err
	}
	if _, err := NormalizeRecoveryKey(recoveryKey); err != nil {
		return nil, nil, err
	}
	var sawCurrent bool
	var sawStale bool
	var lastErr error
	for i := range manifest.Slots {
		slot := manifest.Slots[i]
		if !isKnownSlotKind(slot.Kind) || slot.Kind != SlotKindRecoveryKey {
			continue
		}
		if manifest.MinRecoveryEpoch > 0 && slot.Epoch < manifest.MinRecoveryEpoch {
			sawStale = true
			continue
		}
		sawCurrent = true
		var env WrappedKeyEnvelope
		if err := decodeStrictJSON(slot.Wrapping, &env); err != nil {
			lastErr = ErrInvalidWrappedKey
			continue
		}
		if env.SlotKind != slot.Kind || env.SlotID != slot.ID || env.WrapEpoch != slot.Epoch || env.KeyID != manifest.KeyID {
			lastErr = ErrBackupDecryptFailed
			continue
		}
		key, err := UnwrapBackupKey(recoveryKey, &env)
		if err == nil {
			matched := slot
			return key, &matched, nil
		}
		lastErr = err
	}
	if sawCurrent && lastErr != nil {
		return nil, nil, lastErr
	}
	if sawStale {
		return nil, nil, ErrStaleWrapEpoch
	}
	return nil, nil, ErrNoMatchingKeySlot
}

// RotateRecoveryKeySlot mints a new Recovery Key from store's backupKey without modifying
// backupKey or backups, replaces only recovery_key slot(s) at epoch+1 in a cloned manifest,
// increments MinRecoveryEpoch so stale recovery slots are rejected against the updated manifest,
// and preserves all other slots (including device, external_key, and unknown future slots)
// verbatim.
//
// Callers must persist NextManifest and NextState ONLY AFTER the two distinct confirmation
// groups for NewRecoveryKey are verified (never before, so the person cannot lose the old key
// before writing down the new one). Because backupKey does not change on slot rotation, an old
// Recovery Key paired with an old copy of the manifest (or a removed computer that still holds
// backupKey) still opens existing backups; locking out a lost or stolen computer requires a
// real change of backupKey.
func RotateRecoveryKeySlot(store LocalKeyStore, currentManifest *BackupKeyManifest, state *SetupState) (*RotationResult, error) {
	if err := requireBackupCryptoEnabled(); err != nil {
		return nil, err
	}
	if store == nil {
		return nil, ErrUnsafeKeyFile
	}
	if err := validateManifest(currentManifest); err != nil {
		return nil, err
	}
	if state == nil || state.Format != SetupStateFormatV1 || state.KeyID != currentManifest.KeyID || state.WrapEpoch == 0 {
		return nil, ErrInvalidSetupState
	}
	if state.WrapEpoch == math.MaxUint64 {
		return nil, ErrInvalidWrapEpoch
	}
	backupKey, err := store.Load()
	if err != nil {
		return nil, err
	}
	defer clear(backupKey)
	gotID, err := DeriveKeyID(backupKey)
	if err != nil || subtle.ConstantTimeCompare([]byte(gotID), []byte(currentManifest.KeyID)) != 1 {
		return nil, ErrInvalidBackupKey
	}

	newRecoveryKey, err := GenerateRecoveryKey()
	if err != nil {
		return nil, err
	}
	newEpoch := state.WrapEpoch + 1
	if currentManifest.MinRecoveryEpoch >= newEpoch {
		return nil, ErrInvalidWrapEpoch
	}
	newSlot, newWrapped, err := NewRecoveryKeySlot(backupKey, newRecoveryKey, "", newEpoch)
	if err != nil {
		return nil, err
	}
	verified, err := UnwrapBackupKey(newRecoveryKey, newWrapped)
	if err != nil {
		return nil, err
	}
	match := subtle.ConstantTimeCompare(verified, backupKey)
	clear(verified)
	if match != 1 {
		return nil, ErrBackupDecryptFailed
	}

	nextManifest := currentManifest.Clone()
	kept := make([]KeySlot, 0, len(nextManifest.Slots)+1)
	for _, s := range nextManifest.Slots {
		if s.Kind == SlotKindRecoveryKey {
			continue
		}
		kept = append(kept, s)
	}
	kept = append(kept, newSlot)
	nextManifest.Slots = kept
	nextManifest.MinRecoveryEpoch = newEpoch

	nextState, err := newPendingSetupState(backupKey, newWrapped.KeyID, newEpoch, newRecoveryKey)
	if err != nil {
		return nil, err
	}
	return &RotationResult{
		KeyID:          newWrapped.KeyID,
		NewRecoveryKey: newRecoveryKey,
		WarningCopy:    BackupRecoveryKeyWarning,
		PreviousEpoch:  state.WrapEpoch,
		NewEpoch:       newEpoch,
		Wrapped:        newWrapped,
		NextManifest:   nextManifest,
		NextState:      nextState,
	}, nil
}

// RotateRecoveryKey wraps RotateRecoveryKeySlot when callers hold a single WrappedKeyEnvelope
// instead of a full manifest (building a single-slot manifest around current).
func RotateRecoveryKey(store LocalKeyStore, current *WrappedKeyEnvelope, state *SetupState) (*RotationResult, error) {
	if err := requireBackupCryptoEnabled(); err != nil {
		return nil, err
	}
	if current == nil || current.WrapEpoch == 0 || current.SlotKind != SlotKindRecoveryKey || validateSlotID(current.SlotID) != nil || !isValidKeyIDHex(current.KeyID) {
		return nil, ErrInvalidWrappedKey
	}
	raw, err := json.Marshal(current)
	if err != nil {
		return nil, err
	}
	m := &BackupKeyManifest{
		Magic:            BackupKeyManifestMagic,
		Format:           BackupKeyManifestFormatV1,
		Version:          BackupKeyManifestVersion1,
		KeyID:            current.KeyID,
		MinRecoveryEpoch: current.WrapEpoch,
		WarningCopy:      BackupRecoveryKeyWarning,
		Slots: []KeySlot{{
			Kind:     SlotKindRecoveryKey,
			ID:       current.SlotID,
			Epoch:    current.WrapEpoch,
			Wrapping: raw,
		}},
	}
	return RotateRecoveryKeySlot(store, m, state)
}

func publicKeyFingerprintAndDER(pub any) (string, error) {
	spki, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return "", ErrInvalidExternalKey
	}
	sum := sha256.Sum256(spki)
	return hex.EncodeToString(sum[:]), nil
}

func buildAsymmetricSlotAAD(keyID, slotKind, slotID string, epoch uint64, scheme, recipientFP string, param []byte) []byte {
	var b bytes.Buffer
	b.WriteString(domainSlotWrap)
	b.WriteByte(0)
	b.WriteString(BackupKeyManifestFormatV1)
	b.WriteByte(0)
	b.WriteString(SlotWrapFormatV1)
	b.WriteByte(0)
	b.WriteByte(SlotWrapVersion1)
	b.WriteString(keyID)
	b.WriteByte(0)
	b.WriteString(slotKind)
	b.WriteByte(0)
	b.WriteString(slotID)
	b.WriteByte(0)
	var u64 [8]byte
	binary.BigEndian.PutUint64(u64[:], epoch)
	b.Write(u64[:])
	b.WriteString(scheme)
	b.WriteByte(0)
	b.WriteString(recipientFP)
	b.WriteByte(0)
	b.Write(param)
	return b.Bytes()
}

func deriveX25519SlotKEK(shared, ephPub, recipientPub []byte, slotKind, slotID string, epoch uint64) ([]byte, error) {
	salt := make([]byte, 0, len(ephPub)+len(recipientPub))
	salt = append(salt, ephPub...)
	salt = append(salt, recipientPub...)
	var info bytes.Buffer
	info.WriteString(hkdfInfoSlotKEK)
	info.WriteByte(0)
	info.WriteString(slotKind)
	info.WriteByte(0)
	info.WriteString(slotID)
	info.WriteByte(0)
	var u64 [8]byte
	binary.BigEndian.PutUint64(u64[:], epoch)
	info.Write(u64[:])
	return hkdf.Key(sha256.New, shared, salt, info.String(), BackupKeySize)
}

func buildRSAOAEPLabel(slotKind, slotID string, epoch uint64) []byte {
	var b bytes.Buffer
	b.WriteString(domainSlotOAEPLbl)
	b.WriteByte(0)
	b.WriteString(slotKind)
	b.WriteByte(0)
	b.WriteString(slotID)
	b.WriteByte(0)
	var u64 [8]byte
	binary.BigEndian.PutUint64(u64[:], epoch)
	b.Write(u64[:])
	return b.Bytes()
}

func wrapSlotX25519(backupKey []byte, slotKind, slotID string, epoch uint64, label string, recipientPub *ecdh.PublicKey) (KeySlot, error) {
	if recipientPub == nil || recipientPub.Curve() != ecdh.X25519() {
		return KeySlot{}, ErrInvalidExternalKey
	}
	keyID, err := DeriveKeyID(backupKey)
	if err != nil {
		return KeySlot{}, err
	}
	fp, err := publicKeyFingerprintAndDER(recipientPub)
	if err != nil {
		return KeySlot{}, err
	}
	ephPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return KeySlot{}, err
	}
	shared, err := ephPriv.ECDH(recipientPub)
	if err != nil {
		return KeySlot{}, err
	}
	defer clear(shared)
	ephPubBytes := ephPriv.PublicKey().Bytes()
	kek, err := deriveX25519SlotKEK(shared, ephPubBytes, recipientPub.Bytes(), slotKind, slotID, epoch)
	if err != nil {
		return KeySlot{}, err
	}
	defer clear(kek)
	nonce := make([]byte, BackupGCMNonceSize)
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return KeySlot{}, err
	}
	block, err := aes.NewCipher(kek)
	if err != nil {
		return KeySlot{}, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return KeySlot{}, err
	}
	aad := buildAsymmetricSlotAAD(keyID, slotKind, slotID, epoch, SlotSchemeX25519, fp, ephPubBytes)
	ct := gcm.Seal(nil, nonce, backupKey, aad)
	env := AsymmetricWrapEnvelope{
		Format:        SlotWrapFormatV1,
		Version:       SlotWrapVersion1,
		SlotKind:      slotKind,
		SlotID:        slotID,
		KeyID:         keyID,
		Epoch:         epoch,
		Scheme:        SlotSchemeX25519,
		RecipientFP:   fp,
		EphPubB64:     base64.StdEncoding.EncodeToString(ephPubBytes),
		NonceB64:      base64.StdEncoding.EncodeToString(nonce),
		CiphertextB64: base64.StdEncoding.EncodeToString(ct),
	}
	raw, err := json.Marshal(env)
	if err != nil {
		return KeySlot{}, err
	}
	return KeySlot{
		Kind:     slotKind,
		ID:       slotID,
		Epoch:    epoch,
		Label:    label,
		Wrapping: raw,
	}, nil
}

func unwrapSlotX25519(manifest *BackupKeyManifest, slot KeySlot, env AsymmetricWrapEnvelope, recipientPriv *ecdh.PrivateKey) ([]byte, error) {
	if recipientPriv == nil || recipientPriv.Curve() != ecdh.X25519() {
		return nil, ErrInvalidExternalKey
	}
	if env.EncKeyB64 != "" {
		return nil, ErrInvalidKeySlot
	}
	recipientFP, err := publicKeyFingerprintAndDER(recipientPriv.PublicKey())
	if err != nil {
		return nil, err
	}
	if subtle.ConstantTimeCompare([]byte(recipientFP), []byte(env.RecipientFP)) != 1 {
		return nil, ErrBackupDecryptFailed
	}
	ephPubBytes, err := base64.StdEncoding.Strict().DecodeString(env.EphPubB64)
	if err != nil || len(ephPubBytes) != 32 {
		return nil, ErrInvalidKeySlot
	}
	ephPub, err := ecdh.X25519().NewPublicKey(ephPubBytes)
	if err != nil {
		return nil, ErrInvalidKeySlot
	}
	nonce, err := base64.StdEncoding.Strict().DecodeString(env.NonceB64)
	if err != nil || len(nonce) != BackupGCMNonceSize {
		return nil, ErrInvalidKeySlot
	}
	ct, err := base64.StdEncoding.Strict().DecodeString(env.CiphertextB64)
	if err != nil || len(ct) != BackupKeySize+BackupGCMTagSize {
		return nil, ErrInvalidKeySlot
	}
	shared, err := recipientPriv.ECDH(ephPub)
	if err != nil {
		return nil, ErrBackupDecryptFailed
	}
	defer clear(shared)
	kek, err := deriveX25519SlotKEK(shared, ephPubBytes, recipientPriv.PublicKey().Bytes(), slot.Kind, slot.ID, slot.Epoch)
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
	aad := buildAsymmetricSlotAAD(manifest.KeyID, slot.Kind, slot.ID, slot.Epoch, env.Scheme, env.RecipientFP, ephPubBytes)
	backupKey, err := gcm.Open(nil, nonce, ct, aad)
	if err != nil || len(backupKey) != BackupKeySize {
		clear(backupKey)
		return nil, ErrBackupDecryptFailed
	}
	gotID, err := DeriveKeyID(backupKey)
	if err != nil || subtle.ConstantTimeCompare([]byte(gotID), []byte(manifest.KeyID)) != 1 {
		clear(backupKey)
		return nil, ErrBackupDecryptFailed
	}
	return backupKey, nil
}

func wrapSlotRSAOAEP(backupKey []byte, slotKind, slotID string, epoch uint64, label string, recipientPub *rsa.PublicKey) (KeySlot, error) {
	if recipientPub == nil || recipientPub.N == nil || recipientPub.N.BitLen() < MinRSASlotKeyBits {
		return KeySlot{}, ErrInvalidExternalKey
	}
	keyID, err := DeriveKeyID(backupKey)
	if err != nil {
		return KeySlot{}, err
	}
	fp, err := publicKeyFingerprintAndDER(recipientPub)
	if err != nil {
		return KeySlot{}, err
	}
	kek := make([]byte, BackupKeySize)
	if _, err := io.ReadFull(rand.Reader, kek); err != nil {
		return KeySlot{}, err
	}
	defer clear(kek)
	encKey, err := rsa.EncryptOAEP(sha256.New(), rand.Reader, recipientPub, kek, buildRSAOAEPLabel(slotKind, slotID, epoch))
	if err != nil {
		return KeySlot{}, err
	}
	nonce := make([]byte, BackupGCMNonceSize)
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return KeySlot{}, err
	}
	block, err := aes.NewCipher(kek)
	if err != nil {
		return KeySlot{}, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return KeySlot{}, err
	}
	aad := buildAsymmetricSlotAAD(keyID, slotKind, slotID, epoch, SlotSchemeRSAOAEP, fp, encKey)
	ct := gcm.Seal(nil, nonce, backupKey, aad)
	env := AsymmetricWrapEnvelope{
		Format:        SlotWrapFormatV1,
		Version:       SlotWrapVersion1,
		SlotKind:      slotKind,
		SlotID:        slotID,
		KeyID:         keyID,
		Epoch:         epoch,
		Scheme:        SlotSchemeRSAOAEP,
		RecipientFP:   fp,
		EncKeyB64:     base64.StdEncoding.EncodeToString(encKey),
		NonceB64:      base64.StdEncoding.EncodeToString(nonce),
		CiphertextB64: base64.StdEncoding.EncodeToString(ct),
	}
	raw, err := json.Marshal(env)
	if err != nil {
		return KeySlot{}, err
	}
	return KeySlot{
		Kind:     slotKind,
		ID:       slotID,
		Epoch:    epoch,
		Label:    label,
		Wrapping: raw,
	}, nil
}

func unwrapSlotRSAOAEP(manifest *BackupKeyManifest, slot KeySlot, env AsymmetricWrapEnvelope, recipientPriv *rsa.PrivateKey) ([]byte, error) {
	if recipientPriv == nil || recipientPriv.N == nil || recipientPriv.N.BitLen() < MinRSASlotKeyBits {
		return nil, ErrInvalidExternalKey
	}
	if env.EphPubB64 != "" {
		return nil, ErrInvalidKeySlot
	}
	recipientFP, err := publicKeyFingerprintAndDER(&recipientPriv.PublicKey)
	if err != nil {
		return nil, err
	}
	if subtle.ConstantTimeCompare([]byte(recipientFP), []byte(env.RecipientFP)) != 1 {
		return nil, ErrBackupDecryptFailed
	}
	encKey, err := base64.StdEncoding.Strict().DecodeString(env.EncKeyB64)
	if err != nil || len(encKey) == 0 {
		return nil, ErrInvalidKeySlot
	}
	nonce, err := base64.StdEncoding.Strict().DecodeString(env.NonceB64)
	if err != nil || len(nonce) != BackupGCMNonceSize {
		return nil, ErrInvalidKeySlot
	}
	ct, err := base64.StdEncoding.Strict().DecodeString(env.CiphertextB64)
	if err != nil || len(ct) != BackupKeySize+BackupGCMTagSize {
		return nil, ErrInvalidKeySlot
	}
	kek, err := rsa.DecryptOAEP(sha256.New(), rand.Reader, recipientPriv, encKey, buildRSAOAEPLabel(slot.Kind, slot.ID, slot.Epoch))
	if err != nil || len(kek) != BackupKeySize {
		clear(kek)
		return nil, ErrBackupDecryptFailed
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
	aad := buildAsymmetricSlotAAD(manifest.KeyID, slot.Kind, slot.ID, slot.Epoch, env.Scheme, env.RecipientFP, encKey)
	backupKey, err := gcm.Open(nil, nonce, ct, aad)
	if err != nil || len(backupKey) != BackupKeySize {
		clear(backupKey)
		return nil, ErrBackupDecryptFailed
	}
	gotID, err := DeriveKeyID(backupKey)
	if err != nil || subtle.ConstantTimeCompare([]byte(gotID), []byte(manifest.KeyID)) != 1 {
		clear(backupKey)
		return nil, ErrBackupDecryptFailed
	}
	return backupKey, nil
}

// NewDeviceSlot wraps backupKey for one own computer's X25519 public key.
func NewDeviceSlot(backupKey []byte, deviceID, label string, devicePub *ecdh.PublicKey) (KeySlot, error) {
	if err := requireBackupCryptoEnabled(); err != nil {
		return KeySlot{}, err
	}
	if deviceID == "" {
		var err error
		deviceID, err = generateSlotID("dev")
		if err != nil {
			return KeySlot{}, err
		}
	}
	if err := validateSlotID(deviceID); err != nil {
		return KeySlot{}, err
	}
	return wrapSlotX25519(backupKey, SlotKindDevice, deviceID, 1, label, devicePub)
}

// ParseExternalPublicKeyPEM parses exactly one X.509 PEM certificate (CERTIFICATE) or
// PKIX SPKI PEM public key (PUBLIC KEY) carrying RSA (>=2048-bit) or X25519.
// Private key PEM blocks and trailing PEM blocks are rejected fail-closed.
func ParseExternalPublicKeyPEM(pemData []byte) (any, error) {
	if len(pemData) == 0 || len(pemData) > maxPEMInputBytes {
		return nil, ErrInvalidExternalKey
	}
	block, rest := pem.Decode(pemData)
	if block == nil || len(bytes.TrimSpace(rest)) != 0 {
		return nil, ErrInvalidExternalKey
	}
	var pub any
	switch block.Type {
	case "CERTIFICATE":
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, ErrInvalidExternalKey
		}
		pub = cert.PublicKey
	case "PUBLIC KEY":
		var err error
		pub, err = x509.ParsePKIXPublicKey(block.Bytes)
		if err != nil {
			return nil, ErrInvalidExternalKey
		}
	default:
		return nil, ErrInvalidExternalKey
	}
	switch k := pub.(type) {
	case *rsa.PublicKey:
		if k.N == nil || k.N.BitLen() < MinRSASlotKeyBits {
			return nil, ErrInvalidExternalKey
		}
		return k, nil
	case *ecdh.PublicKey:
		if k.Curve() != ecdh.X25519() {
			return nil, ErrInvalidExternalKey
		}
		return k, nil
	default:
		return nil, ErrInvalidExternalKey
	}
}

// NewExternalKeySlot wraps backupKey for a user/enterprise X.509 PEM certificate or PKIX SPKI
// public key (RSA >=2048-bit or X25519). The private half never touches this computer/server.
func NewExternalKeySlot(backupKey []byte, slotID, label string, certOrPubPEM []byte) (KeySlot, error) {
	if err := requireBackupCryptoEnabled(); err != nil {
		return KeySlot{}, err
	}
	if slotID == "" {
		var err error
		slotID, err = generateSlotID("ext")
		if err != nil {
			return KeySlot{}, err
		}
	}
	if err := validateSlotID(slotID); err != nil {
		return KeySlot{}, err
	}
	pub, err := ParseExternalPublicKeyPEM(certOrPubPEM)
	if err != nil {
		return KeySlot{}, err
	}
	switch k := pub.(type) {
	case *rsa.PublicKey:
		return wrapSlotRSAOAEP(backupKey, SlotKindExternalKey, slotID, 1, label, k)
	case *ecdh.PublicKey:
		return wrapSlotX25519(backupKey, SlotKindExternalKey, slotID, 1, label, k)
	default:
		return KeySlot{}, ErrInvalidExternalKey
	}
}

func unlockAsymmetricSlot(manifest *BackupKeyManifest, expectedKind, slotID, expectedKeyID string, priv any) ([]byte, error) {
	if err := requireBackupCryptoEnabled(); err != nil {
		return nil, err
	}
	if !isValidKeyIDHex(expectedKeyID) {
		return nil, ErrInvalidBackupKey
	}
	if err := validateManifest(manifest); err != nil {
		return nil, err
	}
	if subtle.ConstantTimeCompare([]byte(manifest.KeyID), []byte(expectedKeyID)) != 1 {
		return nil, ErrBackupDecryptFailed
	}
	var lastErr error
	matchedAny := false
	for _, slot := range manifest.Slots {
		if !isKnownSlotKind(slot.Kind) || slot.Kind != expectedKind {
			continue
		}
		if slotID != "" && slot.ID != slotID {
			continue
		}
		matchedAny = true
		var env AsymmetricWrapEnvelope
		if err := decodeStrictJSON(slot.Wrapping, &env); err != nil {
			lastErr = ErrInvalidKeySlot
			continue
		}
		if env.Format != SlotWrapFormatV1 ||
			env.Version != SlotWrapVersion1 ||
			env.SlotKind != slot.Kind ||
			env.SlotID != slot.ID ||
			env.KeyID != manifest.KeyID ||
			env.Epoch != slot.Epoch {
			lastErr = ErrBackupDecryptFailed
			continue
		}
		var (
			key []byte
			err error
		)
		switch env.Scheme {
		case SlotSchemeX25519:
			xPriv, ok := priv.(*ecdh.PrivateKey)
			if !ok {
				lastErr = ErrInvalidExternalKey
				continue
			}
			key, err = unwrapSlotX25519(manifest, slot, env, xPriv)
		case SlotSchemeRSAOAEP:
			if expectedKind != SlotKindExternalKey {
				lastErr = ErrInvalidKeySlot
				continue
			}
			rPriv, ok := priv.(*rsa.PrivateKey)
			if !ok {
				lastErr = ErrInvalidExternalKey
				continue
			}
			key, err = unwrapSlotRSAOAEP(manifest, slot, env, rPriv)
		default:
			lastErr = ErrInvalidKeySlot
			continue
		}
		if err == nil {
			gotID, idErr := DeriveKeyID(key)
			if idErr != nil || subtle.ConstantTimeCompare([]byte(gotID), []byte(expectedKeyID)) != 1 {
				clear(key)
				return nil, ErrBackupDecryptFailed
			}
			return key, nil
		}
		lastErr = err
	}
	if matchedAny && lastErr != nil {
		return nil, lastErr
	}
	return nil, ErrNoMatchingKeySlot
}

// UnlockWithDeviceKey unwraps backupKey from a device slot using that computer's X25519 private key.
// expectedKeyID is required and must come from the person's other device or their own note,
// never from the server. Empty or mismatched expectedKeyID fails closed before returning backupKey.
// Unknown slot kinds in manifest are skipped cleanly without error.
func UnlockWithDeviceKey(manifest *BackupKeyManifest, slotID, expectedKeyID string, devicePriv *ecdh.PrivateKey) ([]byte, error) {
	if devicePriv == nil || devicePriv.Curve() != ecdh.X25519() {
		return nil, ErrInvalidExternalKey
	}
	return unlockAsymmetricSlot(manifest, SlotKindDevice, slotID, expectedKeyID, devicePriv)
}

// UnlockWithExternalKey unwraps backupKey from an external_key slot using the caller's RSA
// (>=2048-bit) or X25519 private key.
// expectedKeyID is required and must come from the person's other device or their own note,
// never from the server. Empty or mismatched expectedKeyID fails closed before returning backupKey.
// Unknown slot kinds in manifest are skipped cleanly.
func UnlockWithExternalKey(manifest *BackupKeyManifest, slotID, expectedKeyID string, externalPriv any) ([]byte, error) {
	switch k := externalPriv.(type) {
	case *rsa.PrivateKey:
		if k == nil || k.N == nil || k.N.BitLen() < MinRSASlotKeyBits {
			return nil, ErrInvalidExternalKey
		}
	case *ecdh.PrivateKey:
		if k == nil || k.Curve() != ecdh.X25519() {
			return nil, ErrInvalidExternalKey
		}
	default:
		return nil, ErrInvalidExternalKey
	}
	return unlockAsymmetricSlot(manifest, SlotKindExternalKey, slotID, expectedKeyID, externalPriv)
}

// SaveKeyManifestFile atomically writes manifest as JSON with mode 0600 (refusing symlinks).
func SaveKeyManifestFile(path string, manifest *BackupKeyManifest) error {
	if err := requireBackupCryptoEnabled(); err != nil {
		return err
	}
	if err := validateManifest(manifest); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	return writePrivateCryptoFile(path, raw)
}

// LoadKeyManifestFile reads a BackupKeyManifest from path (0600, no symlink/hardlink).
// Unknown slot kinds and their arbitrary wrapping JSON payloads are preserved verbatim.
func LoadKeyManifestFile(path string) (*BackupKeyManifest, error) {
	if err := requireBackupCryptoEnabled(); err != nil {
		return nil, err
	}
	raw, err := readPrivateCryptoFile(path, maxManifestFileSize)
	if err != nil {
		return nil, err
	}
	var m BackupKeyManifest
	if err := decodeStrictJSON(raw, &m); err != nil {
		return nil, ErrInvalidKeyManifest
	}
	if err := validateManifest(&m); err != nil {
		return nil, err
	}
	// Normalize empty labels cleanly while never touching unknown slot wrapping bytes.
	for i := range m.Slots {
		m.Slots[i].Label = strings.TrimSpace(m.Slots[i].Label)
	}
	return &m, nil
}
