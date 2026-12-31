package sessionbackup

import (
	"bytes"
	"compress/gzip"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func enableBackupCryptoForTest(t *testing.T) {
	t.Helper()
	t.Setenv(BackupCryptoEnvVar, "1")
}

func makeSelfSignedRSACertPEM(t *testing.T, bits int) (*rsa.PrivateKey, []byte) {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		t.Fatalf("rsa.GenerateKey(%d): %v", bits, err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "test-backup-cert"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageKeyEncipherment,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("x509.CreateCertificate: %v", err)
	}
	return priv, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func makeX25519SPKIPEM(t *testing.T) (*ecdh.PrivateKey, []byte) {
	t.Helper()
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ecdh.X25519.GenerateKey: %v", err)
	}
	der, err := x509.MarshalPKIXPublicKey(priv.PublicKey())
	if err != nil {
		t.Fatalf("x509.MarshalPKIXPublicKey: %v", err)
	}
	return priv, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
}

func TestBackupCryptoWarningCopyExactMatch(t *testing.T) {
	const want = "We can't open your backups. If you lose all your computers and this key, nobody can."
	if BackupRecoveryKeyWarning != want {
		t.Fatalf("BackupRecoveryKeyWarning mismatch:\ngot:  %q\nwant: %q", BackupRecoveryKeyWarning, want)
	}
}

func TestBackupCryptoSwitchOffLeavesEverythingUntouched(t *testing.T) {
	for _, val := range []string{"", "0", "false", "no", "off", "maybe"} {
		t.Setenv(BackupCryptoEnvVar, val)
		if IsBackupCryptoEnabled() {
			t.Fatalf("expected switch OFF for %q", val)
		}
	}

	t.Setenv(BackupCryptoEnvVar, "")
	dir := filepath.Join(t.TempDir(), "nested-must-not-exist")
	keyPath := filepath.Join(dir, "backup.key")
	wrapPath := filepath.Join(dir, "wrapped.json")
	statePath := filepath.Join(dir, "state.json")
	manifestPath := filepath.Join(dir, "manifest.json")
	store := &PrivateFileKeyStore{Path: keyPath}
	dummyKey := bytes.Repeat([]byte{0x42}, BackupKeySize)
	const dummyRK = "2345-6789-ABCD-EFGH-JKMN-PQRS-TUVW-XYZ2"

	if _, err := GenerateBackupKey(); !errors.Is(err, ErrBackupCryptoDisabled) {
		t.Fatalf("GenerateBackupKey err = %v", err)
	}
	if _, err := GenerateRecoveryKey(); !errors.Is(err, ErrBackupCryptoDisabled) {
		t.Fatalf("GenerateRecoveryKey err = %v", err)
	}
	if _, err := NewSetupSession(store); !errors.Is(err, ErrBackupCryptoDisabled) {
		t.Fatalf("NewSetupSession err = %v", err)
	}
	if err := store.CreateExclusive(dummyKey); !errors.Is(err, ErrBackupCryptoDisabled) {
		t.Fatalf("store.CreateExclusive err = %v", err)
	}
	if err := store.Replace(dummyKey); !errors.Is(err, ErrBackupCryptoDisabled) {
		t.Fatalf("store.Replace err = %v", err)
	}
	if _, err := store.Load(); !errors.Is(err, ErrBackupCryptoDisabled) {
		t.Fatalf("store.Load err = %v", err)
	}
	if err := store.Delete(); !errors.Is(err, ErrBackupCryptoDisabled) {
		t.Fatalf("store.Delete err = %v", err)
	}
	if _, err := WrapBackupKey(dummyKey, dummyRK, 1); !errors.Is(err, ErrBackupCryptoDisabled) {
		t.Fatalf("WrapBackupKey err = %v", err)
	}
	if _, err := UnwrapBackupKey(dummyRK, &WrappedKeyEnvelope{}); !errors.Is(err, ErrBackupCryptoDisabled) {
		t.Fatalf("UnwrapBackupKey err = %v", err)
	}
	if err := ConfirmBackupSetup(&SetupState{}, dummyKey, "2345", "6789"); !errors.Is(err, ErrBackupCryptoDisabled) {
		t.Fatalf("ConfirmBackupSetup err = %v", err)
	}
	if _, err := RotateRecoveryKey(store, &WrappedKeyEnvelope{}, &SetupState{}); !errors.Is(err, ErrBackupCryptoDisabled) {
		t.Fatalf("RotateRecoveryKey err = %v", err)
	}
	if _, err := RotateRecoveryKeySlot(store, &BackupKeyManifest{}, &SetupState{}); !errors.Is(err, ErrBackupCryptoDisabled) {
		t.Fatalf("RotateRecoveryKeySlot err = %v", err)
	}
	if _, err := NewBackupKeyManifest(dummyKey); !errors.Is(err, ErrBackupCryptoDisabled) {
		t.Fatalf("NewBackupKeyManifest err = %v", err)
	}
	if _, err := NewDeviceSlot(dummyKey, "slot_dev_1", "laptop", nil); !errors.Is(err, ErrBackupCryptoDisabled) {
		t.Fatalf("NewDeviceSlot err = %v", err)
	}
	if _, err := NewExternalKeySlot(dummyKey, "slot_ext_1", "cert", nil); !errors.Is(err, ErrBackupCryptoDisabled) {
		t.Fatalf("NewExternalKeySlot err = %v", err)
	}
	if _, _, err := UnlockWithRecoveryKey(&BackupKeyManifest{}, dummyRK); !errors.Is(err, ErrBackupCryptoDisabled) {
		t.Fatalf("UnlockWithRecoveryKey err = %v", err)
	}
	if _, err := EncryptBackupPayload(dummyKey, "snap_1", []byte("hi")); !errors.Is(err, ErrBackupCryptoDisabled) {
		t.Fatalf("EncryptBackupPayload err = %v", err)
	}
	if _, err := DecryptBackupPayload(dummyKey, "snap_1", []byte("hi")); !errors.Is(err, ErrBackupCryptoDisabled) {
		t.Fatalf("DecryptBackupPayload err = %v", err)
	}
	if err := SaveWrappedKeyFile(wrapPath, &WrappedKeyEnvelope{}); !errors.Is(err, ErrBackupCryptoDisabled) {
		t.Fatalf("SaveWrappedKeyFile err = %v", err)
	}
	if _, err := LoadWrappedKeyFile(wrapPath); !errors.Is(err, ErrBackupCryptoDisabled) {
		t.Fatalf("LoadWrappedKeyFile err = %v", err)
	}
	if err := SaveSetupStateFile(statePath, &SetupState{}); !errors.Is(err, ErrBackupCryptoDisabled) {
		t.Fatalf("SaveSetupStateFile err = %v", err)
	}
	if _, err := LoadSetupStateFile(statePath); !errors.Is(err, ErrBackupCryptoDisabled) {
		t.Fatalf("LoadSetupStateFile err = %v", err)
	}
	if err := SaveKeyManifestFile(manifestPath, &BackupKeyManifest{}); !errors.Is(err, ErrBackupCryptoDisabled) {
		t.Fatalf("SaveKeyManifestFile err = %v", err)
	}
	if _, err := LoadKeyManifestFile(manifestPath); !errors.Is(err, ErrBackupCryptoDisabled) {
		t.Fatalf("LoadKeyManifestFile err = %v", err)
	}
	if (&SetupState{Format: SetupStateFormatV1, Confirmed: true, WrapEpoch: 1, KeyID: strings.Repeat("a", 32)}).IsReadyForUpload() {
		t.Fatal("IsReadyForUpload must be false when switch is OFF")
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatalf("expected %s not to be created when switch is OFF, stat err = %v", dir, err)
	}
}

func TestRecoveryKeyFormatAndAlphabet(t *testing.T) {
	enableBackupCryptoForTest(t)

	seen := make(map[string]bool, 64)
	for i := 0; i < 64; i++ {
		rk, err := GenerateRecoveryKey()
		if err != nil {
			t.Fatalf("GenerateRecoveryKey[%d]: %v", i, err)
		}
		if seen[rk] {
			t.Fatalf("duplicate Recovery Key generated: %s", rk)
		}
		seen[rk] = true
		parts := strings.Split(rk, "-")
		if len(parts) != RecoveryKeyGroupCount {
			t.Fatalf("got %d groups in %q, want %d", len(parts), rk, RecoveryKeyGroupCount)
		}
		for g, part := range parts {
			if len(part) != RecoveryKeyGroupLen {
				t.Fatalf("group %d len = %d in %q, want %d", g, len(part), rk, RecoveryKeyGroupLen)
			}
			for _, bad := range "0O1IL" {
				if strings.ContainsRune(part, bad) {
					t.Fatalf("Recovery Key %q contains ambiguous character %q", rk, bad)
				}
			}
		}
		norm, err := NormalizeRecoveryKey(rk)
		if err != nil || len(norm) != RecoveryKeyRawLen {
			t.Fatalf("NormalizeRecoveryKey(%q) = %q, %v", rk, norm, err)
		}
		spaced := "  " + strings.ToLower(strings.ReplaceAll(rk, "-", "  - ")) + "\n"
		normSpaced, err := NormalizeRecoveryKey(spaced)
		if err != nil || normSpaced != norm {
			t.Fatalf("case/space-insensitive normalization failed: got %q (%v), want %q", normSpaced, err, norm)
		}
	}

	for _, bad := range []string{
		"",
		"SHORT",
		"0345-6789-ABCD-EFGH-JKMN-PQRS-TUVW-XYZ2", // 0
		"O345-6789-ABCD-EFGH-JKMN-PQRS-TUVW-XYZ2", // O
		"1345-6789-ABCD-EFGH-JKMN-PQRS-TUVW-XYZ2", // 1
		"I345-6789-ABCD-EFGH-JKMN-PQRS-TUVW-XYZ2", // I
		"L345-6789-ABCD-EFGH-JKMN-PQRS-TUVW-XYZ2", // L
		"2345-6789-ABCD-EFGH-JKMN-PQRS-TUVW-XYZ",  // too short
		"2345-6789-ABCD-EFGH-JKMN-PQRS-TUVW-XYZ22",
		"2345-6789-ABCD-EFGH-JKMN-PQRS-TUVW-XYÄ2", // non-ASCII
	} {
		if _, err := NormalizeRecoveryKey(bad); !errors.Is(err, ErrInvalidRecoveryKey) {
			t.Fatalf("NormalizeRecoveryKey(%q) err = %v, want ErrInvalidRecoveryKey", bad, err)
		}
	}
}

func TestBackupCryptoFullRoundTrip(t *testing.T) {
	enableBackupCryptoForTest(t)

	dir := t.TempDir()
	keyPath := filepath.Join(dir, "keys", "backup.key")
	wrapPath := filepath.Join(dir, "keys", "wrapped.json")
	manifestPath := filepath.Join(dir, "keys", "manifest.json")
	statePath := filepath.Join(dir, "keys", "state.json")
	store := &PrivateFileKeyStore{Path: keyPath}

	session, err := NewSetupSession(store)
	if err != nil {
		t.Fatalf("NewSetupSession: %v", err)
	}
	if session.WarningCopy != BackupRecoveryKeyWarning ||
		session.Wrapped.WarningCopy != BackupRecoveryKeyWarning ||
		session.Manifest.WarningCopy != BackupRecoveryKeyWarning {
		t.Fatal("WarningCopy mismatch across session/wrapped/manifest")
	}
	if session.State.Confirmed || session.State.IsReadyForUpload() {
		t.Fatal("setup must NOT be confirmed or upload-ready before two-group confirmation")
	}
	if session.State.ConfirmGroups[0] == session.State.ConfirmGroups[1] {
		t.Fatalf("confirmation groups must be distinct: %v", session.State.ConfirmGroups)
	}
	savedRecoveryKey := session.RecoveryKey

	groups, err := SplitRecoveryKeyGroups(savedRecoveryKey)
	if err != nil {
		t.Fatalf("SplitRecoveryKeyGroups: %v", err)
	}
	backupKey, err := store.Load()
	if err != nil {
		t.Fatalf("store.Load: %v", err)
	}
	gA := " " + strings.ToLower(groups[session.State.ConfirmGroups[0]][:2]) + "-" + strings.ToLower(groups[session.State.ConfirmGroups[0]][2:]) + " "
	gB := strings.ToLower(groups[session.State.ConfirmGroups[1]]) + " "
	if err := session.Confirm(backupKey, gA, gB); err != nil {
		t.Fatalf("session.Confirm: %v", err)
	}
	if session.RecoveryKey != "" {
		t.Fatal("RecoveryKey must be cleared after confirmation")
	}
	if session.State.ConfirmMACs[0] != "" || session.State.ConfirmMACs[1] != "" {
		t.Fatal("ConfirmMACs must be cleared after confirmation")
	}
	if !session.State.IsReadyForUpload() {
		t.Fatal("expected IsReadyForUpload == true after confirmation")
	}

	if err := SaveWrappedKeyFile(wrapPath, session.Wrapped); err != nil {
		t.Fatalf("SaveWrappedKeyFile: %v", err)
	}
	if err := SaveKeyManifestFile(manifestPath, session.Manifest); err != nil {
		t.Fatalf("SaveKeyManifestFile: %v", err)
	}
	if err := SaveSetupStateFile(statePath, session.State); err != nil {
		t.Fatalf("SaveSetupStateFile: %v", err)
	}

	plaintext := bytes.Repeat([]byte("{\"role\":\"user\",\"content\":\"SECRET_CHAT_SENTINEL_7f9a2c\"}\n"), 200)
	blob, err := EncryptBackupPayload(backupKey, "snap_0123456789abcdef01234567", plaintext)
	if err != nil {
		t.Fatalf("EncryptBackupPayload: %v", err)
	}
	if len(blob) >= len(plaintext)/4 {
		t.Fatalf("expected gzip+AES-GCM blob well smaller than plaintext: %d vs %d", len(blob), len(plaintext))
	}

	// Simulate clean computer: no local key file, only manifest + user's Recovery Key.
	cleanManifest, err := LoadKeyManifestFile(manifestPath)
	if err != nil {
		t.Fatalf("LoadKeyManifestFile: %v", err)
	}
	unlocked, matchedSlot, err := UnlockWithRecoveryKey(cleanManifest, strings.ToLower(strings.ReplaceAll(savedRecoveryKey, "-", " ")))
	if err != nil {
		t.Fatalf("UnlockWithRecoveryKey on clean state: %v", err)
	}
	if matchedSlot.Kind != SlotKindRecoveryKey || !bytes.Equal(unlocked, backupKey) {
		t.Fatal("unlocked backupKey or matched slot mismatch")
	}
	gotPlain, err := DecryptBackupPayload(unlocked, "snap_0123456789abcdef01234567", blob)
	if err != nil {
		t.Fatalf("DecryptBackupPayload: %v", err)
	}
	if !bytes.Equal(gotPlain, plaintext) {
		t.Fatal("round-trip decrypted plaintext mismatch")
	}
	loadedState, err := LoadSetupStateFile(statePath)
	if err != nil || !loadedState.IsReadyForUpload() {
		t.Fatalf("LoadSetupStateFile: %+v, err=%v", loadedState, err)
	}
}

func TestBackupCryptoSlotsDeviceExternalAndUnknownSkip(t *testing.T) {
	enableBackupCryptoForTest(t)

	store := &PrivateFileKeyStore{Path: filepath.Join(t.TempDir(), "backup.key")}
	session, err := NewSetupSession(store)
	if err != nil {
		t.Fatalf("NewSetupSession: %v", err)
	}
	backupKey, err := store.Load()
	if err != nil {
		t.Fatalf("store.Load: %v", err)
	}
	recoveryKey := session.RecoveryKey
	manifest := session.Manifest.Clone()

	// Encrypt a backup BEFORE adding or removing any slots.
	prePlain := []byte("backup created before slot additions and removals")
	preBlob, err := EncryptBackupPayload(backupKey, "snap_slot_invariance", prePlain)
	if err != nil {
		t.Fatalf("EncryptBackupPayload: %v", err)
	}

	// Add device slot (computer 1, X25519).
	dev1Priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	devSlot, err := NewDeviceSlot(backupKey, "slot_dev_laptop", "laptop", dev1Priv.PublicKey())
	if err != nil {
		t.Fatalf("NewDeviceSlot: %v", err)
	}
	if err := manifest.AddOrReplaceSlot(devSlot); err != nil {
		t.Fatalf("AddOrReplaceSlot(device): %v", err)
	}

	// Add external_key slot from a self-signed X.509 PEM RSA-2048 certificate.
	rsaPriv, rsaCertPEM := makeSelfSignedRSACertPEM(t, 2048)
	rsaSlot, err := NewExternalKeySlot(backupKey, "slot_ext_corp_rsa", "corp-cert", rsaCertPEM)
	if err != nil {
		t.Fatalf("NewExternalKeySlot(RSA cert): %v", err)
	}
	if err := manifest.AddOrReplaceSlot(rsaSlot); err != nil {
		t.Fatalf("AddOrReplaceSlot(rsa): %v", err)
	}

	// Add external_key slot from an X25519 PKIX SPKI PEM public key.
	extXPriv, extXPEM := makeX25519SPKIPEM(t)
	extXSlot, err := NewExternalKeySlot(backupKey, "slot_ext_x25519", "offline-x25519", extXPEM)
	if err != nil {
		t.Fatalf("NewExternalKeySlot(X25519): %v", err)
	}
	if err := manifest.AddOrReplaceSlot(extXSlot); err != nil {
		t.Fatalf("AddOrReplaceSlot(x25519): %v", err)
	}

	// Inject unknown future slot kinds (including reserved "passkey") with arbitrary nested JSON.
	passkeyRaw := json.RawMessage(`{"rp_id":"example.test","prf":{"salt":"abc"},"future":[1,2,3]}`)
	futureRaw := json.RawMessage(`{"hsm_vendor":"future","nested":{"ok":true}}`)
	if err := manifest.AddOrReplaceSlot(KeySlot{Kind: ReservedSlotKindPasskey, ID: "slot_pk_future", Epoch: 1, Wrapping: passkeyRaw}); err != nil {
		t.Fatalf("AddOrReplaceSlot(passkey): %v", err)
	}
	if err := manifest.AddOrReplaceSlot(KeySlot{Kind: "quantum_vault_v9", ID: "slot_qv9_1", Epoch: 1, Wrapping: futureRaw}); err != nil {
		t.Fatalf("AddOrReplaceSlot(quantum_vault_v9): %v", err)
	}

	// Round-trip manifest through disk; unknown slots must load cleanly and stay verbatim.
	mPath := filepath.Join(t.TempDir(), "manifest.json")
	if err := SaveKeyManifestFile(mPath, manifest); err != nil {
		t.Fatalf("SaveKeyManifestFile: %v", err)
	}
	loaded, err := LoadKeyManifestFile(mPath)
	if err != nil {
		t.Fatalf("LoadKeyManifestFile with unknown slot kinds: %v", err)
	}
	if gotUnknown := len(loaded.UnknownSlots()); gotUnknown != 2 {
		t.Fatalf("UnknownSlots len = %d, want 2", gotUnknown)
	}
	if gotKnown := len(loaded.KnownSlots()); gotKnown != 4 {
		t.Fatalf("KnownSlots len = %d, want 4", gotKnown)
	}

	// All 4 known slots unlock the EXACT same backupKey when expectedKeyID matches.
	kFromRK, _, err := UnlockWithRecoveryKey(loaded, recoveryKey)
	if err != nil || !bytes.Equal(kFromRK, backupKey) {
		t.Fatalf("UnlockWithRecoveryKey: err=%v match=%v", err, bytes.Equal(kFromRK, backupKey))
	}
	kFromDev, err := UnlockWithDeviceKey(loaded, "slot_dev_laptop", loaded.KeyID, dev1Priv)
	if err != nil || !bytes.Equal(kFromDev, backupKey) {
		t.Fatalf("UnlockWithDeviceKey: err=%v match=%v", err, bytes.Equal(kFromDev, backupKey))
	}
	kFromRSA, err := UnlockWithExternalKey(loaded, "slot_ext_corp_rsa", loaded.KeyID, rsaPriv)
	if err != nil || !bytes.Equal(kFromRSA, backupKey) {
		t.Fatalf("UnlockWithExternalKey(RSA): err=%v match=%v", err, bytes.Equal(kFromRSA, backupKey))
	}
	kFromExtX, err := UnlockWithExternalKey(loaded, "slot_ext_x25519", loaded.KeyID, extXPriv)
	if err != nil || !bytes.Equal(kFromExtX, backupKey) {
		t.Fatalf("UnlockWithExternalKey(X25519): err=%v match=%v", err, bytes.Equal(kFromExtX, backupKey))
	}

	// Required expectedKeyID checks: empty and server-substituted key_id must fail closed.
	wrongKeyID := strings.Repeat("f", BackupKeyIDSize*2)
	if wrongKeyID == loaded.KeyID {
		wrongKeyID = strings.Repeat("e", BackupKeyIDSize*2)
	}
	if _, err := UnlockWithDeviceKey(loaded, "slot_dev_laptop", "", dev1Priv); !errors.Is(err, ErrInvalidBackupKey) {
		t.Fatalf("device empty expectedKeyID err = %v, want ErrInvalidBackupKey", err)
	}
	if _, err := UnlockWithDeviceKey(loaded, "slot_dev_laptop", wrongKeyID, dev1Priv); !errors.Is(err, ErrBackupDecryptFailed) {
		t.Fatalf("device mismatched expectedKeyID err = %v, want ErrBackupDecryptFailed", err)
	}
	if _, err := UnlockWithExternalKey(loaded, "slot_ext_corp_rsa", "", rsaPriv); !errors.Is(err, ErrInvalidBackupKey) {
		t.Fatalf("external RSA empty expectedKeyID err = %v, want ErrInvalidBackupKey", err)
	}
	if _, err := UnlockWithExternalKey(loaded, "slot_ext_corp_rsa", wrongKeyID, rsaPriv); !errors.Is(err, ErrBackupDecryptFailed) {
		t.Fatalf("external RSA mismatched expectedKeyID err = %v, want ErrBackupDecryptFailed", err)
	}
	if _, err := UnlockWithExternalKey(loaded, "slot_ext_x25519", "", extXPriv); !errors.Is(err, ErrInvalidBackupKey) {
		t.Fatalf("external X25519 empty expectedKeyID err = %v, want ErrInvalidBackupKey", err)
	}
	if _, err := UnlockWithExternalKey(loaded, "slot_ext_x25519", wrongKeyID, extXPriv); !errors.Is(err, ErrBackupDecryptFailed) {
		t.Fatalf("external X25519 mismatched expectedKeyID err = %v, want ErrBackupDecryptFailed", err)
	}
	// Simulate malicious server wrapping a server-chosen key to the user's real public key.
	evilKey, _ := GenerateBackupKey()
	evilDevSlot, err := NewDeviceSlot(evilKey, "slot_dev_laptop", "laptop", dev1Priv.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	evilManifest, err := NewBackupKeyManifest(evilKey, evilDevSlot)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := UnlockWithDeviceKey(evilManifest, "slot_dev_laptop", loaded.KeyID, dev1Priv); !errors.Is(err, ErrBackupDecryptFailed) {
		t.Fatalf("server-substituted device manifest unlocked: err=%v, want ErrBackupDecryptFailed", err)
	}
	evilRSASlot, err := NewExternalKeySlot(evilKey, "slot_ext_corp_rsa", "corp-cert", rsaCertPEM)
	if err != nil {
		t.Fatal(err)
	}
	evilRSAManifest, err := NewBackupKeyManifest(evilKey, evilRSASlot)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := UnlockWithExternalKey(evilRSAManifest, "slot_ext_corp_rsa", loaded.KeyID, rsaPriv); !errors.Is(err, ErrBackupDecryptFailed) {
		t.Fatalf("server-substituted RSA manifest unlocked: err=%v, want ErrBackupDecryptFailed", err)
	}

	// Wrong private keys must fail cleanly.
	wrongXPriv, _ := ecdh.X25519().GenerateKey(rand.Reader)
	if _, err := UnlockWithDeviceKey(loaded, "slot_dev_laptop", loaded.KeyID, wrongXPriv); !errors.Is(err, ErrBackupDecryptFailed) {
		t.Fatalf("wrong device key err = %v, want ErrBackupDecryptFailed", err)
	}
	wrongRSAPriv, _ := rsa.GenerateKey(rand.Reader, 2048)
	if _, err := UnlockWithExternalKey(loaded, "slot_ext_corp_rsa", loaded.KeyID, wrongRSAPriv); !errors.Is(err, ErrBackupDecryptFailed) {
		t.Fatalf("wrong RSA key err = %v, want ErrBackupDecryptFailed", err)
	}

	// Cross-slot AAD tampering: swapping slot ID or kind must fail AES-GCM auth.
	tamperedKind := loaded.Clone()
	for i := range tamperedKind.Slots {
		if tamperedKind.Slots[i].ID == "slot_dev_laptop" {
			tamperedKind.Slots[i].Kind = SlotKindExternalKey
			var env AsymmetricWrapEnvelope
			_ = json.Unmarshal(tamperedKind.Slots[i].Wrapping, &env)
			env.SlotKind = SlotKindExternalKey
			tamperedKind.Slots[i].Wrapping, _ = json.Marshal(env)
		}
	}
	if _, err := UnlockWithExternalKey(tamperedKind, "slot_dev_laptop", loaded.KeyID, dev1Priv); !errors.Is(err, ErrBackupDecryptFailed) {
		t.Fatalf("cross-kind AAD tamper err = %v, want ErrBackupDecryptFailed", err)
	}

	compactJSON := func(raw json.RawMessage) string {
		t.Helper()
		var buf bytes.Buffer
		if err := json.Compact(&buf, raw); err != nil {
			t.Fatalf("json.Compact: %v", err)
		}
		return buf.String()
	}
	if compactJSON(loaded.UnknownSlots()[0].Wrapping) != string(passkeyRaw) ||
		compactJSON(loaded.UnknownSlots()[1].Wrapping) != string(futureRaw) {
		t.Fatal("manifest disk round-trip mutated unknown slot wrapping JSON")
	}

	// Rotating recovery_key slot replaces ONLY recovery_key, leaves device, external_key, and unknown slots untouched.
	rot, err := RotateRecoveryKeySlot(store, loaded, session.State)
	if err != nil {
		t.Fatalf("RotateRecoveryKeySlot: %v", err)
	}
	if len(rot.NextManifest.UnknownSlots()) != 2 {
		t.Fatalf("rotation lost unknown slots: got %d", len(rot.NextManifest.UnknownSlots()))
	}
	if !bytes.Equal(rot.NextManifest.UnknownSlots()[0].Wrapping, loaded.UnknownSlots()[0].Wrapping) ||
		!bytes.Equal(rot.NextManifest.UnknownSlots()[1].Wrapping, loaded.UnknownSlots()[1].Wrapping) {
		t.Fatal("rotation mutated unknown slot wrapping bytes")
	}
	// A manifest containing only a stale recovery_key slot returns ErrStaleWrapEpoch.
	staleOnly := &BackupKeyManifest{
		Magic:            BackupKeyManifestMagic,
		Format:           BackupKeyManifestFormatV1,
		Version:          BackupKeyManifestVersion1,
		KeyID:            loaded.KeyID,
		MinRecoveryEpoch: 2,
		Slots:            loaded.Slots[:1],
	}
	if _, _, err := UnlockWithRecoveryKey(staleOnly, recoveryKey); !errors.Is(err, ErrStaleWrapEpoch) {
		t.Fatalf("stale-only manifest err = %v, want ErrStaleWrapEpoch", err)
	}
	// Device and external_key slots still unlock after recovery key rotation.
	if k, err := UnlockWithDeviceKey(rot.NextManifest, "slot_dev_laptop", loaded.KeyID, dev1Priv); err != nil || !bytes.Equal(k, backupKey) {
		t.Fatalf("device slot broken after recovery rotation: %v", err)
	}
	if k, err := UnlockWithExternalKey(rot.NextManifest, "slot_ext_corp_rsa", loaded.KeyID, rsaPriv); err != nil || !bytes.Equal(k, backupKey) {
		t.Fatalf("RSA external slot broken after recovery rotation: %v", err)
	}
	// Old recovery key fails against rotated manifest.
	if _, _, err := UnlockWithRecoveryKey(rot.NextManifest, recoveryKey); !errors.Is(err, ErrBackupDecryptFailed) {
		t.Fatalf("old recovery key unlocked rotated manifest: err=%v", err)
	}
	// Re-injecting the old epoch 1 recovery_key slot into epoch 2 manifest is rejected as stale.
	replayed := rot.NextManifest.Clone()
	for _, s := range loaded.Slots {
		if s.Kind == SlotKindRecoveryKey {
			replayed.Slots = append(replayed.Slots, s)
		}
	}
	if _, _, err := UnlockWithRecoveryKey(replayed, recoveryKey); !errors.Is(err, ErrBackupDecryptFailed) {
		t.Fatalf("replayed stale recovery slot succeeded: err=%v", err)
	}

	// Removing device and external slots NEVER affects backups or recovery_key unlock.
	if err := rot.NextManifest.RemoveSlot("slot_dev_laptop"); err != nil {
		t.Fatalf("RemoveSlot(device): %v", err)
	}
	if err := rot.NextManifest.RemoveSlot("slot_ext_corp_rsa"); err != nil {
		t.Fatalf("RemoveSlot(rsa): %v", err)
	}
	if err := rot.NextManifest.RemoveSlot("slot_ext_x25519"); err != nil {
		t.Fatalf("RemoveSlot(x25519): %v", err)
	}
	// Removing the last known slot (recovery_key) must be refused even though unknown slots exist.
	var lastKnownID string
	for _, s := range rot.NextManifest.KnownSlots() {
		lastKnownID = s.ID
	}
	if err := rot.NextManifest.RemoveSlot(lastKnownID); !errors.Is(err, ErrLastKeySlot) {
		t.Fatalf("RemoveSlot(last known) err = %v, want ErrLastKeySlot", err)
	}

	gotKey, _, err := UnlockWithRecoveryKey(rot.NextManifest, rot.NewRecoveryKey)
	if err != nil {
		t.Fatalf("UnlockWithRecoveryKey(new): %v", err)
	}
	gotPlain, err := DecryptBackupPayload(gotKey, "snap_slot_invariance", preBlob)
	if err != nil || !bytes.Equal(gotPlain, prePlain) {
		t.Fatalf("backup created before slot mutations failed decrypt: err=%v", err)
	}
}

func TestExternalKeyPEMValidationNegatives(t *testing.T) {
	enableBackupCryptoForTest(t)

	backupKey, err := GenerateBackupKey()
	if err != nil {
		t.Fatal(err)
	}
	// Weak RSA-1024 cert must be rejected.
	_, weakCertPEM := makeSelfSignedRSACertPEM(t, 1024)
	if _, err := NewExternalKeySlot(backupKey, "slot_ext_weak", "weak", weakCertPEM); !errors.Is(err, ErrInvalidExternalKey) {
		t.Fatalf("RSA-1024 err = %v, want ErrInvalidExternalKey", err)
	}
	// Private key PEM must be rejected.
	rsaPriv, _ := rsa.GenerateKey(rand.Reader, 2048)
	privDER, _ := x509.MarshalPKCS8PrivateKey(rsaPriv)
	privPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privDER})
	if _, err := NewExternalKeySlot(backupKey, "slot_ext_priv", "priv", privPEM); !errors.Is(err, ErrInvalidExternalKey) {
		t.Fatalf("private key PEM err = %v, want ErrInvalidExternalKey", err)
	}
	// Garbage non-PEM must be rejected.
	if _, err := NewExternalKeySlot(backupKey, "slot_ext_bad", "bad", []byte("not a pem")); !errors.Is(err, ErrInvalidExternalKey) {
		t.Fatalf("non-PEM err = %v, want ErrInvalidExternalKey", err)
	}
	// Trailing bytes after valid PEM must be rejected.
	_, goodPEM := makeX25519SPKIPEM(t)
	if _, err := NewExternalKeySlot(backupKey, "slot_ext_trail", "trail", append(goodPEM, goodPEM...)); !errors.Is(err, ErrInvalidExternalKey) {
		t.Fatalf("multi-PEM err = %v, want ErrInvalidExternalKey", err)
	}
}

func TestBackupCryptoZeroPlaintextInArtifacts(t *testing.T) {
	enableBackupCryptoForTest(t)

	const secretText = "ULTRA_SECRET_PROMPT_SENTINEL_91a8c3"
	const secretPath = "workspace/secret-project/transcript.jsonl"
	plaintext := []byte("path=" + secretPath + "\nbody=" + strings.Repeat(secretText+" ", 20))

	store := &PrivateFileKeyStore{Path: filepath.Join(t.TempDir(), "backup.key")}
	session, err := NewSetupSession(store)
	if err != nil {
		t.Fatalf("NewSetupSession: %v", err)
	}
	backupKey, err := store.Load()
	if err != nil {
		t.Fatalf("store.Load: %v", err)
	}
	blob, err := EncryptBackupPayload(backupKey, "snap_opaque_001", plaintext)
	if err != nil {
		t.Fatalf("EncryptBackupPayload: %v", err)
	}

	wrapJSON, err := json.Marshal(session.Wrapped)
	if err != nil {
		t.Fatalf("marshal wrapped: %v", err)
	}
	manifestJSON, err := json.Marshal(session.Manifest)
	if err != nil {
		t.Fatalf("marshal manifest: %v", err)
	}
	stateJSON, err := json.Marshal(session.State)
	if err != nil {
		t.Fatalf("marshal state: %v", err)
	}

	for _, needle := range [][]byte{
		[]byte(secretText),
		[]byte(secretPath),
		[]byte("transcript.jsonl"),
		backupKey,
		[]byte(hex.EncodeToString(backupKey)),
		[]byte(base64.StdEncoding.EncodeToString(backupKey)),
		[]byte(session.RecoveryKey),
	} {
		if bytes.Contains(blob, needle) {
			t.Fatalf("encrypted backup blob leaked forbidden bytes (%q)", needle)
		}
		if bytes.Contains(wrapJSON, needle) || bytes.Contains(manifestJSON, needle) {
			t.Fatalf("wrapped key/manifest leaked forbidden bytes (%q)", needle)
		}
		if bytes.Contains(stateJSON, needle) {
			t.Fatalf("setup state leaked forbidden bytes (%q)", needle)
		}
	}

	groups, err := SplitRecoveryKeyGroups(session.RecoveryKey)
	if err != nil {
		t.Fatalf("SplitRecoveryKeyGroups: %v", err)
	}
	for _, g := range groups {
		if bytes.Contains(stateJSON, []byte(g)) || bytes.Contains(wrapJSON, []byte(g)) || bytes.Contains(manifestJSON, []byte(g)) {
			t.Fatalf("artifact leaked Recovery Key group %q", g)
		}
	}
}

func TestBackupCryptoNegativeWrongRecoveryKeyAndConfirmation(t *testing.T) {
	enableBackupCryptoForTest(t)

	store := &PrivateFileKeyStore{Path: filepath.Join(t.TempDir(), "backup.key")}
	session, err := NewSetupSession(store)
	if err != nil {
		t.Fatalf("NewSetupSession: %v", err)
	}
	backupKey, err := store.Load()
	if err != nil {
		t.Fatalf("store.Load: %v", err)
	}
	otherRK, err := GenerateRecoveryKey()
	if err != nil {
		t.Fatalf("GenerateRecoveryKey: %v", err)
	}
	if _, err := UnwrapBackupKey(otherRK, session.Wrapped); !errors.Is(err, ErrBackupDecryptFailed) {
		t.Fatalf("wrong recovery key err = %v, want ErrBackupDecryptFailed", err)
	}

	groups, err := SplitRecoveryKeyGroups(session.RecoveryKey)
	if err != nil {
		t.Fatalf("SplitRecoveryKeyGroups: %v", err)
	}
	gA := groups[session.State.ConfirmGroups[0]]
	gB := groups[session.State.ConfirmGroups[1]]
	wrongGroup := "ZZZZ"
	if wrongGroup == gA || wrongGroup == gB {
		wrongGroup = "YYYY"
	}

	if err := session.Confirm(backupKey, wrongGroup, gB); !errors.Is(err, ErrInvalidConfirmation) {
		t.Fatalf("wrong group A err = %v, want ErrInvalidConfirmation", err)
	}
	if err := session.Confirm(backupKey, gA, wrongGroup); !errors.Is(err, ErrInvalidConfirmation) {
		t.Fatalf("wrong group B err = %v, want ErrInvalidConfirmation", err)
	}
	if err := session.Confirm(backupKey, gB, gA); !errors.Is(err, ErrInvalidConfirmation) {
		t.Fatalf("swapped groups err = %v, want ErrInvalidConfirmation", err)
	}
	if err := session.Confirm(backupKey, "0OOO", gB); !errors.Is(err, ErrInvalidConfirmation) {
		t.Fatalf("ambiguous confirmation group err = %v, want ErrInvalidConfirmation", err)
	}
	otherKey, _ := GenerateBackupKey()
	if err := session.Confirm(otherKey, gA, gB); !errors.Is(err, ErrInvalidBackupKey) {
		t.Fatalf("wrong backupKey confirm err = %v, want ErrInvalidBackupKey", err)
	}
	dupState := *session.State
	dupState.ConfirmGroups = [2]int{2, 2}
	if err := ConfirmBackupSetup(&dupState, backupKey, groups[2], groups[2]); !errors.Is(err, ErrInvalidSetupState) {
		t.Fatalf("duplicate ConfirmGroups err = %v, want ErrInvalidSetupState", err)
	}
	if session.State.Confirmed {
		t.Fatal("failed confirmation attempts must not mark state confirmed")
	}

	if err := session.Confirm(backupKey, gA, gB); err != nil {
		t.Fatalf("valid confirm failed: %v", err)
	}
	if err := session.Confirm(backupKey, gA, gB); !errors.Is(err, ErrAlreadyConfirmed) {
		t.Fatalf("double confirm err = %v, want ErrAlreadyConfirmed", err)
	}
}

func TestBackupCryptoTamperedWrappedEnvelope(t *testing.T) {
	enableBackupCryptoForTest(t)

	backupKey, err := GenerateBackupKey()
	if err != nil {
		t.Fatalf("GenerateBackupKey: %v", err)
	}
	rk, err := GenerateRecoveryKey()
	if err != nil {
		t.Fatalf("GenerateRecoveryKey: %v", err)
	}
	env, err := WrapBackupKey(backupKey, rk, 1)
	if err != nil {
		t.Fatalf("WrapBackupKey: %v", err)
	}

	cases := []struct {
		name    string
		mutate  func(*WrappedKeyEnvelope)
		wantErr error
	}{
		{"magic", func(e *WrappedKeyEnvelope) { e.Magic = "A4SXEN01" }, ErrInvalidWrappedKey},
		{"format", func(e *WrappedKeyEnvelope) { e.Format = "a4sx.other/1" }, ErrInvalidWrappedKey},
		{"version", func(e *WrappedKeyEnvelope) { e.Version = 2 }, ErrInvalidWrappedKey},
		{"purpose", func(e *WrappedKeyEnvelope) { e.Purpose = "other-purpose" }, ErrInvalidWrappedKey},
		{"slot_kind", func(e *WrappedKeyEnvelope) { e.SlotKind = SlotKindDevice }, ErrInvalidWrappedKey},
		{"slot_id_aad_mismatch", func(e *WrappedKeyEnvelope) { e.SlotID = "slot_rk_other" }, ErrBackupDecryptFailed},
		{"kdf", func(e *WrappedKeyEnvelope) { e.KDF = "scrypt" }, ErrInvalidWrappedKey},
		{"epoch_zero", func(e *WrappedKeyEnvelope) { e.WrapEpoch = 0 }, ErrInvalidWrappedKey},
		{"epoch_aad_mismatch", func(e *WrappedKeyEnvelope) { e.WrapEpoch = 2 }, ErrBackupDecryptFailed},
		{"key_id_aad_mismatch", func(e *WrappedKeyEnvelope) { e.KeyID = strings.Repeat("0", 32) }, ErrBackupDecryptFailed},
		{"iterations_too_low", func(e *WrappedKeyEnvelope) { e.Iterations = MinRecoveryPBKDF2Iterations - 1 }, ErrInvalidWrappedKey},
		{"iterations_too_high", func(e *WrappedKeyEnvelope) { e.Iterations = MaxRecoveryPBKDF2Iterations + 1 }, ErrInvalidWrappedKey},
		{"iterations_aad_mismatch", func(e *WrappedKeyEnvelope) { e.Iterations = DefaultRecoveryPBKDF2Iterations - 1 }, ErrBackupDecryptFailed},
		{"salt_flip", func(e *WrappedKeyEnvelope) {
			b, _ := base64.StdEncoding.DecodeString(e.SaltB64)
			b[0] ^= 0x01
			e.SaltB64 = base64.StdEncoding.EncodeToString(b)
		}, ErrBackupDecryptFailed},
		{"nonce_flip", func(e *WrappedKeyEnvelope) {
			b, _ := base64.StdEncoding.DecodeString(e.NonceB64)
			b[0] ^= 0x01
			e.NonceB64 = base64.StdEncoding.EncodeToString(b)
		}, ErrBackupDecryptFailed},
		{"ciphertext_flip", func(e *WrappedKeyEnvelope) {
			b, _ := base64.StdEncoding.DecodeString(e.CiphertextB64)
			b[0] ^= 0x01
			e.CiphertextB64 = base64.StdEncoding.EncodeToString(b)
		}, ErrBackupDecryptFailed},
		{"tag_flip", func(e *WrappedKeyEnvelope) {
			b, _ := base64.StdEncoding.DecodeString(e.CiphertextB64)
			b[len(b)-1] ^= 0x80
			e.CiphertextB64 = base64.StdEncoding.EncodeToString(b)
		}, ErrBackupDecryptFailed},
		{"salt_truncated", func(e *WrappedKeyEnvelope) {
			b, _ := base64.StdEncoding.DecodeString(e.SaltB64)
			e.SaltB64 = base64.StdEncoding.EncodeToString(b[:16])
		}, ErrInvalidWrappedKey},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cp := *env
			tc.mutate(&cp)
			if _, err := UnwrapBackupKey(rk, &cp); !errors.Is(err, tc.wantErr) {
				t.Fatalf("UnwrapBackupKey(%s) err = %v, want %v", tc.name, err, tc.wantErr)
			}
		})
	}
}

func TestBackupCryptoTamperedPayloadAndZipBomb(t *testing.T) {
	enableBackupCryptoForTest(t)

	backupKey, err := GenerateBackupKey()
	if err != nil {
		t.Fatalf("GenerateBackupKey: %v", err)
	}
	otherKey, err := GenerateBackupKey()
	if err != nil {
		t.Fatalf("GenerateBackupKey(other): %v", err)
	}
	const backupID = "snap_abc123"
	plain := []byte(strings.Repeat("hello backup payload line\n", 100))
	blob, err := EncryptBackupPayload(backupKey, backupID, plain)
	if err != nil {
		t.Fatalf("EncryptBackupPayload: %v", err)
	}

	if _, err := DecryptBackupPayload(otherKey, backupID, blob); !errors.Is(err, ErrBackupDecryptFailed) {
		t.Fatalf("wrong key err = %v, want ErrBackupDecryptFailed", err)
	}
	if _, err := DecryptBackupPayload(backupKey, "snap_other", blob); !errors.Is(err, ErrBackupDecryptFailed) {
		t.Fatalf("wrong backupID err = %v, want ErrBackupDecryptFailed", err)
	}
	if _, err := EncryptBackupPayload(backupKey, "../bad", plain); !errors.Is(err, ErrInvalidBackupID) {
		t.Fatalf("unsafe backupID err = %v, want ErrInvalidBackupID", err)
	}

	magicEnd := len(BackupPayloadMagic)
	idStart := magicEnd + 4
	keyIDStart := idStart + len(backupID)
	saltStart := keyIDStart + BackupKeyIDSize
	nonceStart := saltStart + BackupPayloadSaltSize
	ctStart := nonceStart + BackupGCMNonceSize

	tamperAt := func(name string, idx int, want error) {
		t.Run(name, func(t *testing.T) {
			cp := append([]byte(nil), blob...)
			cp[idx] ^= 0x01
			if _, err := DecryptBackupPayload(backupKey, backupID, cp); !errors.Is(err, want) {
				t.Fatalf("%s err = %v, want %v", name, err, want)
			}
		})
	}
	tamperAt("magic", 0, ErrCorruptBackupPayload)
	tamperAt("version", magicEnd, ErrCorruptBackupPayload)
	tamperAt("codec", magicEnd+1, ErrCorruptBackupPayload)
	tamperAt("backup_id_aad", idStart, ErrBackupDecryptFailed)
	tamperAt("key_id", keyIDStart, ErrBackupDecryptFailed)
	tamperAt("subkey_salt", saltStart, ErrBackupDecryptFailed)
	tamperAt("nonce", nonceStart, ErrBackupDecryptFailed)
	tamperAt("ciphertext", ctStart, ErrBackupDecryptFailed)
	tamperAt("tag", len(blob)-1, ErrBackupDecryptFailed)

	if _, err := DecryptBackupPayload(backupKey, backupID, blob[:len(blob)-1]); !errors.Is(err, ErrBackupDecryptFailed) {
		t.Fatalf("truncated blob err = %v, want ErrBackupDecryptFailed", err)
	}
	if _, err := DecryptBackupPayload(backupKey, backupID, blob[:8]); !errors.Is(err, ErrCorruptBackupPayload) {
		t.Fatalf("short header err = %v, want ErrCorruptBackupPayload", err)
	}
	if _, err := DecryptBackupPayload(backupKey, backupID, append(append([]byte(nil), blob...), 0x00)); !errors.Is(err, ErrBackupDecryptFailed) {
		t.Fatalf("trailing byte err = %v, want ErrBackupDecryptFailed", err)
	}

	bomb := bytes.Repeat([]byte("A"), 64*1024)
	bombBlob, err := EncryptBackupPayload(backupKey, "snap_bomb", bomb)
	if err != nil {
		t.Fatalf("EncryptBackupPayload(bomb): %v", err)
	}
	if _, err := DecryptBackupPayloadWithLimit(backupKey, "snap_bomb", bombBlob, 1024); !errors.Is(err, ErrBackupPayloadTooLarge) {
		t.Fatalf("zip bomb err = %v, want ErrBackupPayloadTooLarge", err)
	}

	var multiGZ bytes.Buffer
	for i := 0; i < 2; i++ {
		w := gzip.NewWriter(&multiGZ)
		_, _ = w.Write([]byte("part"))
		_ = w.Close()
	}
	multiBlob := sealRawGzipForTest(t, backupKey, "snap_multi", multiGZ.Bytes())
	if _, err := DecryptBackupPayload(backupKey, "snap_multi", multiBlob); !errors.Is(err, ErrCorruptBackupPayload) {
		t.Fatalf("multistream gzip err = %v, want ErrCorruptBackupPayload", err)
	}
}

func sealRawGzipForTest(t *testing.T, backupKey []byte, backupID string, gzBytes []byte) []byte {
	t.Helper()
	keyIDBytes, err := deriveKeyIDBytes(backupKey)
	if err != nil {
		t.Fatal(err)
	}
	salt := make([]byte, BackupPayloadSaltSize)
	nonce := make([]byte, BackupGCMNonceSize)
	_, _ = io.ReadFull(rand.Reader, salt)
	_, _ = io.ReadFull(rand.Reader, nonce)
	subkey, err := derivePayloadSubkey(backupKey, salt, backupID)
	if err != nil {
		t.Fatal(err)
	}
	var out []byte
	out = append(out, BackupPayloadMagic...)
	out = append(out, BackupPayloadVersion1, BackupPayloadCodecGzip)
	var idLen [2]byte
	binary.BigEndian.PutUint16(idLen[:], uint16(len(backupID)))
	out = append(out, idLen[:]...)
	out = append(out, backupID...)
	out = append(out, keyIDBytes...)
	out = append(out, salt...)
	aad := buildPayloadAAD(out)
	out = append(out, nonce...)
	block, err := aes.NewCipher(subkey)
	if err != nil {
		t.Fatal(err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	return gcm.Seal(out, nonce, gzBytes, aad)
}

func TestBackupCryptoRotationVoidsOldRecoveryKey(t *testing.T) {
	enableBackupCryptoForTest(t)

	store := &PrivateFileKeyStore{Path: filepath.Join(t.TempDir(), "backup.key")}
	session, err := NewSetupSession(store)
	if err != nil {
		t.Fatalf("NewSetupSession: %v", err)
	}
	oldRK := session.RecoveryKey
	oldEnv := session.Wrapped
	backupKey, err := store.Load()
	if err != nil {
		t.Fatalf("store.Load: %v", err)
	}
	groups, err := SplitRecoveryKeyGroups(oldRK)
	if err != nil {
		t.Fatalf("SplitRecoveryKeyGroups: %v", err)
	}
	if err := session.Confirm(backupKey, groups[session.State.ConfirmGroups[0]], groups[session.State.ConfirmGroups[1]]); err != nil {
		t.Fatalf("session.Confirm: %v", err)
	}

	preRotationPlain := []byte("backup created before recovery key rotation")
	preRotationBlob, err := EncryptBackupPayload(backupKey, "snap_pre_rot", preRotationPlain)
	if err != nil {
		t.Fatalf("EncryptBackupPayload: %v", err)
	}

	rot, err := RotateRecoveryKey(store, oldEnv, session.State)
	if err != nil {
		t.Fatalf("RotateRecoveryKey: %v", err)
	}
	if rot.PreviousEpoch != 1 || rot.NewEpoch != 2 || rot.Wrapped.WrapEpoch != 2 {
		t.Fatalf("unexpected rotation epochs: prev=%d new=%d wrapped=%d", rot.PreviousEpoch, rot.NewEpoch, rot.Wrapped.WrapEpoch)
	}
	if rot.NewRecoveryKey == oldRK {
		t.Fatal("rotated Recovery Key must differ from old Recovery Key")
	}
	if rot.WarningCopy != BackupRecoveryKeyWarning {
		t.Fatalf("rotation WarningCopy mismatch: %q", rot.WarningCopy)
	}
	if rot.Wrapped.SaltB64 == oldEnv.SaltB64 || rot.Wrapped.NonceB64 == oldEnv.NonceB64 {
		t.Fatal("rotated envelope must use fresh salt and nonce")
	}

	if _, err := UnwrapBackupKey(oldRK, rot.Wrapped); !errors.Is(err, ErrBackupDecryptFailed) {
		t.Fatalf("old Recovery Key unlocked rotated envelope: err=%v, want ErrBackupDecryptFailed", err)
	}
	if err := ValidateWrappedEnvelopeEpoch(oldEnv, rot.NewEpoch); !errors.Is(err, ErrStaleWrapEpoch) {
		t.Fatalf("stale envelope epoch err = %v, want ErrStaleWrapEpoch", err)
	}
	if err := ValidateWrappedEnvelopeEpoch(rot.Wrapped, rot.NewEpoch); err != nil {
		t.Fatalf("current envelope epoch rejected: %v", err)
	}

	unlocked, err := UnwrapBackupKey(rot.NewRecoveryKey, rot.Wrapped)
	if err != nil {
		t.Fatalf("UnwrapBackupKey(newRK): %v", err)
	}
	if !bytes.Equal(unlocked, backupKey) {
		t.Fatal("rotated unlock returned different backupKey")
	}
	gotPre, err := DecryptBackupPayload(unlocked, "snap_pre_rot", preRotationBlob)
	if err != nil || !bytes.Equal(gotPre, preRotationPlain) {
		t.Fatalf("pre-rotation decrypt failed: err=%v", err)
	}

	newGroups, err := SplitRecoveryKeyGroups(rot.NewRecoveryKey)
	if err != nil {
		t.Fatalf("SplitRecoveryKeyGroups(new): %v", err)
	}
	if err := ConfirmBackupSetup(rot.NextState, backupKey, newGroups[rot.NextState.ConfirmGroups[0]], newGroups[rot.NextState.ConfirmGroups[1]]); err != nil {
		t.Fatalf("confirm rotated state: %v", err)
	}
	if !rot.NextState.IsReadyForUpload() {
		t.Fatal("expected rotated state upload-ready after confirmation")
	}
}

func TestBackupCryptoUniqueNoncesAndSubkeys(t *testing.T) {
	enableBackupCryptoForTest(t)

	backupKey, err := GenerateBackupKey()
	if err != nil {
		t.Fatalf("GenerateBackupKey: %v", err)
	}
	plain := []byte("identical plaintext encrypted twice")
	b1, err := EncryptBackupPayload(backupKey, "snap_same", plain)
	if err != nil {
		t.Fatalf("encrypt 1: %v", err)
	}
	b2, err := EncryptBackupPayload(backupKey, "snap_same", plain)
	if err != nil {
		t.Fatalf("encrypt 2: %v", err)
	}
	if bytes.Equal(b1, b2) {
		t.Fatal("encrypting same plaintext twice produced identical ciphertext")
	}
	saltStart := len(BackupPayloadMagic) + 4 + len("snap_same") + BackupKeyIDSize
	if bytes.Equal(b1[saltStart:saltStart+BackupPayloadSaltSize], b2[saltStart:saltStart+BackupPayloadSaltSize]) {
		t.Fatal("expected distinct per-backup HKDF salts")
	}
	nonceStart := saltStart + BackupPayloadSaltSize
	if bytes.Equal(b1[nonceStart:nonceStart+BackupGCMNonceSize], b2[nonceStart:nonceStart+BackupGCMNonceSize]) {
		t.Fatal("expected distinct per-backup 96-bit GCM nonces")
	}
}

func TestBackupCryptoFilePermissionsAndSafety(t *testing.T) {
	enableBackupCryptoForTest(t)

	dir := t.TempDir()
	keyPath := filepath.Join(dir, "private", "backup.key")
	wrapPath := filepath.Join(dir, "private", "wrapped.json")
	manifestPath := filepath.Join(dir, "private", "manifest.json")
	statePath := filepath.Join(dir, "private", "state.json")
	store := &PrivateFileKeyStore{Path: keyPath}

	session, err := NewSetupSession(store)
	if err != nil {
		t.Fatalf("NewSetupSession: %v", err)
	}
	if err := SaveWrappedKeyFile(wrapPath, session.Wrapped); err != nil {
		t.Fatalf("SaveWrappedKeyFile: %v", err)
	}
	if err := SaveKeyManifestFile(manifestPath, session.Manifest); err != nil {
		t.Fatalf("SaveKeyManifestFile: %v", err)
	}
	if err := SaveSetupStateFile(statePath, session.State); err != nil {
		t.Fatalf("SaveSetupStateFile: %v", err)
	}

	if runtime.GOOS != "windows" {
		for _, p := range []string{keyPath, wrapPath, manifestPath, statePath} {
			fi, err := os.Stat(p)
			if err != nil {
				t.Fatalf("stat %s: %v", p, err)
			}
			if perm := fi.Mode().Perm(); perm != 0o600 {
				t.Fatalf("%s mode = %04o, want 0600", p, perm)
			}
		}

		for _, badMode := range []os.FileMode{0o640, 0o604, 0o644, 0o660} {
			if err := os.Chmod(keyPath, badMode); err != nil {
				t.Fatalf("chmod %04o: %v", badMode, err)
			}
			if _, err := store.Load(); !errors.Is(err, ErrUnsafeKeyFile) {
				t.Fatalf("Load with mode %04o err = %v, want ErrUnsafeKeyFile", badMode, err)
			}
		}
		_ = os.Chmod(keyPath, 0o600)

		symPath := filepath.Join(dir, "sym.key")
		if err := os.Symlink(keyPath, symPath); err != nil {
			t.Fatalf("Symlink: %v", err)
		}
		if _, err := (&PrivateFileKeyStore{Path: symPath}).Load(); !errors.Is(err, ErrUnsafeKeyFile) {
			t.Fatalf("symlink Load err = %v, want ErrUnsafeKeyFile", err)
		}
		if err := (&PrivateFileKeyStore{Path: symPath}).CreateExclusive(bytes.Repeat([]byte{0x11}, BackupKeySize)); !errors.Is(err, ErrUnsafeKeyFile) {
			t.Fatalf("symlink CreateExclusive err = %v, want ErrUnsafeKeyFile", err)
		}
		if err := (&PrivateFileKeyStore{Path: symPath}).Replace(bytes.Repeat([]byte{0x11}, BackupKeySize)); !errors.Is(err, ErrUnsafeKeyFile) {
			t.Fatalf("symlink Replace err = %v, want ErrUnsafeKeyFile", err)
		}

		hlPath := filepath.Join(dir, "hardlink.key")
		if err := os.Link(keyPath, hlPath); err != nil {
			t.Fatalf("Link: %v", err)
		}
		if _, err := store.Load(); !errors.Is(err, ErrUnsafeKeyFile) {
			t.Fatalf("hardlink Load err = %v, want ErrUnsafeKeyFile", err)
		}
		_ = os.Remove(hlPath)
	}

	badWrapPath := filepath.Join(dir, "private", "bad-wrap.json")
	badRaw := `{"magic":"A4SXKW01","format":"a4sx.backup-key-wrap/1","extra":true}`
	if err := os.WriteFile(badWrapPath, []byte(badRaw), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadWrappedKeyFile(badWrapPath); !errors.Is(err, ErrInvalidWrappedKey) {
		t.Fatalf("unknown field LoadWrappedKeyFile err = %v, want ErrInvalidWrappedKey", err)
	}

	trailingWrapPath := filepath.Join(dir, "private", "trailing-wrap.json")
	validBytes, _ := json.Marshal(session.Wrapped)
	if err := os.WriteFile(trailingWrapPath, append(validBytes, []byte("{}")...), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadWrappedKeyFile(trailingWrapPath); !errors.Is(err, ErrInvalidWrappedKey) {
		t.Fatalf("trailing json LoadWrappedKeyFile err = %v, want ErrInvalidWrappedKey", err)
	}
}

func TestBackupCryptoSetupRefusesExistingKeyExclusive(t *testing.T) {
	enableBackupCryptoForTest(t)

	dir := t.TempDir()
	readablePath := filepath.Join(dir, "readable.key")
	store := &PrivateFileKeyStore{Path: readablePath}
	first, err := NewSetupSession(store)
	if err != nil {
		t.Fatalf("first NewSetupSession: %v", err)
	}
	origBytes, err := os.ReadFile(readablePath)
	if err != nil {
		t.Fatalf("read original key: %v", err)
	}

	// Second setup MUST refuse without overwriting or deleting the first key.
	if _, err := NewSetupSession(store); !errors.Is(err, ErrKeyAlreadyExists) {
		t.Fatalf("second NewSetupSession err = %v, want ErrKeyAlreadyExists", err)
	}
	afterBytes, err := os.ReadFile(readablePath)
	if err != nil {
		t.Fatalf("original key disappeared after refused setup: %v", err)
	}
	if !bytes.Equal(origBytes, afterBytes) {
		t.Fatal("refused NewSetupSession mutated existing readable key")
	}
	loadedKey, err := store.Load()
	if err != nil {
		t.Fatalf("store.Load after refused setup: %v", err)
	}
	gotID, _ := DeriveKeyID(loadedKey)
	if gotID != first.KeyID {
		t.Fatalf("existing KeyID changed: got %s, want %s", gotID, first.KeyID)
	}

	// Corrupt/unreadable existing file MUST also cause NewSetupSession to refuse untouched.
	corruptPath := filepath.Join(dir, "corrupt.key")
	corruptPayload := []byte("unreadable-or-corrupt-existing-key-material")
	if err := os.WriteFile(corruptPath, corruptPayload, 0o600); err != nil {
		t.Fatal(err)
	}
	corruptStore := &PrivateFileKeyStore{Path: corruptPath}
	if _, err := NewSetupSession(corruptStore); !errors.Is(err, ErrKeyAlreadyExists) {
		t.Fatalf("corrupt existing file err = %v, want ErrKeyAlreadyExists", err)
	}
	afterCorrupt, err := os.ReadFile(corruptPath)
	if err != nil || !bytes.Equal(corruptPayload, afterCorrupt) {
		t.Fatalf("refused setup modified/deleted corrupt key file: err=%v", err)
	}

	// Explicit Replace updates the key only when called intentionally.
	replacementKey, err := GenerateBackupKey()
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Replace(replacementKey); err != nil {
		t.Fatalf("explicit Replace: %v", err)
	}
	gotReplaced, err := store.Load()
	if err != nil || !bytes.Equal(gotReplaced, replacementKey) {
		t.Fatalf("Load after Replace mismatch: err=%v", err)
	}
}

func TestBackupCryptoEncryptEnforcesMaxPlaintextSize(t *testing.T) {
	enableBackupCryptoForTest(t)

	backupKey, err := GenerateBackupKey()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := EncryptBackupPayloadWithLimit(backupKey, "snap_limit", make([]byte, 1025), 1024); !errors.Is(err, ErrBackupPayloadTooLarge) {
		t.Fatalf("EncryptBackupPayloadWithLimit(limit+1) err = %v, want ErrBackupPayloadTooLarge", err)
	}
	if _, err := EncryptBackupPayload(backupKey, "snap_256m", make([]byte, DefaultMaxBackupPlaintextBytes+1)); !errors.Is(err, ErrBackupPayloadTooLarge) {
		t.Fatalf("EncryptBackupPayload(256MiB+1) err = %v, want ErrBackupPayloadTooLarge", err)
	}
}
