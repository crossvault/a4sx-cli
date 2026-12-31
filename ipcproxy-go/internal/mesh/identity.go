package mesh

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/fsx"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
)

// Identity is the per-mesh Ed25519 instance key, its self-signed §2.5 pop_cert, and registered instance_id.
// Uses pure Go stdlib crypto (no openssl subprocess) while writing the exact on-disk files (key.pem, cert.pem,
// cert.der, instance.json) that cli/ipc_proxy.py reads and writes so cells can switch implementations freely.
type Identity struct {
	Dir        string
	KeyPath    string
	CertPEM    string
	CertDER    string
	InsPath    string
	Priv       ed25519.PrivateKey
	CertBytes  []byte
	SPKI       []byte
	S256       string
	Aid        string
	InstanceID string
}

// LoadOrCreateIdentity loads an existing §2.5 instance identity from keyDir or generates a new one atomically.
func LoadOrCreateIdentity(keyDir string) (*Identity, error) {
	id := &Identity{
		Dir:     keyDir,
		KeyPath: filepath.Join(keyDir, "key.pem"),
		CertPEM: filepath.Join(keyDir, "cert.pem"),
		CertDER: filepath.Join(keyDir, "cert.der"),
		InsPath: filepath.Join(keyDir, "instance.json"),
	}
	if !(fileExists(id.KeyPath) && fileExists(id.CertPEM) && fileExists(id.CertDER)) {
		if err := id.create(); err != nil {
			return nil, err
		}
	}
	if err := id.load(); err != nil {
		return nil, err
	}
	return id, nil
}

func fileExists(p string) bool {
	_, err := os.Lstat(p)
	return err == nil
}

func (id *Identity) create() error {
	if err := pf.MkdirAllPrivate(id.Dir); err != nil {
		return err
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	serialBytes := make([]byte, 16)
	if _, err := rand.Read(serialBytes); err != nil {
		return err
	}
	serialBytes[0] = (serialBytes[0] & 0x7F) | 0x40 // positive, 127-bit random serial (§2.5)
	serial := new(big.Int).SetBytes(serialBytes)

	now := time.Now().UTC().Add(-5 * time.Minute)
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "a4sx-mesh"},
		NotBefore:             now,
		NotAfter:              now.Add(7305 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  false,
	}
	certDER, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
	if err != nil {
		return err
	}
	keyPKCS8, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return err
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyPKCS8})
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER})

	pid := strconv.Itoa(os.Getpid())
	tmpKey := filepath.Join(id.Dir, ".key."+pid+".tmp")
	tmpDer := filepath.Join(id.Dir, ".der."+pid+".tmp")
	tmpPem := filepath.Join(id.Dir, ".pem."+pid+".tmp")
	defer func() {
		_ = os.Remove(tmpKey)
		_ = os.Remove(tmpDer)
		_ = os.Remove(tmpPem)
	}()

	old := pf.Umask(0o077)
	defer pf.Umask(old)

	if err := writePrivateBytes(tmpDer, certDER); err != nil {
		return err
	}
	if err := writePrivateBytes(tmpPem, certPEM); err != nil {
		return err
	}
	if err := writePrivateBytes(tmpKey, keyPEM); err != nil {
		return err
	}
	if err := pf.ReplacePrivateState(tmpDer, id.CertDER); err != nil {
		return err
	}
	if err := pf.ReplacePrivateState(tmpPem, id.CertPEM); err != nil {
		return err
	}
	if err := pf.ReplacePrivateState(tmpKey, id.KeyPath); err != nil {
		return err
	}
	return nil
}

func writePrivateBytes(path string, data []byte) error {
	f, err := fsx.OpenPrivate(path, false)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// selfUid is pf.Uid (a var so the tests can stand in a foreign owner or pf's Windows error on any OS).
var selfUid = pf.Uid

// readOwnedPrivate is cli/ipc_proxy.py MeshIdentity's file check, done on one handle: the file is opened without
// following a link (pf.OpenNoFollow) and without waiting on a FIFO (O_NONBLOCK), then THAT handle's fstat must show
// a regular file owned by this user (pf.FileUid vs pf.Uid) with no group or other bits (S_ISREG +
// pf_owned_private with mask 0o077), and the bytes are read from the same handle, so nothing can be swapped in
// between the check and the read. It refuses whenever pf cannot identify this user (failing closed), never guesses.
func readOwnedPrivate(p string) ([]byte, error) {
	keyNotPrivate := KeyFileNotPrivateText
	if runtime.GOOS == "windows" {
		keyNotPrivate = KeyFileNotPrivateWindowsText
	}
	refuse := fmt.Errorf(keyNotPrivate, p)
	me, err := selfUid()
	if err != nil {
		return nil, refuse
	}
	f, err := pf.OpenNoFollow(p, os.O_RDONLY|oNonblock, 0)
	if err != nil {
		return nil, refuse
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() || !pf.OwnedPrivateFile(f, fi, me, 0o077) {
		return nil, refuse
	}
	return io.ReadAll(f)
}

func (id *Identity) load() error {
	data := map[string][]byte{}
	for _, p := range []string{id.KeyPath, id.CertPEM, id.CertDER} { // Python's order
		b, err := readOwnedPrivate(p)
		if err != nil {
			return err
		}
		data[p] = b
	}
	certDER := data[id.CertDER]
	cert, err := x509.ParseCertificate(certDER)
	if err != nil {
		return err
	}
	if _, err := Ed25519RawFromSPKI(cert.RawSubjectPublicKeyInfo); err != nil {
		return errors.New(CertNotEd25519Text)
	}
	blk, _ := pem.Decode(data[id.KeyPath])
	if blk == nil {
		return errors.New("bad key.pem")
	}
	kAny, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
	if err != nil {
		return err
	}
	priv, ok := kAny.(ed25519.PrivateKey)
	if !ok {
		return errors.New(KeyNotEd25519Text)
	}
	if !bytes.Equal(priv.Public().(ed25519.PublicKey), cert.RawSubjectPublicKeyInfo[12:]) {
		return errors.New(KeyCertMismatchText)
	}
	aid, err := AidFromSPKI(cert.RawSubjectPublicKeyInfo)
	if err != nil {
		return err
	}
	id.Priv = priv
	id.CertBytes = certDER
	id.SPKI = cert.RawSubjectPublicKeyInfo
	id.S256 = SpkiS256(cert.RawSubjectPublicKeyInfo)
	id.Aid = aid

	if b, err := readInstanceJSONNoFollow(id.InsPath); err == nil {
		var doc struct {
			InstanceID string `json:"instance_id"`
			SpkiS256   string `json:"spki_s256"`
		}
		if json.Unmarshal(b, &doc) == nil && ObjRe.MatchString(doc.InstanceID) && doc.SpkiS256 == id.S256 {
			id.InstanceID = doc.InstanceID
		}
	}
	return nil
}

const maxInstanceFileBytes = 16 * 1024

func readInstanceJSONNoFollow(p string) ([]byte, error) {
	f, err := pf.OpenNoFollow(p, os.O_RDONLY|oNonblock, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() {
		return nil, errors.New("instance.json is not a regular file")
	}
	b, err := io.ReadAll(io.LimitReader(f, maxInstanceFileBytes+1))
	if err != nil || len(b) > maxInstanceFileBytes {
		return nil, errors.New("instance.json too large")
	}
	return b, nil
}

// Sign returns the 64-byte raw Ed25519 signature over msg.
func (id *Identity) Sign(msg []byte) []byte {
	return ed25519.Sign(id.Priv, msg)
}

// TLSCertificate returns an in-memory tls.Certificate ready for TLS 1.3 mesh links.
func (id *Identity) TLSCertificate() tls.Certificate {
	return tls.Certificate{
		Certificate: [][]byte{id.CertBytes},
		PrivateKey:  id.Priv,
	}
}

// SaveInstance atomically persists instance.json matching cli/ipc_proxy.py MeshIdentity.save_instance.
func (id *Identity) SaveInstance(instanceID string) error {
	id.InstanceID = instanceID
	b, err := json.Marshal(map[string]string{
		"instance_id": instanceID,
		"spki_s256":   id.S256,
	})
	if err != nil {
		return err
	}
	tmp := id.InsPath + "." + strconv.Itoa(os.Getpid()) + ".tmp"
	return fsx.WritePrivateReplace(tmp, id.InsPath, string(b))
}

// PoPHeader builds `v1.<instance_id>.<ts>.<nonce>.<b64u(sig)>` (§4.3) for A4sx-Mesh-PoP using current time.
func (id *Identity) PoPHeader(instanceID, method, pathAndQuery string, body []byte) (string, error) {
	return id.PoPHeaderAt(instanceID, method, pathAndQuery, body, time.Now().Unix())
}

// PoPHeaderAt builds `v1.<instance_id>.<ts>.<nonce>.<b64u(sig)>` (§4.3) at an explicit Unix timestamp.
func (id *Identity) PoPHeaderAt(instanceID, method, pathAndQuery string, body []byte, ts int64) (string, error) {
	nonceBytes := make([]byte, 16)
	if _, err := rand.Read(nonceBytes); err != nil {
		return "", err
	}
	nonce := B64U(nonceBytes)
	sig := id.Sign(PopInput(method, pathAndQuery, ts, nonce, body))
	return fmt.Sprintf("v1.%s.%d.%s.%s", instanceID, ts, nonce, B64U(sig)), nil
}
