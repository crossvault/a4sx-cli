package mesh

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"math"
	"regexp"
	"strings"
	"time"
)

// a4sx-protocol mesh registry v0.12.15 §4.3a: the registration challenge (cli/ipc_proxy.py, #3164). A challenge-form
// registration proof (`c1.new.<challenge>.<sig>`, signed under its own label) carries a value the registry issued
// just before instead of this host's time, so registration doesn't depend on this host's clock (#3138).

// regChallengeRe is MESH_REG_CHALLENGE_RE: 43-128 base64url characters, no padding.
var regChallengeRe = regexp.MustCompile(RegChallengePattern)

// RegChallengeInput is mesh_reg_challenge_input: the bytes a challenge-form registration proof signs (§4.3a), its own
// label (never §4.3's `a4sx-mesh-pop/1`), the method, the path and query as sent, the challenge as the registry sent
// it, and the lowercase hex SHA-256 of the body without `proof`.
func RegChallengeInput(method, pathAndQuery, challenge string, body []byte) []byte {
	sum := sha256.Sum256(body)
	return []byte(RegLabel + "\n" + strings.ToUpper(method) + "\n" + pathAndQuery + "\n" + challenge + "\n" +
		hex.EncodeToString(sum[:]))
}

// RegChallengeProof is mesh_reg_challenge_proof: `c1.new.<challenge>.<sig>` (§4.3a), signed by the NEW instance key.
// The challenge is opaque: it is checked only against the grammar the proof needs, never parsed, and no time is read
// from it. A challenge outside the grammar is never signed (bad_answer).
func (id *Identity) RegChallengeProof(pathAndQuery, challenge string, body []byte) (string, error) {
	if !regChallengeRe.MatchString(challenge) {
		return "", &RegError{Code: "bad_answer", Msg: RegChallengeBadText}
	}
	sig := id.Sign(RegChallengeInput("POST", pathAndQuery, challenge, body))
	return "c1.new." + challenge + "." + B64U(sig), nil
}

// CertNotBefore is mesh_cert_not_before: the notBefore of a DER X.509 certificate (UTC), ok false when it can't be
// read.
func CertNotBefore(der []byte) (time.Time, bool) {
	c, err := x509.ParseCertificate(der)
	if err != nil {
		return time.Time{}, false
	}
	return c.NotBefore.UTC(), true
}

// regChallengeRouteAbsent is MESH_REG_CHALLENGE_ABSENT: the challenge route's answers that mean "this registry doesn't
// serve challenges (to this key)": the platform's unknown-path 404 (any code but mesh_not_found), 405, 403
// scope_denied (§4.3a "Support and transition").
func regChallengeRouteAbsent(status int, code string) bool {
	return (status == 404 && code != "mesh_not_found") || status == 405 || (status == 403 && code == "scope_denied")
}

// regChallengeReasonRe bounds the details.reason of a challenge_invalid the event carries.
var regChallengeReasonRe = regexp.MustCompile(`^[a-z_]{1,32}$`)

// registrationChallenge is MeshMode._registration_challenge: a fresh challenge for the next registration (§4.3a), or
// "" (register in the timestamp form). The route takes the registration's credential; the answers regChallengeAbsent
// names mean this registry doesn't serve challenges (to this key), which holds for the rest of this process. Every
// other refusal is the registration's own and is returned as one. Nothing is read from the challenge, `expires_in`
// included: it is fetched right before each registration and used once. *fetches counts the call's challenges
// (register caps them at RegChallengesPerCall).
func (m *Mode) registrationChallenge(fetches *int) (string, error) {
	if m.regChallengeAbsent {
		return "", nil
	}
	*fetches++
	res := m.regCall(authKey, RequestOpts{
		Method: "POST",
		Path:   "/meshes/" + m.MeshID + "/registration-challenge",
		Body:   map[string]any{},
		Bearer: m.Cfg.Key,
	})
	if res.Status < 200 || res.Status >= 300 {
		e := regErrFrom(res)
		if regChallengeRouteAbsent(res.Status, e.Code) {
			m.regChallengeAbsent = true
			m.Host.Event("mesh_reg_challenge_absent", "status", res.Status, "code", e.Code)
			return "", nil
		}
		return "", e
	}
	ch, _ := res.JSON["challenge"].(string)
	if !regChallengeRe.MatchString(ch) {
		return "", &RegError{Code: "bad_answer", Msg: RegChallengeBadText}
	}
	return ch, nil
}

// registerOnce is MeshMode._register_once: one registration, with a fresh challenge and the challenge form, or the
// timestamp form where the registry serves no challenges. A refusal is a *RegError with RegForm set.
func (m *Mode) registerOnce(path string, fetches *int) (RequestResult, error) {
	challenge, err := m.registrationChallenge(fetches)
	if err != nil {
		return RequestResult{}, err
	}
	opts := RequestOpts{Method: "POST", Path: path, Bearer: m.Cfg.Key}
	var res RequestResult
	form := "ts"
	if challenge != "" {
		form = "c1"
		body, err := m.regBody(path, challenge, 0)
		if err != nil {
			return RequestResult{}, err
		}
		opts.Body = body
		res, err = m.regCallProof(authKey, opts, nil)
		if err != nil {
			return RequestResult{}, err
		}
	} else {
		res, err = m.regCallProof(authKey, opts, func(off int64) (map[string]any, error) {
			return m.regBody(path, "", off)
		})
		if err != nil {
			return RequestResult{}, err
		}
	}
	if res.Status < 200 || res.Status >= 300 {
		e := regErrFrom(res)
		e.RegForm = form
		return res, e
	}
	return res, nil
}

// noteCertAhead is MeshMode._note_cert_ahead: on a 400 bad_pop_key, where the answer's Date shows the certificate's
// notBefore (made at this host's clock) ahead of the registry's clock by more than the proof's form allows (§2.5,
// §4.3a: + 3600 s with a challenge, + 120 s with a timestamp), the event says so for the diagnose; nothing else
// changes.
func (m *Mode) noteCertAhead(e *RegError) {
	nb, ok := CertNotBefore(m.Ident.CertBytes)
	if e.ServerDate.IsZero() || !ok {
		return
	}
	allow := int64(CertAheadTSS)
	if e.RegForm == "c1" {
		allow = CertAheadC1S
	}
	ahead := nb.Sub(e.ServerDate).Seconds()
	if ahead > float64(allow) {
		var form any
		if e.RegForm != "" {
			form = e.RegForm
		}
		m.Host.Event("mesh_reg_cert_ahead", "ahead_s", int64(math.RoundToEven(ahead)), "allowed_s", allow,
			"form", form)
	}
}
