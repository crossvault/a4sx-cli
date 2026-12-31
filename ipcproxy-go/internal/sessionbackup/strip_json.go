package sessionbackup

import (
	"bytes"
	"encoding/json"
	"regexp"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/redact"
)

// secretKeyRE matches a JSON object key whose value is a secret (the names of kvSecretRE, plus header names).
var secretKeyRE = regexp.MustCompile(`(?i)(?:private_key|secret_key|signing_key|cell_key|ed25519_key|ssh_key|api_key|api_token|access_token|refresh_token|id_token|auth_token|bearer_token|session_token|sign_in_token|signin_token|sign_in_blob|signin_blob|client_secret|oauth_token|cookie|invite_code|join_code|pairing_code|invite_token|invite_secret|password|passwd|mesh_join_key|master_key|authorization|x-api-key|x-auth-token)$`)

// stripJSONValue hides secrets in one valid JSON value. Each string is decoded, cleaned by StripSecrets and
// written back only when it changed, so the result is always valid JSON and everything else keeps its bytes.
func stripJSONValue(b []byte) []byte {
	mark := []byte(`"` + redact.Mark + `"`)
	var out []byte // nil until something changes
	done := 0      // b[:done] is in out
	replace := func(from, to int, with []byte) {
		out = append(append(out, b[done:from]...), with...)
		done = to
	}
	secretNext := false // the value that follows belongs to a secret key
	secretList := 0     // > 0: depth inside a list that belongs to a secret key
	for i := 0; i < len(b); {
		switch c := b[i]; c {
		case ' ', '\t', '\r', '\n', ':':
			i++
		case '"':
			end := i + 1
			for b[end] != '"' {
				if b[end] == '\\' {
					end++
				}
				end++
			}
			end++
			next := end
			for next < len(b) && (b[next] == ' ' || b[next] == '\t' || b[next] == '\r' || b[next] == '\n') {
				next++
			}
			isKey := next < len(b) && b[next] == ':'
			var s string
			if bytes.IndexByte(b[i:end], '\\') < 0 {
				s = string(b[i+1 : end-1])
			} else if json.Unmarshal(b[i:end], &s) != nil {
				s = ""
				replace(i, end, mark) // can't be read: never keep it on doubt
			}
			switch {
			case s == "":
			case !isKey && (secretNext || secretList > 0):
				replace(i, end, mark)
			default:
				if clean := StripSecrets(s); clean != s {
					replace(i, end, jsonString(clean))
				}
			}
			secretNext = isKey && secretKeyRE.MatchString(s)
			i = end
		case '[', '{':
			if secretList > 0 || (secretNext && c == '[') {
				secretList++
			}
			secretNext = false
			i++
		case ']', '}':
			if secretList > 0 {
				secretList--
			}
			i++
		case ',':
			secretNext = false
			i++
		default: // a number, true, false or null
			end := i
			for end < len(b) && !bytes.ContainsRune([]byte(",]} \t\r\n"), rune(b[end])) {
				end++
			}
			if (secretNext || secretList > 0) && c != 't' && c != 'f' && c != 'n' {
				replace(i, end, mark)
			}
			secretNext = false
			i = end
		}
	}
	if out == nil {
		return b
	}
	return append(out, b[done:]...)
}

func jsonString(s string) []byte {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(s) // a string always encodes
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n"))
}

func looksJSON(b []byte) bool {
	t := bytes.TrimLeft(b, " \t\r\n")
	return len(t) > 0 && (t[0] == '{' || t[0] == '[') && json.Valid(t)
}

// StripSecretsBytes applies StripSecrets to a file's content. JSON and JSON Lines stay valid.
func StripSecretsBytes(b []byte) []byte {
	if len(b) == 0 {
		return b
	}
	if looksJSON(b) {
		return stripJSONValue(b)
	}
	if t := bytes.TrimLeft(b, " \t\r\n"); len(t) == 0 || (t[0] != '{' && t[0] != '[') || bytes.IndexByte(t, '\n') < 0 {
		return []byte(StripSecrets(string(b)))
	}
	// JSON Lines, perhaps with other lines between: those are cleaned together, a key can span lines.
	out := make([]byte, 0, len(b))
	other := 0
	for pos := 0; pos < len(b); {
		end := len(b)
		if n := bytes.IndexByte(b[pos:], '\n'); n >= 0 {
			end = pos + n + 1
		}
		if looksJSON(b[pos:end]) {
			out = append(out, StripSecrets(string(b[other:pos]))...)
			out = append(out, stripJSONValue(b[pos:end])...)
			other = end
		}
		pos = end
	}
	return append(out, StripSecrets(string(b[other:]))...)
}
