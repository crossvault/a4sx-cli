#!/usr/bin/env python3
"""Sign a CLI release manifest: the release workflow's SIGN step.

STANDALONE AND STDLIB-ONLY BY DESIGN. This file is the only code that runs while the release key is present. It
imports nothing from this repository and never reads, imports or executes cli/amdx.py or any other repo code; the
workflow pins it by sha256 and runs it with `python3 -I -S`, in a job that checks out
this one file and gets the manifest as data from an earlier, keyless job. Its RS256 code is its own: the CLI's
verifier (mesh_rs256_ok) is not shared.
Changing this file means changing the sha256 pinned in the workflow, which a test keeps in step.

    A4SX_RELEASE_SIGN=1 A4SX_RELEASE_KEY="<PEM from the protected environment>" \\
        python3 -I -S tools/cli_release_sign.py MANIFEST --release-tag v0.59.111 --pubkey PUBKEY.json

Or with the key in Azure Key Vault, which never hands it out (--azure-key; nothing else about the output changes):

    A4SX_RELEASE_SIGN=1 A4SX_AZURE_TENANT=<id> A4SX_AZURE_CLIENT=<id> \\
        python3 -I -S tools/cli_release_sign.py MANIFEST --release-tag v1.0.3 --pubkey PUBKEY.json \\
            --azure-key https://<vault>.vault.azure.net/keys/<name>/<version>

Only the SHA-256 of the signing input is sent. The answer must name exactly that key version, and the signature must
verify against --pubkey before anything is written. The login comes from the environment: in GitHub Actions the job's
identity token (ACTIONS_ID_TOKEN_REQUEST_URL / _TOKEN, present only with `id-token: write`) is exchanged for a Key
Vault login here, in memory; by hand, A4SX_AZURE_TOKEN holds a login made elsewhere. No login is printed or written.

It writes MANIFEST.sig (base64url, no padding, one line). With --kind binaries it signs the binary route's separate
binaries file (a4sx-cli-binaries.json; docs/cli-release-manifest.md) instead, under its own prefix
BINARIES_SIG_DOMAIN; with --kind desktop it signs the companion desktop release manifest (desktop.json; §43.3b) under
its own prefix DESKTOP_SIG_DOMAIN, so no kind of signature ever verifies as another. It refuses:
  - outside an explicit release context: A4SX_RELEASE_SIGN=1, and --release-tag v<version> (a4sx-cli's tags are plain
    v0.60.0);
  - a manifest that isn't canonical, or has the wrong shape, or names an alg other than RS256;
  - a --pubkey (data, from the keyless build job) whose key_id isn't the manifest's, or whose n/e aren't the key's;
  - a key from anywhere but A4SX_RELEASE_KEY, --key-file or --azure-key, or from more than one of them;
  - a key file that isn't a regular file of the running user with mode 0600 or stricter (checked with fstat on the
    opened file);
  - a signature its own verify step doesn't accept (nothing is written then).
It never prints or logs the key or anything derived from it: every message is a fixed text, and no exception text or
traceback from key handling reaches the output.
"""
import sys

if __name__ == "__main__" and not sys.flags.isolated:   # else a file in tools/ could hide one of Python's modules
    raise SystemExit("cli_release_sign: start it with -I: python3 -I -S tools/cli_release_sign.py")

import base64
import hashlib
import hmac
import http.client
import json
import os
import re
import ssl
import stat
import time
import urllib.parse

CONTEXT_ENV = "A4SX_RELEASE_SIGN"
KEY_ENV = "A4SX_RELEASE_KEY"
SIG_DOMAIN = b"a4sx-cli-release/v1\n"          # must equal RELEASE_SIG_DOMAIN in cli/amdx.py (a test checks it)
BINARIES_SIG_DOMAIN = b"a4sx-cli-binaries/v1\n"   # must equal BINARIES_SIG_DOMAIN in cli/amdx.py (a test checks it)
DESKTOP_SIG_DOMAIN = b"a4sx-desktop-release/v1\n"   # §43.3b distinct domain prefix for desktop.json
BINARIES_FIELDS = {"alg", "key_id", "version", "issued_at", "release_manifest_sha256", "binaries"}
DESKTOP_FIELDS = {"alg", "artifacts", "issued_at", "key_id", "release_manifest_sha256", "schema_version", "version"}
DESKTOP_FIELDS_V2 = DESKTOP_FIELDS | {"app_version"}
_BINARY_KEY = re.compile(r"(linux|macos|windows)-(x64|arm64)")   # = cli/amdx.py BIN_KEY_RE
_DESKTOP_KEY = re.compile(r"[a-z0-9]+(-[a-z0-9]+){1,5}")         # §43.3b general desktop artifact key grammar
_DESKTOP_FILENAME = re.compile(r"[A-Za-z0-9._-]+")               # §43.3b same-origin filename segment
MAX_DESKTOP_ARTIFACT = 512 * 1024 * 1024                         # §43.3b 512 MiB max desktop artifact size
MAX_DESKTOP_ENTRIES = 8                                          # §43.3b 1..8 desktop artifact entries
MAX_APP_VERSION = 128                                            # §43.3b bounded SemVer 2.0.0 app_version
_APP_SEMVER = re.compile(
    r"(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)"
    r"(?:-(?:0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*)"
    r"(?:\.(?:0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*))*)?"
    r"(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?"
)
ALG = "RS256"
MAX_MANIFEST = 64 * 1024
FIELDS = {"version", "files", "ipc_proxy_sha", "issued_at", "key_id", "alg", "next_keys", "runtime"}
FILES = {"amdx.py", "ipc_proxy.py"}
_SEMVER = re.compile(r"(0|[1-9][0-9]{0,5})\.(0|[1-9][0-9]{0,5})\.(0|[1-9][0-9]{0,5})")
_SHA = re.compile(r"[0-9a-f]{64}")
_ISSUED = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z")
_KEY_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")
_RUNTIME_VERSION = re.compile(r"[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\+[0-9]{8}")   # = cli/amdx.py RUNTIME_VERSION_RE
_RUNTIME_ARCH = re.compile(r"macos-(?:arm64|x86_64)")                             # = cli/amdx.py RUNTIME_ARCH_RE
_SHA256_DIGESTINFO = bytes.fromhex("3031300d060960864801650304020105000420")   # RFC 8017 §9.2 note 1
_RSA_OID = bytes.fromhex("2a864886f70d010101")

# --azure-key: the key stays in Azure Key Vault (REST: POST <key id>/sign with {"alg", "value": the digest})
AZURE_TOKEN_ENV = "A4SX_AZURE_TOKEN"           # a Key Vault login made elsewhere (signing by hand)
AZURE_TENANT_ENV, AZURE_CLIENT_ENV = "A4SX_AZURE_TENANT", "A4SX_AZURE_CLIENT"   # ids, not secrets
GH_URL_ENV, GH_TOKEN_ENV = "ACTIONS_ID_TOKEN_REQUEST_URL", "ACTIONS_ID_TOKEN_REQUEST_TOKEN"
AZURE_API = "2025-07-01"
AZURE_LOGIN_HOST = "login.microsoftonline.com"
AZURE_TIMEOUT_S = 20                           # for each connect or read, and for reading one whole body
MAX_ANSWER = 64 * 1024
_AZURE_KEY = re.compile(r"https://([a-z][a-z0-9-]{1,22}[a-z0-9]\.vault\.azure\.net)(/keys/[A-Za-z0-9-]{1,127}/[0-9a-f]{32})")
_GH_URL = re.compile(r"https://([a-z0-9-]+(?:\.[a-z0-9-]+)*\.actions\.githubusercontent\.com)(/[!-~]*\?[!-~]+)")
_GUID = re.compile(r"[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}")
_TOKEN = re.compile(r"[A-Za-z0-9._~+/=-]{1,16384}")


class Refused(SystemExit):
    def __init__(self, msg):
        super().__init__("cli_release_sign: refused: " + msg)


# ---- manifest (data only) -------------------------------------------------------------------------------

def canonical(m):
    return json.dumps(m, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")


def parse_manifest(raw):
    """The manifest dict when `raw` is exactly its canonical form and every field has its shape, else None."""
    if not raw or len(raw) > MAX_MANIFEST:
        return None
    try:
        m = json.loads(raw.decode("ascii"))
    except (UnicodeDecodeError, ValueError):
        return None
    if not isinstance(m, dict) or canonical(m) != raw or not set(m) <= FIELDS:
        return None
    f = m.get("files")
    ok = (isinstance(m.get("version"), str) and _SEMVER.fullmatch(m["version"])
          and isinstance(f, dict) and set(f) == FILES
          and all(isinstance(v, str) and _SHA.fullmatch(v) for v in f.values())
          and isinstance(m.get("ipc_proxy_sha"), str) and m["ipc_proxy_sha"] == f["ipc_proxy.py"]
          and isinstance(m.get("issued_at"), str) and _ISSUED.fullmatch(m["issued_at"])
          and isinstance(m.get("key_id"), str) and _KEY_ID.fullmatch(m["key_id"])
          and m.get("alg") == ALG
          and isinstance(m.get("next_keys", []), list)
          and ("runtime" not in m or _runtime_ok(m["runtime"])))
    return m if ok else None


def _runtime_ok(rt):
    """The optional `runtime` field (CLI 0.59.190): the macOS runtime's version and a sha256 per arch."""
    return (isinstance(rt, dict) and isinstance(rt.get("version"), str) and bool(_RUNTIME_VERSION.fullmatch(
        rt["version"])) and len(rt) >= 2 and all(k == "version" or (_RUNTIME_ARCH.fullmatch(k) and isinstance(
            v, str) and _SHA.fullmatch(v)) for k, v in rt.items()))


def parse_binaries(raw):
    """The binaries file (--kind binaries) when `raw` is exactly its canonical form and every field has its shape, else
    None: alg, key_id, version, issued_at, release_manifest_sha256, and binaries (1..12 of `<os>-<arch>` ->
    {"sha256", "size", "url_path": "/cli/<version>/a4sx-<os>-<arch>.tar.gz" (.zip on windows)})."""
    if not raw or len(raw) > MAX_MANIFEST:
        return None
    try:
        m = json.loads(raw.decode("ascii"))
    except (UnicodeDecodeError, ValueError):
        return None
    if not isinstance(m, dict) or canonical(m) != raw or set(m) != BINARIES_FIELDS:
        return None
    b, v = m.get("binaries"), m.get("version")
    ok = (isinstance(v, str) and _SEMVER.fullmatch(v)
          and isinstance(m.get("issued_at"), str) and _ISSUED.fullmatch(m["issued_at"])
          and isinstance(m.get("key_id"), str) and _KEY_ID.fullmatch(m["key_id"]) and m.get("alg") == ALG
          and isinstance(m.get("release_manifest_sha256"), str) and _SHA.fullmatch(m["release_manifest_sha256"])
          and isinstance(b, dict) and 1 <= len(b) <= 12 and all(
              isinstance(k, str) and _BINARY_KEY.fullmatch(k) and isinstance(e, dict)
              and set(e) == {"sha256", "size", "url_path"} and isinstance(e["sha256"], str) and _SHA.fullmatch(
                  e["sha256"]) and type(e["size"]) is int and 1 <= e["size"] <= 268435456
              and e["url_path"] == "/cli/%s/a4sx-%s%s" % (v, k, ".zip" if k.startswith("windows-") else ".tar.gz")
              for k, e in b.items()))
    return m if ok else None


def _app_version_ok(v):
    """§43.3b strict SemVer 2.0.0 string (including optional pre-release / build metadata)."""
    return isinstance(v, str) and 1 <= len(v) <= MAX_APP_VERSION and _APP_SEMVER.fullmatch(v) is not None


def _desktop_url_path_ok(url_path, version):
    """§43.3b strict same-origin url_path: ^/cli/<X.Y.Z>/[A-Za-z0-9._-]+$, no '..' or '.' segment."""
    if not isinstance(url_path, str) or ".." in url_path:
        return False
    prefix = "/cli/" + version + "/"
    if not url_path.startswith(prefix):
        return False
    rest = url_path[len(prefix):]
    return bool(rest and rest != "." and _DESKTOP_FILENAME.fullmatch(rest))


def parse_desktop(raw):
    """The desktop release manifest (--kind desktop, §43.3b) when `raw` is exactly its canonical ASCII/UTF-8 JSON form
    (no trailing newline) and every field satisfies §43.3b, else None:
      - schema_version=1: closed 7-key set (alg, artifacts, issued_at, key_id, release_manifest_sha256,
        schema_version, version; no app_version);
      - schema_version=2: closed 8-key set adding required SemVer 2.0.0 app_version."""
    if not raw or len(raw) > MAX_MANIFEST:
        return None
    try:
        m = json.loads(raw.decode("ascii"))
    except (UnicodeDecodeError, ValueError):
        return None
    if not isinstance(m, dict) or canonical(m) != raw:
        return None
    sv = m.get("schema_version")
    if type(sv) is not int:
        return None
    if sv == 1:
        if set(m) != DESKTOP_FIELDS:
            return None
    elif sv == 2:
        if set(m) != DESKTOP_FIELDS_V2 or not _app_version_ok(m.get("app_version")):
            return None
    else:
        return None
    a, v = m.get("artifacts"), m.get("version")
    ok = (isinstance(v, str) and _SEMVER.fullmatch(v)
          and isinstance(m.get("issued_at"), str) and _ISSUED.fullmatch(m["issued_at"])
          and isinstance(m.get("key_id"), str) and _KEY_ID.fullmatch(m["key_id"]) and m.get("alg") == ALG
          and isinstance(m.get("release_manifest_sha256"), str) and _SHA.fullmatch(m["release_manifest_sha256"])
          and isinstance(a, dict) and 1 <= len(a) <= MAX_DESKTOP_ENTRIES and all(
              isinstance(k, str) and _DESKTOP_KEY.fullmatch(k) and isinstance(e, dict)
              and set(e) == {"sha256", "size", "url_path"} and isinstance(e["sha256"], str) and _SHA.fullmatch(
                  e["sha256"]) and type(e["size"]) is int and 1 <= e["size"] <= MAX_DESKTOP_ARTIFACT
              and _desktop_url_path_ok(e["url_path"], v)
              for k, e in a.items()))
    return m if ok else None


def build_desktop_manifest(version, issued_at, key_id, release_manifest_sha256, artifacts,
                           app_version=None, schema_version=None, alg=ALG):
    """Build canonical compact sorted-keys UTF-8/ASCII JSON bytes (no trailing newline) for desktop.json (§43.3b).
    Emits schema_version 2 when app_version is provided or schema_version == 2; otherwise schema_version 1."""
    if schema_version is None:
        sv = 2 if app_version is not None else 1
    else:
        if type(schema_version) is not int or schema_version not in (1, 2):
            raise Refused("desktop schema_version must be 1 or 2")
        sv = schema_version
    if sv == 1 and app_version is not None:
        raise Refused("schema_version 1 desktop manifest must not include app_version")
    if sv == 2 and not _app_version_ok(app_version):
        raise Refused("schema_version 2 desktop manifest requires a valid SemVer 2.0.0 app_version")
    m = {
        "alg": alg,
        "artifacts": artifacts,
        "issued_at": issued_at,
        "key_id": key_id,
        "release_manifest_sha256": release_manifest_sha256,
        "schema_version": sv,
        "version": version,
    }
    if sv == 2:
        m["app_version"] = app_version
    raw = canonical(m)
    if parse_desktop(raw) is None:
        raise Refused("the desktop manifest is not a canonical RS256 desktop release manifest")
    return raw


# ---- the key (never printed) ------------------------------------------------------------------------------

def _der(buf, i, tag):
    """(content start, content end) of the DER element with `tag` at buf[i]."""
    if i + 1 >= len(buf) or buf[i] != tag:
        raise ValueError
    n = buf[i + 1]
    j = i + 2
    if n & 0x80:
        k = n & 0x7F
        if not 1 <= k <= 4:
            raise ValueError
        n = int.from_bytes(buf[j:j + k], "big")
        j += k
    if j + n > len(buf):
        raise ValueError
    return j, j + n


def _rsa_ints(der):
    """n, e, d, p, q, dp, dq, qinv from an RSAPrivateKey (PKCS#1) or a PKCS#8 PrivateKeyInfo holding one."""
    s, e = _der(der, 0, 0x30)
    a, b = _der(der, s, 0x02)                      # version
    i = b
    if i < e and der[i] == 0x30:                   # PKCS#8: AlgorithmIdentifier, then OCTET STRING(RSAPrivateKey)
        a2, b2 = _der(der, i, 0x30)
        o1, o2 = _der(der, a2, 0x06)
        if der[o1:o2] != _RSA_OID:
            raise ValueError
        c1, c2 = _der(der, b2, 0x04)
        return _rsa_ints(der[c1:c2])
    ints = []
    while i < e and len(ints) < 8:
        a, b = _der(der, i, 0x02)
        ints.append(int.from_bytes(der[a:b], "big"))
        i = b
    if len(ints) != 8:
        raise ValueError
    return ints


def load_key(pem):
    """(n, e, d, p, q, dp, dq, qinv). Any problem is one fixed refusal, never the input or the error's text."""
    try:
        text = pem.decode("ascii")
        m = re.search(r"-----BEGIN (RSA )?PRIVATE KEY-----\s*([A-Za-z0-9+/=\s]+?)\s*-----END (RSA )?PRIVATE KEY-----",
                      text)
        if not m or "ENCRYPTED" in text:
            raise ValueError
        ints = _rsa_ints(base64.b64decode("".join(m.group(2).split()), validate=True))
        n, e, d, p, q = ints[0], ints[1], ints[2], ints[3], ints[4]
        if p * q != n or pow(pow(2, e, n), d, n) != 2:
            raise ValueError
        return ints
    except Exception:  # noqa: BLE001 — nothing of the key or the parser's message may reach the output
        pass
    raise Refused("the key could not be loaded (an unencrypted PEM RSA private key is expected)")


def read_key_file(path):
    """Open, then check the OPENED file (fstat): a regular file of this user, mode 0600 or stricter."""
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    except OSError:
        raise Refused("cannot open the key file " + path) from None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise Refused("the key file is not a regular file")
        if os.name == "posix":
            if st.st_mode & 0o077:
                raise Refused("the key file is readable or writable by others (mode %o); it must be 0600 or "
                              "stricter, and the key treated as exposed" % stat.S_IMODE(st.st_mode))
            if st.st_uid != os.getuid():
                raise Refused("the key file belongs to another user")
        chunks = []
        while True:
            b = os.read(fd, 65536)
            if not b:
                break
            chunks.append(b)
        return b"".join(chunks)
    finally:
        os.close(fd)


def read_key(key_file, env):
    from_env = env.get(KEY_ENV)
    if from_env and key_file:
        raise Refused("give the key once: " + KEY_ENV + " or --key-file, not both")
    if key_file:
        return read_key_file(key_file)
    if from_env:
        return from_env.encode()
    raise Refused("no key: set " + KEY_ENV + " from the protected environment, or give --key-file")


# ---- a key in Azure Key Vault (--azure-key) ----------------------------------------------------------------

def _connect(host):
    """HTTPS with the system's certificates. http.client follows no redirect and uses no proxy from the environment,
    so a login goes to `host` and nowhere else."""
    return http.client.HTTPSConnection(host, timeout=AZURE_TIMEOUT_S, context=ssl.create_default_context())


def _call(who, host, method, path, headers, body=None):
    """The JSON object `host` answers with. One try, no retry. Any problem is a fixed text plus at most the status
    number: never the answer's text, which could repeat what was sent."""
    conn = _connect(host)
    try:
        conn.request(method, path, body=body, headers=headers)
        r = conn.getresponse()
        end, raw = time.monotonic() + AZURE_TIMEOUT_S, b""
        while r.status == 200 and len(raw) <= MAX_ANSWER:
            if time.monotonic() > end:
                raise TimeoutError
            chunk = r.read1(8192)
            if not chunk:
                break
            raw += chunk
        status = r.status
    except (OSError, http.client.HTTPException):
        raise Refused("no usable answer from %s (a timeout or a connection problem)" % who) from None
    finally:
        conn.close()
    if status == 401:
        raise Refused("%s does not accept the login (401): it may have expired" % who)
    if status == 403:
        raise Refused("%s says this login may not do that (403)" % who)
    if status != 200:
        raise Refused("%s answered with status %d" % (who, status))
    try:
        d = json.loads(raw.decode("utf-8")) if len(raw) <= MAX_ANSWER else None
    except (ValueError, RecursionError):
        d = None
    if not isinstance(d, dict):
        raise Refused("the answer from %s is not in the expected form" % who)
    return d


def _token(value, who):
    if not isinstance(value, str) or not _TOKEN.fullmatch(value):
        raise Refused("the login from %s is missing or not in the expected form" % who)
    return value


def azure_login(env):
    """A Key Vault access token: A4SX_AZURE_TOKEN, or the GitHub job's identity token exchanged at Microsoft."""
    direct, gh_url, gh_token = env.get(AZURE_TOKEN_ENV), env.get(GH_URL_ENV), env.get(GH_TOKEN_ENV)
    if direct and (gh_url or gh_token):
        raise Refused("give the login once: %s or the GitHub job's identity, not both" % AZURE_TOKEN_ENV)
    if direct:
        return _token(direct, AZURE_TOKEN_ENV)
    if not gh_url or not gh_token:
        raise Refused("no login: this is no GitHub job with `id-token: write`, and %s is not set" % AZURE_TOKEN_ENV)
    tenant, client = env.get(AZURE_TENANT_ENV) or "", env.get(AZURE_CLIENT_ENV) or ""
    if not _GUID.fullmatch(tenant) or not _GUID.fullmatch(client):
        raise Refused("%s and %s must be ids like 00000000-0000-0000-0000-000000000000" % (
            AZURE_TENANT_ENV, AZURE_CLIENT_ENV))
    u = _GH_URL.fullmatch(gh_url)
    if not u:
        raise Refused("%s is not GitHub's address" % GH_URL_ENV)
    d = _call("GitHub's identity service", u.group(1), "GET",
              u.group(2) + "&audience=" + urllib.parse.quote("api://AzureADTokenExchange", safe=""),
              {"Authorization": "Bearer " + _token(gh_token, GH_TOKEN_ENV), "Accept": "application/json"})
    form = urllib.parse.urlencode({
        "grant_type": "client_credentials", "client_id": client, "scope": "https://vault.azure.net/.default",
        "client_assertion_type": "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
        "client_assertion": _token(d.get("value"), "GitHub's identity service")})
    d = _call("Microsoft's login service", AZURE_LOGIN_HOST, "POST", "/%s/oauth2/v2.0/token" % tenant,
              {"Content-Type": "application/x-www-form-urlencoded", "Accept": "application/json"}, form)
    return _token(d.get("access_token"), "Microsoft's login service")


def azure_target(key_url):
    m = _AZURE_KEY.fullmatch(key_url)
    if not m:
        raise Refused("--azure-key must be https://<vault>.vault.azure.net/keys/<name>/<32 hex version>")
    return m.group(1), m.group(2)


def azure_sign(key_url, token, data):
    """Key Vault's RS256 signature over SHA-256(data). NOT yet trusted: main() verifies it against --pubkey."""
    host, path = azure_target(key_url)
    digest = base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=").decode("ascii")
    d = _call("Azure Key Vault", host, "POST", path + "/sign?api-version=" + AZURE_API,
              {"Authorization": "Bearer " + token, "Content-Type": "application/json", "Accept": "application/json"},
              json.dumps({"alg": ALG, "value": digest}))
    if d.get("kid") != key_url:
        raise Refused("Azure Key Vault answered for another key than --azure-key; nothing was written")
    v = d.get("value")
    if not isinstance(v, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,2048}", v) or len(v) % 4 == 1:
        raise Refused("the signature from Azure Key Vault is not in the expected form; nothing was written")
    return base64.urlsafe_b64decode(v + "=" * (-len(v) % 4))


# ---- RS256: RSASSA-PKCS1-v1_5 with SHA-256 (RFC 8017 §8.2) -----------------------------------------------

def _em(data, k):
    t = _SHA256_DIGESTINFO + hashlib.sha256(data).digest()
    if k < len(t) + 11:
        raise Refused("the key is too small")
    return b"\x00\x01" + b"\xff" * (k - len(t) - 3) + b"\x00" + t


def rs256_sign(ints, data):
    n, e, d, p, q, dp, dq, qinv = ints
    k = (n.bit_length() + 7) // 8
    m = int.from_bytes(_em(data, k), "big")
    s1, s2 = pow(m, dp, p), pow(m, dq, q)          # CRT
    s = s2 + q * ((qinv * (s1 - s2)) % p)
    if pow(s, e, n) != m:                          # a CRT fault never leaves a signature behind
        raise Refused("signing failed")
    return s.to_bytes(k, "big")


def rs256_verify(n, e, data, sig):
    k = (n.bit_length() + 7) // 8
    if n.bit_length() < 2048 or len(sig) != k or int.from_bytes(sig, "big") >= n:
        return False
    return hmac.compare_digest(pow(int.from_bytes(sig, "big"), e, n).to_bytes(k, "big"), _em(data, k))


def _b64u_int(s):
    return int.from_bytes(base64.urlsafe_b64decode(s + "=" * (-len(s) % 4)), "big")


# ---- main ---------------------------------------------------------------------------------------------

def _args(argv):
    out = {"manifest": None, "--release-tag": None, "--key-file": None, "--pubkey": None, "-o": None,
           "--kind": "release", "--app-version": None, "--azure-key": None}
    it = iter(argv)
    for a in it:
        if a in out and a.startswith("-"):
            val = next(it, None)
            if val is None:
                raise Refused("missing value for " + a)
            out[a] = val
        elif out["manifest"] is None and not a.startswith("-"):
            out["manifest"] = a
        else:
            raise Refused("unknown argument: " + a[:40])
    if not out["manifest"] or not out["--pubkey"]:
        raise Refused("usage: cli_release_sign.py MANIFEST --release-tag TAG --pubkey PUBKEY.json "
                      "[--key-file KEY.pem | --azure-key KEY_URL] [-o OUT] [--kind release|binaries|desktop] [--app-version SEMVER]")
    if out["--kind"] not in ("release", "binaries", "desktop"):
        raise Refused("--kind is release, binaries, or desktop")
    if out["--app-version"] is not None:
        if out["--kind"] != "desktop":
            raise Refused("--app-version is only valid with --kind desktop")
        if not _app_version_ok(out["--app-version"]):
            raise Refused("--app-version must be a valid SemVer 2.0.0 string")
    return out


def main(argv=None, env=None):
    env = os.environ if env is None else env
    a = _args(sys.argv[1:] if argv is None else argv)
    with open(a["manifest"], "rb") as f:
        raw = f.read(MAX_MANIFEST + 1)
    kind = a["--kind"]
    if kind == "binaries":
        m = parse_binaries(raw)
        domain, label, bad_msg = BINARIES_SIG_DOMAIN, " (binaries file)", "the binaries file is not a canonical RS256 binaries file"
    elif kind == "desktop":
        m = parse_desktop(raw)
        domain, label, bad_msg = DESKTOP_SIG_DOMAIN, " (desktop manifest)", "the desktop manifest is not a canonical RS256 desktop release manifest"
    else:
        m = parse_manifest(raw)
        domain, label, bad_msg = SIG_DOMAIN, "", "the manifest is not a canonical RS256 release manifest"
    if m is None:
        raise Refused(bad_msg)
    if a["--app-version"] is not None:
        if m["schema_version"] != 2:
            raise Refused("--app-version requires a schema_version 2 desktop manifest")
        if m["app_version"] != a["--app-version"]:
            raise Refused("the desktop manifest's app_version is not " + a["--app-version"])
    if env.get(CONTEXT_ENV) != "1":
        raise Refused("not a release context: " + CONTEXT_ENV + "=1 is not set. Only the release workflow signs.")
    tag = a["--release-tag"]
    if not tag:
        raise Refused("not a release context: --release-tag is missing")
    if tag != "v" + m["version"]:
        raise Refused("the release tag is not v%s, the manifest's version" % m["version"])
    with open(a["--pubkey"], "rb") as f:
        pub = json.loads(f.read(MAX_MANIFEST).decode("ascii"))
    if not isinstance(pub, dict) or pub.get("key_id") != m["key_id"] or pub.get("alg") != ALG:
        raise Refused("the pinned public key is not an RS256 key for the manifest's key_id")
    n, e = _b64u_int(pub["n"]), _b64u_int(pub["e"])
    if a["--azure-key"] is not None:
        if a["--key-file"] or env.get(KEY_ENV):
            raise Refused("give the key once: --azure-key, --key-file or " + KEY_ENV)
        azure_target(a["--azure-key"])
        ints = None
    else:
        ints = load_key(read_key(a["--key-file"], env))
        if ints[0] != n or ints[1] != e:
            raise Refused("this key's public half is not the key pinned for the manifest's key_id")
    if pub.get("test"):
        print("cli_release_sign: note: %s is a TEST key: this signature proves nothing about who published the "
              "release" % m["key_id"], file=sys.stderr)
    extra = (", app_version %s" % m["app_version"]) if kind == "desktop" and m["schema_version"] == 2 else ""
    print("cli_release_sign: signing %s%s: version %s%s, issued %s, key %s" % (
        tag, label, m["version"], extra, m["issued_at"], m["key_id"]), file=sys.stderr)
    data = domain + raw
    sig = rs256_sign(ints, data) if ints else azure_sign(a["--azure-key"], azure_login(env), data)
    if not rs256_verify(n, e, data, sig):          # with this file's own code, against the pinned public key
        raise Refused("the new signature does not verify; nothing was written")
    out = a["-o"] or a["manifest"] + ".sig"
    with open(out, "w", encoding="ascii") as f:
        f.write(base64.urlsafe_b64encode(sig).rstrip(b"=").decode("ascii") + "\n")
    print("cli_release_sign: wrote " + out, file=sys.stderr)
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Refused:
        raise
    except Exception:  # noqa: BLE001 — never a traceback: it could show key-handling frames' values one day
        sys.exit("cli_release_sign: refused: an unexpected error (details withheld so no key material is printed)")
