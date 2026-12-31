"""tools/cli_release_sign.py --azure-key: signing with a key that stays in Azure Key Vault.

A local fake plays all three services (GitHub's identity service, Microsoft's login, Key Vault) over real HTTP on
127.0.0.1; only `_connect`, the one place that opens a connection, is pointed at it. Every key is made in the test."""
from __future__ import annotations

import base64
import hashlib
import http.client
import json
import re
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest
from tests._builders import load_python_module

pytest.importorskip("cryptography")
from cryptography.hazmat.primitives import hashes, serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import padding, rsa, utils  # noqa: E402

REPO = Path(__file__).resolve().parents[1]
stool = load_python_module(REPO / "tools" / "cli_release_sign.py", "cli_release_sign_azure", cache=False)

KID, VERSION, TAG = "a4sx-cli-release-unit", "9.9.9", "v9.9.9"
VAULT = "unit-vault.vault.azure.net"
KEY_URL = f"https://{VAULT}/keys/unit-key/{'0123456789abcdef' * 2}"
GH_HOST = "pipelines.actions.githubusercontent.com"
TENANT, CLIENT = "11111111-2222-3333-4444-555555555555", "66666666-7777-8888-9999-000000000000"
GH_TOKEN, JWT, LOGIN = "gh-request-token-SECRET1", "github.identity.jwt-SECRET2", "azure.login.token-SECRET3"
SECRETS = (GH_TOKEN, JWT, LOGIN)


def _b64u(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def _int(i: int) -> str:
    return _b64u(i.to_bytes((i.bit_length() + 7) // 8, "big"))


@pytest.fixture(scope="module")
def key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


@pytest.fixture(scope="module")
def other_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


class Fake:
    """What the services received, and hooks to make one of them misbehave."""

    def __init__(self, key):
        self.key, self.seen, self.hosts = key, [], []
        self.kid, self.pad, self.change = KEY_URL, padding.PKCS1v15(), lambda sig: sig
        self.override = {}                       # service -> (status, raw body, delay)

    def answer(self, service, req):
        if service in self.override:
            return self.override[service]
        auth = req["headers"].get("Authorization")
        if service == "github":
            ok = auth == "Bearer " + GH_TOKEN and req["query"].get("audience") == ["api://AzureADTokenExchange"]
            return (200, {"value": JWT}, 0) if ok else (401, {}, 0)
        if service == "login":
            f = urllib.parse.parse_qs(req["body"].decode())
            ok = req["path"] == f"/{TENANT}/oauth2/v2.0/token" and f == {
                "grant_type": ["client_credentials"], "client_id": [CLIENT],
                "scope": ["https://vault.azure.net/.default"], "client_assertion": [JWT],
                "client_assertion_type": ["urn:ietf:params:oauth:client-assertion-type:jwt-bearer"]}
            return (200, {"token_type": "Bearer", "expires_in": 3599, "access_token": LOGIN}, 0) if ok else (400, {}, 0)
        if auth != "Bearer " + LOGIN:            # an expired login: Key Vault says 401, here with a chatty text
            return 401, {"error": {"code": "Unauthorized", "message": f"expired: {auth}"}}, 0
        digest = base64.urlsafe_b64decode(json.loads(req["body"])["value"] + "=")
        sig = self.change(self.key.sign(digest, self.pad, utils.Prehashed(hashes.SHA256())))
        return 200, {"kid": self.kid, "value": _b64u(sig)}, 0


@pytest.fixture
def fake(key, monkeypatch):
    f = Fake(key)

    class H(BaseHTTPRequestHandler):
        def _do(self):
            host = self.headers["Host"].split(":")[0]
            u = urllib.parse.urlsplit(self.path)
            req = {"service": {GH_HOST: "github", stool.AZURE_LOGIN_HOST: "login", VAULT: "vault"}[host],
                   "method": self.command, "path": u.path, "query": urllib.parse.parse_qs(u.query),
                   "headers": dict(self.headers), "body": self.rfile.read(int(self.headers.get("Content-Length") or 0))}
            f.seen.append(req)
            status, body, delay = f.answer(req["service"], req)
            time.sleep(delay)
            raw = body if isinstance(body, bytes) else json.dumps(body).encode()
            try:
                self.send_response(status)
                if status in (301, 302, 307):
                    self.send_header("Location", f"http://127.0.0.1:{srv.server_port}/elsewhere")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)
            except OSError:
                pass                             # the client gave up (the timeout test)
        do_GET = do_POST = _do

        def log_message(self, *a):
            pass

    srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()

    class Conn(http.client.HTTPConnection):      # the name stays the service's; only the address is the fake's
        def connect(self):
            f.hosts.append(self.host)
            self.host, name = "127.0.0.1", self.host
            self.port = srv.server_port
            super().connect()
            self.host, self.port = name, 80

    monkeypatch.setattr(stool, "_connect", lambda host: Conn(host, timeout=stool.AZURE_TIMEOUT_S), raising=False)
    yield f
    srv.shutdown()
    srv.server_close()


GH_ENV = {"A4SX_RELEASE_SIGN": "1", "A4SX_AZURE_TENANT": TENANT, "A4SX_AZURE_CLIENT": CLIENT,
          "ACTIONS_ID_TOKEN_REQUEST_URL": f"https://{GH_HOST}/abc/idtoken?api-version=2.0",
          "ACTIONS_ID_TOKEN_REQUEST_TOKEN": GH_TOKEN}
HAND_ENV = {"A4SX_RELEASE_SIGN": "1", "A4SX_AZURE_TOKEN": LOGIN}


def _manifest() -> bytes:
    return stool.canonical({"version": VERSION, "files": {"amdx.py": "a" * 64, "ipc_proxy.py": "b" * 64},
                            "ipc_proxy_sha": "b" * 64, "issued_at": "2026-12-22T00:00:00Z", "key_id": KID,
                            "alg": "RS256"})


@pytest.fixture
def files(tmp_path, key):
    pub = key.public_key().public_numbers()
    (tmp_path / "m.json").write_bytes(_manifest())
    (tmp_path / "pub.json").write_text(json.dumps({"key_id": KID, "kty": "RSA", "alg": "RS256", "n": _int(pub.n),
                                                   "e": _int(pub.e), "test": True}))
    return tmp_path


def _run(files, env, *extra, azure=KEY_URL):
    args = [str(files / "m.json"), "--release-tag", TAG, "--pubkey", str(files / "pub.json")]
    return stool.main(args + (["--azure-key", azure] if azure else []) + list(extra), env=env)


def _refused(files, env, capsys, *extra, **kw) -> str:
    before = {p.name: p.read_bytes() for p in files.iterdir()}
    with pytest.raises(SystemExit) as e:
        _run(files, env, *extra, **kw)
    out = capsys.readouterr()
    text = out.out + out.err + str(e.value)
    assert "cli_release_sign: refused: " in str(e.value) and "unknown argument" not in str(e.value)
    assert {p.name: p.read_bytes() for p in files.iterdir()} == before, "a refusal must write nothing"
    assert not [s for s in SECRETS if s in text], "a login reached the output"
    return str(e.value)


# ---- the good path --------------------------------------------------------------------------------------

@pytest.mark.parametrize("env,services", [(GH_ENV, ["github", "login", "vault"]), (HAND_ENV, ["vault"])])
def test_it_writes_the_same_bytes_as_signing_with_the_key_file(files, key, fake, capsys, env, services):
    assert _run(files, env) == 0
    pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                            serialization.NoEncryption()).decode()
    assert _run(files, {"A4SX_RELEASE_SIGN": "1", "A4SX_RELEASE_KEY": pem}, "-o", str(files / "byhand.sig"),
                azure=None) == 0
    assert (files / "m.json.sig").read_bytes() == (files / "byhand.sig").read_bytes()
    assert [r["service"] for r in fake.seen] == services
    out = capsys.readouterr()
    assert not [s for s in SECRETS if s in out.out + out.err]
    assert not [p.name for p in files.iterdir() if any(s.encode() in p.read_bytes() for s in SECRETS)]


def test_only_the_checksum_is_sent_to_the_vault(files, fake):
    assert _run(files, HAND_ENV) == 0
    r = fake.seen[-1]
    assert (r["method"], r["path"], r["query"]) == ("POST", KEY_URL.split(VAULT)[1] + "/sign",
                                                    {"api-version": ["2025-07-01"]})
    digest = hashlib.sha256(b"a4sx-cli-release/v1\n" + _manifest()).digest()
    assert json.loads(r["body"]) == {"alg": "RS256", "value": _b64u(digest)}


@pytest.mark.parametrize("kind,domain", [("binaries", b"a4sx-cli-binaries/v1\n"),
                                         ("desktop", b"a4sx-desktop-release/v1\n")])
def test_the_other_kinds_keep_their_own_prefix(files, fake, kind, domain):
    m = {"alg": "RS256", "key_id": KID, "version": VERSION, "issued_at": "2026-12-22T00:00:00Z",
         "release_manifest_sha256": "c" * 64}
    e = {"sha256": "d" * 64, "size": 5}
    if kind == "binaries":
        m["binaries"] = {"linux-x64": dict(e, url_path=f"/cli/{VERSION}/a4sx-linux-x64.tar.gz")}
    else:
        m.update(schema_version=2, app_version="0.2.0",
                 artifacts={"windows-x64-app-zip": dict(e, url_path=f"/cli/{VERSION}/app.zip")})
    (files / "m.json").write_bytes(stool.canonical(m))
    assert _run(files, HAND_ENV, "--kind", kind) == 0
    assert json.loads(fake.seen[-1]["body"])["value"] == _b64u(hashlib.sha256(domain + stool.canonical(m)).digest())


# ---- a wrong key, a wrong algorithm, a changed answer --------------------------------------------------

def test_a_signature_by_another_key_is_refused(files, fake, other_key, capsys):
    fake.key = other_key
    assert "does not verify" in _refused(files, HAND_ENV, capsys)


@pytest.mark.parametrize("kid", [KEY_URL[:-1] + "0", KEY_URL.replace("unit-key", "other-key"),
                                 KEY_URL.replace("unit-vault", "other-vault"), None])
def test_an_answer_for_another_key_or_version_is_refused(files, fake, capsys, kid):
    fake.kid = kid
    assert "another key" in _refused(files, HAND_ENV, capsys)


def test_a_signature_with_another_algorithm_is_refused(files, fake, capsys):
    fake.pad = padding.PSS(padding.MGF1(hashes.SHA256()), 32)                       # PS256, by the right key
    assert "does not verify" in _refused(files, HAND_ENV, capsys)


def test_a_manifest_or_public_key_for_another_algorithm_is_refused_before_any_request(files, fake, capsys):
    raw = (files / "m.json").read_bytes()
    (files / "m.json").write_bytes(raw.replace(b"RS256", b"PS256"))
    _refused(files, HAND_ENV, capsys)
    (files / "m.json").write_bytes(raw)
    (files / "pub.json").write_text((files / "pub.json").read_text().replace("RS256", "PS256"))
    _refused(files, HAND_ENV, capsys)
    assert fake.seen == []


@pytest.mark.parametrize("change,why", [
    (lambda s: s[:-1] + bytes([s[-1] ^ 1]), "does not verify"), (lambda s: bytes([s[0] ^ 1]) + s[1:], "does not verify"),
    (lambda s: s[:-1], "does not verify"), (lambda s: s + b"\0", "does not verify"), (lambda s: b"", "expected form")])
def test_a_changed_signature_is_refused(files, fake, capsys, change, why):
    fake.change = change
    assert why in _refused(files, HAND_ENV, capsys)


@pytest.mark.parametrize("raw", [b"", b"[]", b"not json", b"{}", json.dumps({"kid": KEY_URL}).encode(),
                                 json.dumps({"kid": KEY_URL, "value": 5}).encode(),
                                 json.dumps({"kid": KEY_URL, "value": "a b+/="}).encode(), b" " * 70000 + b"{}"])
def test_an_answer_in_another_form_is_refused(files, fake, capsys, raw):
    fake.override["vault"] = (200, raw, 0)
    _refused(files, HAND_ENV, capsys)


# ---- timeout, expired login, other service trouble ----------------------------------------------------

@pytest.mark.parametrize("service", ["github", "login", "vault"])
def test_a_service_that_does_not_answer_in_time_is_refused(files, fake, capsys, monkeypatch, service):
    monkeypatch.setattr(stool, "AZURE_TIMEOUT_S", 0.3)
    fake.override[service] = (200, b"{}", 1.5)
    t = time.monotonic()
    assert "timeout" in _refused(files, GH_ENV, capsys)
    assert time.monotonic() - t < 1.4
    assert [r["service"] for r in fake.seen].count(service) == 1, "no retry"


def test_an_expired_login_is_refused_and_the_services_text_is_not_repeated(files, fake, capsys):
    why = _refused(files, dict(HAND_ENV, A4SX_AZURE_TOKEN="old.login.SECRET4"), capsys)
    assert "401" in why and "expired" in why and "SECRET4" not in why and "Unauthorized" not in why


@pytest.mark.parametrize("service,status", [("github", 401), ("login", 400), ("login", 401), ("vault", 403),
                                            ("vault", 429), ("vault", 500), ("vault", 201)])
def test_any_status_but_200_is_refused(files, fake, capsys, service, status):
    fake.override[service] = (status, json.dumps({"error": SECRETS}).encode(), 0)
    assert str(status) in _refused(files, GH_ENV, capsys)


def test_a_redirect_is_never_followed(files, fake, capsys):
    fake.override["vault"] = (307, b"", 0)
    assert "307" in _refused(files, HAND_ENV, capsys)
    assert len(fake.seen) == 1


# ---- what it accepts as key, address and login ---------------------------------------------------------

@pytest.mark.parametrize("url", [
    KEY_URL.replace("https", "http"), KEY_URL.replace(".azure.net", ".azure.net.evil.example"), KEY_URL + "/",
    KEY_URL.rsplit("/", 1)[0], KEY_URL + "?x=1", KEY_URL.replace(VAULT, VAULT + ":444"), KEY_URL + "\n",
    KEY_URL.replace(VAULT, "a@" + VAULT), KEY_URL.replace("/keys/", "/secrets/"), ""])
def test_only_an_exact_key_version_in_a_vault_is_accepted(files, fake, capsys, url):
    with pytest.raises(SystemExit) as e:
        _run(files, HAND_ENV, "--azure-key", url, azure=None)
    assert "--azure-key must be" in str(e.value) and fake.seen == []


@pytest.mark.parametrize("over", [
    {"ACTIONS_ID_TOKEN_REQUEST_URL": "https://evil.example/x?api-version=2.0"},
    {"ACTIONS_ID_TOKEN_REQUEST_URL": f"http://{GH_HOST}/x?api-version=2.0"},
    {"ACTIONS_ID_TOKEN_REQUEST_URL": f"https://{GH_HOST}.evil.example/x?a=b"},
    {"ACTIONS_ID_TOKEN_REQUEST_URL": f"https://{GH_HOST}@evil.example/x?a=b"},
    {"ACTIONS_ID_TOKEN_REQUEST_URL": ""}, {"ACTIONS_ID_TOKEN_REQUEST_TOKEN": ""},
    {"ACTIONS_ID_TOKEN_REQUEST_TOKEN": "a\r\nX-Evil: 1"},
    {"A4SX_AZURE_TENANT": "../common"}, {"A4SX_AZURE_CLIENT": ""}, {"A4SX_AZURE_TOKEN": LOGIN}])
def test_a_missing_doubled_or_odd_login_is_refused_before_any_request(files, fake, capsys, over):
    _refused(files, dict(GH_ENV, **over), capsys)
    assert fake.seen == [] and fake.hosts == []


@pytest.mark.parametrize("how", ["env", "file"])
def test_the_vault_and_a_private_key_together_are_refused(files, fake, capsys, how):
    env, extra = (dict(HAND_ENV, A4SX_RELEASE_KEY="x"), []) if how == "env" else (HAND_ENV, ["--key-file", "k.pem"])
    assert "give the key once" in _refused(files, env, capsys, *extra)
    assert fake.seen == []


def test_the_release_context_still_comes_first(files, fake, capsys):
    env = {k: v for k, v in HAND_ENV.items() if k != "A4SX_RELEASE_SIGN"}
    assert "not a release context" in _refused(files, env, capsys)
    assert fake.seen == []


def test_the_real_connection_is_https_with_certificate_checks_and_a_timeout():
    import ssl
    c = stool._connect(VAULT)
    assert isinstance(c, http.client.HTTPSConnection) and (c.host, c.port, c.timeout) == (VAULT, 443, 20)
    assert c._context.verify_mode == ssl.CERT_REQUIRED and c._context.check_hostname


def test_the_tool_never_puts_a_login_into_a_file_or_the_job_environment():
    src = (REPO / "tools" / "cli_release_sign.py").read_text()
    assert "def azure_login(" in src
    assert len(re.findall(r'open\([^)]*"w"', src)) == 1, "the .sig is the one file it writes"
    assert not re.search(r"GITHUB_ENV|GITHUB_OUTPUT|os\.environ\[|putenv", src)
