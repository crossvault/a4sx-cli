"""The three §29.2 routes `a4sx cell deploy` speaks, for the in-process deploy tests (Windows and Linux): the preview and
the provision as the server answers them (#2870: `preview_provision`, `provision_cell`), the
redeem as its `redeem_cell` does (§19.4), on the fake registry of test_cli_mesh_registry.

Where #2870 and the public spec v0.12.12 (§29.2) differ, this follows the spec
each difference is named here and in the PR:
  D1. `mesh_id` is in the preamble of the preview, the provision and the redeem answers (#2870: in none of them).
Like #2870: the status codes, the error codes and
the answer shapes of what it models: no bearer (401 auth_missing / auth_invalid, R._no_bearer_code), the token's own
refusals, the body (400 bad_field; a bad name 400 bad_mesh_name, mce.cell_name; ttl_s 300..3600), the mesh among the
token's, the issuer, the prefix, and _create_checks' answers through `name_taken` (409 cell_name_taken) and
`create_refusal` (any other of them: merge_pending, mesh_archived, member_inactive, the caps, the live-codes 429).
Not modelled: the rate-limit books' arithmetic, the erasure hold, the events and the audit.

The redeem's ANSWER is still the test's: a test registers its redeem answer on the registry as before
(`reg.on("POST", REDEEM, ...)`), and this fake puts the redeem's own checks in front of it (the code must be the cell
code the provision handed out, single use). The preview's and the provision's preamble are what that redeem answer's
preamble says (as the server builds all three from one token row), unless the test sets its own.
"""
from __future__ import annotations

import re

PREVIEW = "/meshes/cells/provision/preview"
PROVISION = "/meshes/cells/provision"
REDEEM = "/meshes/cells/redeem"
TOKEN = "a4sx_mpt_" + "0123456789abcdef" * 2 + "_" + "Tk-_" * 10 + "abc"
MCC = "a4sx_mcc_" + "Pv9-_z" * 3 + "Qrst"
TOKEN_ID = "ptk_" + "1" * 32
MESH_ID_RE = re.compile(r"msh_[0-9a-f]{32}")
NAME_RE = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,46}[a-z0-9])?")
PREAMBLE_KEYS = ("mesh_name", "definer", "preset", "consents", "valid_until", "profile", "model_access", "instructors",
                 "wait", "needs_approval", "needs_definer_confirm", "profile_id")
_PROVISION_FIELDS = {"mesh", "name", "ttl_s"}
UNKNOWN = (404, {"error": {"code": "not_found", "message": "No such route"}})


def err(st: int, code: str, details: dict | None = None, headers: dict | None = None):
    body = {"error": {"code": code, "message": code, **({"details": details} if details else {})}}
    return (st, body, headers) if headers else (st, body)


class ProvisionFake:
    """One provisioning token with a preset (`computer`), for one mesh, max_cells 1, and the cell code it hands out.

    Knobs (as the server's state would be): `state` active | revoked | expired | used_up (a spent preset token);
    `known` (False: the bearer is not a token the server knows); `preset`; `issuer_active`; `prefix` (name_prefix);
    `name_taken`; `pending` (the mesh approves new cells); `limited` {route: retry_after_s or None} (429);
    `flag` (AGENT_MDX_MESH_PROVISION_TOKENS: off = every provision route answers the unknown path);
    `preamble_mesh_id` {route: bool} (D1); `mesh_name_on` {route: str} (a mesh renamed between the answers)."""

    def __init__(self, reg, mesh: str, mesh_name: str = "review-ring", iid: str = "ins_" + "7" * 32,
                 default_redeem=None):
        self.reg, self.mesh, self.mesh_name, self.iid = reg, mesh, mesh_name, iid
        self.default_redeem = default_redeem   # () -> (status, body): the redeem answer until a test sets one
        self.state, self.known, self.preset, self.issuer_active = "active", True, "computer", True
        self.prefix, self.name_taken, self.pending, self.flag = None, False, False, True
        self.limited: dict = {}
        self.preamble_mesh_id = {"preview": True, "provision": True, "redeem": True}
        self.mesh_id_on: dict = {}       # route -> another mesh id that route's answer names (a lying server)
        self.provision_answer = None     # a test's own provision answer (status, body), after the token checks
        self.create_refusal = None       # one of _create_checks' answers: (status, code[, details[, headers]])
        self.provision_preamble: dict = {}   # fields only the provision's preamble says differently (a lying server)
        self.provision_over: dict = {}       # top-level fields of the 201 a test sets (a lying or broken server)
        self.codes: dict = {}            # cell code -> "active" | "used"
        self.provisions: list = []       # the bodies the provision route took (201 or not)
        self.redeem_fn = None
        real_on = reg.on

        def on(method, rx, fn):
            if method == "POST" and rx == REDEEM:   # the redeem's own checks stay in front of a test's answer
                self.redeem_fn = fn if callable(fn) else (lambda _r, v=fn: v)
                return
            real_on(method, rx, fn)
        reg.on = on
        real_on("POST", PREVIEW, self.preview)
        real_on("POST", PROVISION, self.provision)
        real_on("POST", REDEEM, self.redeem)

    def _fn(self):
        if self.redeem_fn is not None:
            return self.redeem_fn
        return (lambda _r: self.default_redeem()) if self.default_redeem is not None else None

    def reissue(self):
        """A new link for the same cell (the definer issued another token): active again, no live cell code."""
        self.state = "active"
        self.codes.clear()

    # ---- what the token row says (the server builds the three preambles from it) ----------------------------------
    def _redeem_answer(self, req=None):
        fn = self._fn()
        st, r = fn(req)[:2] if fn is not None else (0, None)
        if (st != 200 or not isinstance(r, dict) or "token" not in r) and self.default_redeem is not None:
            # a redeem that fails (or hands out no key): the token row is still the usual one
            st, r = self.default_redeem()[:2]
        return (st, r) if isinstance(r, dict) else (0, {})

    def _preamble(self, route: str) -> dict:
        _st, r = self._redeem_answer()
        src = r.get("preamble") if isinstance(r.get("preamble"), dict) else (
            r.get("deploy") if isinstance(r.get("deploy"), dict) else None)
        pre = dict(src) if src is not None else {k: r[k] for k in PREAMBLE_KEYS if k in r}
        for k in ("instructors", "needs_approval"):
            if k not in pre and k in r:
                pre[k] = r[k]
        pre.pop("mesh_id", None)
        if self.preamble_mesh_id.get(route, True):
            pre["mesh_id"] = self.mesh_id_on.get(route, self.mesh)
        return pre

    @staticmethod
    def _bearer(req) -> str | None:
        a = req.auth or ""
        return a[len("Bearer "):] if a.startswith("Bearer ") else None

    def _limit(self, route: str):
        if route in self.limited:
            ra = self.limited[route]
            return err(429, "rate_limited", {"retry_after_s": ra} if ra else None,
                       {"Retry-After": str(ra)} if ra else None)
        return None

    # ---- POST /meshes/cells/provision/preview (mesh_provision.preview_provision) ----------------------------------
    def preview(self, req):
        if not self.flag:
            return UNKNOWN
        nf = err(404, "provisioning_token_not_found")
        bearer = self._bearer(req)
        if not bearer or bearer != TOKEN or not self.known:   # the token first: a miss is the one 404 (ptk_fail)
            return self._limit("ptk_fail") or nf
        if req.body:   # a body is never part of a preview
            return nf
        limited = self._limit("preview")
        if limited:
            return limited
        if self.state != "active" or not self.preset or not self.issuer_active:   # spent, revoked, expired, ...
            return nf
        return 200, {"preamble": self._preamble("preview")}

    # ---- POST /meshes/cells/provision (mesh_provision.provision_cell) -----------------------------------------------
    def provision(self, req):
        if not self.flag:
            return UNKNOWN
        bearer = self._bearer(req)
        if not bearer:   # R._no_bearer_code: no header at all, or one that isn't a usable `Bearer <token>`
            return self._limit("ptk_fail") or err(401, "auth_missing" if not req.auth else "auth_invalid")
        if bearer != TOKEN or not self.known:
            return self._limit("ptk_fail") or err(401, "provisioning_token_invalid")
        if self.state == "revoked":
            return err(401, "provisioning_token_revoked")
        if self.state == "expired":
            return err(401, "provisioning_token_expired")
        if self.state == "used_up":
            return err(403, "provisioning_token_used_up", {"max_cells": 1})
        limited = self._limit("provision")
        if limited:
            return limited
        body = req.body if isinstance(req.body, dict) else {}
        self.provisions.append(dict(body))
        unknown = sorted(set(body) - _PROVISION_FIELDS)
        if unknown:
            return err(400, "bad_field", {"field": unknown[0]})
        name = body.get("name")
        if isinstance(name, str) and any(ord(ch) < 32 for ch in name):
            return err(400, "bad_field", {"field": "name", "reason": "hidden_characters"})
        if not (isinstance(name, str) and NAME_RE.fullmatch(name)):   # mce.cell_name
            return err(400, "bad_mesh_name")
        ttl = body.get("ttl_s", 900)
        if not isinstance(ttl, int) or isinstance(ttl, bool) or not 300 <= ttl <= 3600:   # mce.TTL_MIN_S/TTL_MAX_S
            return err(400, "bad_field", {"field": "ttl_s"})
        raw = body.get("mesh")
        if not isinstance(raw, str):
            return err(400, "bad_field", {"field": "mesh"})
        if MESH_ID_RE.fullmatch(raw):
            if raw != self.mesh:
                return err(403, "provisioning_token_wrong_mesh")
        elif raw != self.mesh_name:
            return err(403, "provisioning_token_wrong_mesh")
        if not self.issuer_active:
            return err(403, "provisioning_token_issuer_inactive")
        if self.prefix and not name.startswith(self.prefix):
            return err(400, "cell_name_prefix_required", {"prefix": self.prefix})
        # _create_checks, in #2870's order: _view / _need_active / _not_archived, then name_taken, then the rest
        early = ("mesh_not_found", "mesh_inactive", "member_inactive", "mesh_archived")
        if self.create_refusal is not None and self.create_refusal[1] in early:
            return err(*self.create_refusal)
        if self.name_taken:
            return err(409, "cell_name_taken")
        if self.create_refusal is not None:   # (status, code[, details[, headers]])
            return err(*self.create_refusal)
        if self.provision_answer is not None:   # a test's own answer (a 5xx, a 201 without a code, ...)
            return self.provision_answer
        self.state = "used_up"                 # max_cells 1: spent by this put
        self.codes[MCC] = "active"
        _st, r = self._redeem_answer()
        pending = self.pending or r.get("pending") is True or r.get("needs_approval") is True
        return 201, {"instance_id": self.iid, "name": name, "mesh_id": self.mesh_id_on.get("provision_top", self.mesh),
                     "mesh_name": self.mesh_name, "code": MCC, "expires_at": "2026-12-12T00:15:00Z",
                     "provisioned_by": {"token_id": TOKEN_ID, "label": "deploy link"}, "cells_left": 0,
                     "pending": pending, "preamble": {**self._preamble("provision"), **self.provision_preamble},
                     **self.provision_over}

    # ---- POST /meshes/cells/redeem (mesh_cells.redeem_cell, §19.4): the checks, then the test's answer -------------
    def redeem(self, req):
        body = req.body if isinstance(req.body, dict) else {}
        unknown = sorted(set(body) - {"code", "label"})
        if unknown:
            return err(400, "bad_field", {"field": unknown[0]})
        code = body.get("code")
        if not isinstance(code, str) or not code or len(code) > 64:
            return err(400, "bad_field", {"field": "code"})
        if self.codes.get(code) != "active":   # unknown, used, revoked, removed: one answer
            return err(404, "cell_code_not_found")
        fn = self._fn()
        if fn is None:
            return err(500, "no_redeem_answer_set")
        st, r, *extra = fn(req)
        if st == 200 and isinstance(r, dict):
            self.codes[code] = "used"
            if isinstance(r.get("preamble"), dict):   # D1: v0.12.12's mesh_id in the redeem's preamble too
                r = {**r, "preamble": {**r["preamble"]}}
                if not self.preamble_mesh_id.get("redeem", True):
                    r["preamble"].pop("mesh_id", None)
                elif "redeem" in self.mesh_id_on:
                    r["preamble"]["mesh_id"] = self.mesh_id_on["redeem"]
                else:
                    r["preamble"].setdefault("mesh_id", r.get("mesh_id") or self.mesh)
        return (st, r, *extra)


class TokenStdin:
    """A piped stdin (not a terminal) that holds the provisioning token as the setup command pipes it."""

    def __init__(self, text: str = TOKEN + "\n"):
        self.text = text
        self.reads = 0
        self.sizes: list = []   # each readline's size bound (-1: unbounded)

    def isatty(self):
        return False

    def readline(self, n=-1):
        self.reads += 1
        self.sizes.append(n)
        return self.text

    def close(self):
        pass
