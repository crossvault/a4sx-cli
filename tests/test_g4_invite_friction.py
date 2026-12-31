"""G4 invite-to-first-message friction regression tests (CLI + Desktop App JS invariants)."""
from __future__ import annotations

from pathlib import Path

import pytest

from cli import amdx

REPO_ROOT = Path(__file__).resolve().parent.parent
SECRET = "a4sx_minv_G4PasteResilience_0123456789"
URL = f"https://session-exchange.com/meshes/invite#{SECRET}"


@pytest.mark.parametrize(
    "raw",
    [
        SECRET,
        URL,
        f'"{URL}"',
        f"'{URL}'",
        f"<{URL}>",
        f"({URL}).",
        f"'{SECRET}'",
        f"`{SECRET}`",
        f"  {URL}  \r\n",
        f"\u201c{URL}\u201d",
        f"\u2018{SECRET}\u2019",
        f"\u2039{URL}\u203a\u2026",
    ],
)
def test_py_cli_invite_secret_accepts_pasted_wrappers(raw: str):
    assert amdx._mesh_invite_secret(raw) == SECRET


@pytest.mark.parametrize(
    "bad",
    [
        "",
        "   ",
        "not-an-invite",
        f"{SECRET}\nextra",
        "a4sx_minv_short",
    ],
)
def test_py_cli_invite_secret_rejects_bad_without_echoing_secret(bad: str):
    with pytest.raises(SystemExit) as exc:
        amdx._mesh_invite_secret(bad)
    assert "G4PasteResilience" not in str(exc.value)


def test_desktop_app_js_g4_friction_eliminations_present():
    app_js = (REPO_ROOT / "ipcproxy-go/ui-spike/assets/app.js").read_text(encoding="utf-8")
    # 1. Auto-preview on paste/input in #modal-join-mesh
    assert "joinMeshAutoTimer" in app_js
    assert "clearJoinMeshAutoPreview()" in app_js
    # 2. Direct next step: auto-open + Add a chat pre-selected to joined mesh when user has 0 cells in it
    assert "maybePromptAddChatAfterJoin(joinedID, joinedName)" in app_js
    assert "openAddChatModal(joinedID, joinedName || \"\")" in app_js
    # 2b. Mode switch clears pending auto-preview timer so hidden preview never races tab switches
    assert "function setJoinMeshMode(mode) {\n  clearJoinMeshAutoPreview();" in app_js
    assert 'joinMeshMode === "invite" && !joinMeshBusy && !$("#modal-join-mesh").hidden' in app_js
    # 3. Hide redundant Mesh dropdown in + Add a chat when user has <= 1 mesh
    assert "if (wrap) wrap.hidden = list.length <= 1;" in app_js
