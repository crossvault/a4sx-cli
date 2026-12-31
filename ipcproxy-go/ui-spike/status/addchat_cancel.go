package status

import (
	"context"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/ccattach"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
)

// Taking back "Add a chat" while its approval is still open. a4sx's own waiting process adds the chat only while the
// session's claim status names its claim (internal/attachcmd, claimCurrent) and gives the new key back otherwise. So
// the app takes away exactly that status. Programs that only fetch messages when asked don't have that check.

const (
	TextAddChatStopped    = "Stopped. If somebody still approves the request, this chat isn't added."
	TextAddChatNotStopped = "Couldn't stop the request. Until it expires it can still be approved, and this chat is then added to the mesh."
	TextAddChatWasAdded   = "The request was already approved. This chat is in the mesh."
)

// CancelAddChatResult is the answer of CancelAddChat. OK: the claim can't add the chat any more.
type CancelAddChatResult struct {
	OK      bool   `json:"ok"`
	Added   bool   `json:"added,omitempty"`
	Status  string `json:"status"`
	Summary string `json:"summary"`
}

var (
	addChatDropClaim    = ccattach.DropClaimStatus // vars for the tests
	addChatCancelSettle = 1500 * time.Millisecond
)

func claimOfURL(u string) string {
	u = strings.TrimSpace(u)
	i := strings.LastIndex(u, "#")
	if i < 0 {
		return ""
	}
	return u[i+1:]
}

// addChatCanStop: a4sx's waiting process looks at the claim status of this session before it adds the chat.
func addChatCanStop(harness, sessionID string) bool {
	h := strings.ToLower(strings.TrimSpace(harness))
	if ValidateSessionID(strings.TrimSpace(sessionID)) != nil || h == "claude-desktop" {
		return false
	}
	if _, pull := pullAttachCLIHarness(h); pull {
		return false
	}
	return h == "" || IsAgyHarness(h) || IsClaudeHarness(h)
}

// waitingClaim is the claim this session waits for, or "".
func waitingClaim(sessionID string) string {
	c, err := ccattach.ReadClaimStatusSure(sessionID)
	if err != nil || cli.GetStr(c, "state") != ActionStatusApproveInBrowser {
		return ""
	}
	return claimOfURL(cli.GetStr(c, "verification_url"))
}

func boundInstance(sessionID string) string {
	b, _ := ccattach.ReadBindings(ccattach.Root()).Sessions.Get(sessionID)
	o, _ := b.(cli.Obj)
	return cli.GetStr(o, "instance_id")
}

// askedFor is, per claim, the cell its session had when the app asked for it. A Cancel compares with that: by the time of the
// Cancel a4sx may already have bound the session to the new cell.
var (
	askedForMu sync.Mutex
	askedFor   = map[string]string{}
)

func rememberAsked(claim, instance string) {
	if claim == "" {
		return
	}
	askedForMu.Lock()
	defer askedForMu.Unlock()
	if _, ok := askedFor[claim]; ok {
		return
	}
	if len(askedFor) > 200 {
		clear(askedFor)
	}
	askedFor[claim] = instance
}

func boundWhenAsked(claim, sessionID string) string {
	askedForMu.Lock()
	defer askedForMu.Unlock()
	if instance, ok := askedFor[claim]; ok {
		return instance
	}
	return boundInstance(sessionID)
}

// AttachChat is AttachSessionToMesh for a click that can be cancelled: it remembers what the session was before, and stops
// a request that a4sx had already sent when the person pressed Cancel.
func (r *ActionRunner) AttachChat(ctx context.Context, pid, sessionID, harness, meshID, cellName string) ActionResult {
	sid := strings.TrimSpace(sessionID)
	if !addChatCanStop(harness, sid) {
		return r.AttachSessionToMesh(ctx, pid, sessionID, harness, meshID, cellName)
	}
	claim, instance := waitingClaim(sid), boundInstance(sid)
	res := r.AttachSessionToMesh(ctx, pid, sessionID, harness, meshID, cellName)
	now := waitingClaim(sid)
	if now != claim {
		rememberAsked(now, instance)
	}
	if u, _ := res.Data["verification_url"].(string); u != "" {
		rememberAsked(claimOfURL(u), instance)
	}
	if now != "" && now != claim && !res.OK && res.Status != ActionStatusApproveInBrowser {
		cancelAddChatClaim(harness, sid, now)
	}
	addChatGaveUp(ctx, harness, sid, claim)
	return res
}

// CancelAddChat stops the claim behind verifyURL from adding the chat sessionID.
func CancelAddChat(harness, sessionID, verifyURL string) CancelAddChatResult {
	return cancelAddChatClaim(harness, sessionID, claimOfURL(verifyURL))
}

func cancelAddChatClaim(harness, sessionID, claim string) CancelAddChatResult {
	no := CancelAddChatResult{Status: ActionStatusError, Summary: TextAddChatNotStopped}
	sessionID = strings.TrimSpace(sessionID)
	if claim == "" || !addChatCanStop(harness, sessionID) {
		return no
	}
	added := CancelAddChatResult{Added: true, Status: ActionStatusOK, Summary: TextAddChatWasAdded}
	before := boundWhenAsked(claim, sessionID)
	path, err := ccattach.ClaimStatusPath(sessionID)
	if err != nil {
		return no
	}
	lock, err := cli.Lock(filepath.Join(filepath.Dir(path), "claims.lock"))
	if err != nil {
		return no
	}
	c, err := ccattach.ReadClaimStatusSure(sessionID)
	ours := claimOfURL(cli.GetStr(c, "verification_url")) == claim
	state := cli.GetStr(c, "state")
	if err == nil && ours && state == ActionStatusApproveInBrowser {
		err = addChatDropClaim(sessionID)
		if err != nil && waitingClaim(sessionID) == "" { // marked as ended: that counts as well
			err = nil
		}
	}
	lock.Unlock()
	if err != nil {
		return no
	}
	if ours && state == "attached" {
		return added
	}
	// An approval that came a moment earlier may just be adding the chat: look before saying that it is stopped.
	for end := time.Now().Add(addChatCancelSettle); ; time.Sleep(100 * time.Millisecond) {
		if now := boundInstance(sessionID); now != "" && now != before {
			return added
		}
		if time.Now().After(end) {
			return CancelAddChatResult{OK: true, Status: ActionStatusOK, Summary: TextAddChatStopped}
		}
	}
}

// addChatGaveUp: the person pressed Cancel while a4sx was still asking for the approval. A request that a4sx had
// already sent for this session by then is stopped too; one that waited before is somebody else's.
func addChatGaveUp(ctx context.Context, harness, sessionID, before string) {
	if ctx.Err() == nil || !addChatCanStop(harness, sessionID) {
		return
	}
	if now := waitingClaim(sessionID); now != "" && now != before {
		cancelAddChatClaim(harness, sessionID, now)
	}
}
