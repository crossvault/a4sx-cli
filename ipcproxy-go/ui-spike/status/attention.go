package status

import (
	"fmt"
	"sort"
	"strings"
)

// Attention item kinds (secret-free: never carry message body or draft text).
const (
	AttentionJoinRequest    = "join_request"
	AttentionPendingCell    = "pending_cell"
	AttentionConfirmation   = "confirmation"
	AttentionClaim          = "claim"
	AttentionWaitingMessage = "waiting_message"
	AttentionWaitingReply   = "waiting_reply"
	AttentionPendingDraft   = "pending_draft"
	AttentionWakeHeld       = "wake_held"
	AttentionStoppedCell    = "stopped_cell"
)

// AttentionItem is one compact, secret-free item waiting for the user across the tray and first page.
type AttentionItem struct {
	Kind   string `json:"kind"`
	ID     string `json:"id"`
	MeshID string `json:"mesh_id,omitempty"`
	Cell   string `json:"cell,omitempty"`
	Peer   string `json:"peer,omitempty"`
	Count  int    `json:"count,omitempty"`
	Label  string `json:"label"`
	Detail string `json:"detail,omitempty"`
}

// AttentionSummary is the single Go-computed attention state shared by the system tray and #view-home.
type AttentionSummary struct {
	JoinRequests    int             `json:"join_requests"`
	PendingCells    int             `json:"pending_cells"`
	Confirmations   int             `json:"confirmations"`
	Claims          int             `json:"claims"`
	WaitingMessages int             `json:"waiting_messages"`
	WaitingReplies  int             `json:"waiting_replies"`
	PendingDrafts   int             `json:"pending_drafts,omitempty"`
	WakeHeld        int             `json:"wake_held,omitempty"`
	StoppedCells    int             `json:"stopped_cells"`
	Total           int             `json:"total"`
	Items           []AttentionItem `json:"items,omitempty"`
	StoppedByUser   []string        `json:"stopped_by_user,omitempty"`
}

// AttentionNav is a one-click navigation target queued from the system tray for the WebView.
type AttentionNav struct {
	Kind   string `json:"kind"`
	ID     string `json:"id,omitempty"`
	MeshID string `json:"mesh_id,omitempty"`
	Cell   string `json:"cell,omitempty"`
	URL    string `json:"url,omitempty"`
}

// ComputeAttention computes the secret-free AttentionSummary for a Snapshot.
// It covers:
//  1. Pending join requests, pending cells, confirmations, and claims from s.Me["needs_you"].
//  2. Waiting messages (unread inbox counts) and #90 waiting-reply counts from reachable local proxies.
//  3. Unexpectedly stopped/crashed/stale local cells, strictly excluding cells stopped by the user.
func ComputeAttention(s Snapshot, a4sxDir string) AttentionSummary {
	var out AttentionSummary
	if !IsSignedIn(s.Me) {
		return out
	}

	// (a) Join requests / approvals from s.Me["needs_you"]
	if me, ok := s.Me.(map[string]any); ok {
		if needs, ok := me["needs_you"].(map[string]any); ok {
			if reqs, ok := needs["requests"].([]any); ok {
				for _, raw := range reqs {
					m, ok := raw.(map[string]any)
					if !ok {
						continue
					}
					if st, _ := m["status"].(string); st != "" && !strings.EqualFold(st, "pending") {
						continue
					}
					rid := firstString(m, "request_id", "id")
					mid := firstString(m, "mesh_id", "mesh")
					who := cleanDisplayField(firstString(m, "requester_name", "display_name", "requester", "handle"))
					label := "1 join request"
					if who != "" {
						label = "Join request. Name they use: “" + quoteMarks.Replace(who) + "”"
					}
					n := 1
					if c, ok := m["count"].(float64); ok && c >= 1 && rid == "" { // the server says only how many, per mesh
						n = int(c)
					}
					if n > 1 {
						label = fmt.Sprintf("%d join requests", n)
					}
					out.JoinRequests += n
					out.Items = append(out.Items, AttentionItem{
						Kind:   AttentionJoinRequest,
						ID:     rid,
						MeshID: mid,
						Count:  n,
						Label:  label,
					})
				}
			}
			if cells, ok := needs["cells_waiting"].([]any); ok {
				for _, raw := range cells {
					m, ok := raw.(map[string]any)
					if !ok {
						continue
					}
					cid := firstString(m, "instance_id", "cell_id", "id", "name")
					cname := cleanDisplayField(firstString(m, "name", "cell", "instance_id"))
					mid := firstString(m, "mesh_id", "mesh")
					label := "Cell waiting for approval"
					if cname != "" {
						label = cname + " waiting for approval"
					}
					out.PendingCells++
					out.Items = append(out.Items, AttentionItem{
						Kind:   AttentionPendingCell,
						ID:     cid,
						MeshID: mid,
						Cell:   cname,
						Count:  1,
						Label:  label,
					})
				}
			}
			if confs, ok := needs["confirmations"].([]any); ok {
				for i, raw := range confs {
					m, _ := raw.(map[string]any)
					id := firstString(m, "id", "code")
					if id == "" {
						id = fmt.Sprintf("conf-%d", i+1)
					}
					u := firstString(m, "url")
					if u != "" && !strings.HasPrefix(strings.ToLower(u), "https://") {
						u = ""
					}
					out.Confirmations++
					out.Items = append(out.Items, AttentionItem{
						Kind:   AttentionConfirmation,
						ID:     id,
						Count:  1,
						Label:  "Confirmation waiting",
						Detail: u,
					})
				}
			}
			switch cl := needs["claims"].(type) {
			case float64:
				if int(cl) > 0 {
					out.Claims = int(cl)
				}
			case int:
				if cl > 0 {
					out.Claims = cl
				}
			case []any:
				out.Claims = len(cl)
			}
			if out.Claims > 0 {
				label := "1 pending claim"
				if out.Claims > 1 {
					label = fmt.Sprintf("%d pending claims", out.Claims)
				}
				out.Items = append(out.Items, AttentionItem{
					Kind:  AttentionClaim,
					ID:    "claims",
					Count: out.Claims,
					Label: label,
				})
			}
		}
	}

	// (b) Waiting messages & #90 waiting-reply counts from reachable local proxies (secret-free: counts + peer only).
	proxyNames := make([]string, 0, len(s.Proxies))
	for name := range s.Proxies {
		proxyNames = append(proxyNames, name)
	}
	sort.Strings(proxyNames)
	for _, name := range proxyNames {
		ps := s.Proxies[name]
		if !ps.Reachable {
			continue
		}
		cellName := ps.Cell
		if cellName == "" {
			cellName = name
		}
		if ps.UnreadCount > 0 {
			out.WaitingMessages += ps.UnreadCount
			label := fmt.Sprintf("1 waiting message in %s", cellName)
			if ps.UnreadCount > 1 {
				label = fmt.Sprintf("%d waiting messages in %s", ps.UnreadCount, cellName)
			}
			out.Items = append(out.Items, AttentionItem{
				Kind:  AttentionWaitingMessage,
				ID:    cellName,
				Cell:  cellName,
				Count: ps.UnreadCount,
				Label: label,
			})
		}
		if ps.WaitingReplyCount > 0 {
			out.WaitingReplies += ps.WaitingReplyCount
			peer := cleanDisplayField(ps.WaitingReplyPeer)
			out.Items = append(out.Items, AttentionItem{
				Kind:  AttentionWaitingReply,
				ID:    cellName,
				Cell:  cellName,
				Peer:  peer,
				Count: ps.WaitingReplyCount,
				Label: "An answer is waiting for your yes.",
			})
		}
		drafts := ps.PendingSendsCount
		if drafts < 0 {
			drafts = 0
		}
		if drafts == 0 && ps.PendingSendApproval {
			drafts = 1
		}
		if drafts > 0 {
			out.PendingDrafts += drafts
			label := "An answer is waiting for your yes."
			if drafts > 1 {
				label = fmt.Sprintf("%d answers waiting in %s", drafts, cellName)
			}
			out.Items = append(out.Items, AttentionItem{
				Kind:  AttentionPendingDraft,
				ID:    cellName,
				Cell:  cellName,
				Count: drafts,
				Label: label,
			})
		}
		if ps.WakeBrake != nil && strings.EqualFold(ps.WakeBrake.State, "slowed") {
			held := 0
			peer := ""
			for _, sp := range ps.WakeBrake.SlowedPeers {
				if !sp.Pending {
					continue
				}
				held++
				if peer == "" {
					peer = cleanDisplayField(sp.Peer)
				}
			}
			if held > 0 {
				out.WakeHeld += held
				label := fmt.Sprintf("1 message held in %s", cellName)
				if held > 1 {
					label = fmt.Sprintf("%d messages held in %s", held, cellName)
				}
				out.Items = append(out.Items, AttentionItem{
					Kind:  AttentionWakeHeld,
					ID:    cellName,
					Cell:  cellName,
					Peer:  peer,
					Count: held,
					Label: label,
				})
			}
		}
	}

	// (c) Unexpectedly stopped / crashed / stale local cells (excludes user-stopped cells).
	proxyByIID := map[string]ProxyStatus{}
	for _, ps := range s.Proxies {
		if ps.InstanceID != "" {
			proxyByIID[ps.InstanceID] = ps
		}
	}
	var stoppedItems []AttentionItem
	if cellsDoc, ok := s.Cells.(map[string]any); ok {
		if list, ok := cellsDoc["cells"].([]any); ok {
			for _, raw := range list {
				cm, ok := raw.(map[string]any)
				if !ok {
					continue
				}
				name := firstString(cm, "name")
				if name == "" {
					continue
				}
				iid := firstString(cm, "instance_id")
				meshID := firstString(cm, "mesh_id", "mesh")
				loc, _ := cm["local"].(map[string]any)
				locState := strings.ToLower(firstString(loc, "state"))
				ps, hasPS := s.Proxies[name]
				if !hasPS && iid != "" {
					ps, hasPS = proxyByIID[iid]
				}
				proxyDead := hasPS && !ps.Reachable && (ps.Error == "stale" || ps.Error == "unreachable" || strings.HasPrefix(ps.Error, "http "))
				if (ps.Reachable && ps.Mesh != "stopped") || (locState == "running" && !proxyDead) {
					continue
				}
				rr := s.RebootRecovery[name]
				hk := strings.ToLower(firstString(cm, "harness_kind", "harness"))
				if hk == "" {
					hk = strings.ToLower(firstString(loc, "harness_kind", "harness"))
				}
				if hk == "cursor" && (rr == RebootRecoveryManual || rr == "" || locState == "detached") {
					continue
				}
				stoppedByUser := rr == RebootRecoveryStoppedByUser || locState == RebootRecoveryStoppedByUser
				if !stoppedByUser && a4sxDir != "" {
					if iid != "" && IsCellStoppedByUser(a4sxDir, iid) {
						stoppedByUser = true
					} else if ps.InstanceID != "" && IsCellStoppedByUser(a4sxDir, ps.InstanceID) {
						stoppedByUser = true
					}
				}
				if stoppedByUser {
					out.StoppedByUser = append(out.StoppedByUser, name)
					continue
				}
				fl := s.Flows[name]
				unexpected := fl.State == "stale" ||
					ps.Error == "stale" ||
					ps.Error == "unreachable" ||
					strings.HasPrefix(ps.Error, "http ") ||
					locState == "stopped" ||
					rr == RebootRecoveryYes
				if !unexpected {
					continue
				}
				stoppedItems = append(stoppedItems, AttentionItem{
					Kind:   AttentionStoppedCell,
					ID:     name,
					MeshID: meshID,
					Cell:   name,
					Count:  1,
					Label:  name + " stopped",
				})
			}
		}
	}
	sort.Strings(out.StoppedByUser)
	sort.Slice(stoppedItems, func(i, j int) bool { return stoppedItems[i].Cell < stoppedItems[j].Cell })
	out.StoppedCells = len(stoppedItems)
	out.Items = append(out.Items, stoppedItems...)

	out.Total = out.JoinRequests + out.PendingCells + out.Confirmations + out.Claims +
		out.WaitingMessages + out.WaitingReplies + out.PendingDrafts + out.WakeHeld + out.StoppedCells
	return out
}

// OverlayLiveProxies returns a shallow copy of s with liveProxies overlaid onto s.Proxies and
// s.Attention recomputed so the system tray reflects unread messages and crashes within seconds.
func OverlayLiveProxies(s Snapshot, liveProxies map[string]ProxyStatus, a4sxDir string) Snapshot {
	if len(liveProxies) == 0 {
		return s
	}
	merged := make(map[string]ProxyStatus, len(s.Proxies)+len(liveProxies))
	for k, v := range s.Proxies {
		merged[k] = v
	}
	for k, v := range liveProxies {
		merged[k] = v
	}
	s.Proxies = merged
	a := ComputeAttention(s, a4sxDir)
	s.Attention = &a
	return s
}

func firstString(m map[string]any, keys ...string) string {
	for _, k := range keys {
		if v, ok := m[k].(string); ok {
			if t := strings.TrimSpace(v); t != "" {
				return t
			}
		}
	}
	return ""
}

// quoteMarks: a name can't end the quotes it stands in (the page's quoteOf).
var quoteMarks = strings.NewReplacer("\"", "'", "“", "'", "”", "'", "„", "'", "‟", "'", "«", "'", "»", "'", "＂", "'")
