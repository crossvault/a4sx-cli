package mesh

import "time"

// AttachState is what claude-attach's /v1/status says of mesh mode (cli/ipc_proxy.py AttachEndpoint.mesh_state
// and status): stopped (stop_mode or the shutdown) and why (stopped_why: the publish refusal's reason, else
// stopped_code), registered (MeshMode.started: registered with its token), and noOut (no_out_noticed: the access
// rules give this cell no peer it may message).
func (m *Mode) AttachState() (stopped bool, why string, registered bool, noOut bool) {
	m.mu.Lock()
	stopped, registered = m.stopped, m.registered
	why = m.publishErrReason
	if why == "" {
		why = m.stoppedCode
	}
	m.mu.Unlock()
	m.policyMu.Lock()
	noOut = m.noOutNoticed
	m.policyMu.Unlock()
	return stopped, why, registered, noOut
}

// LastRx returns the timestamp of the most recent frame received on this mesh link (or zero if nil).
func (ml *MeshLink) LastRx() time.Time {
	if ml == nil {
		return time.Time{}
	}
	return ml.lastRx()
}
