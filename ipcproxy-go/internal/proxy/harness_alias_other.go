//go:build !windows

package proxy

type winHarnessAlias struct{}

func liveRecStartMatches(r map[string]any, actual string) bool {
	v, ok := r["procStart"].(string)
	return ok && actual == v
}

func (p *Proxy) winHarnessChild() map[string]any {
	return nil
}
