package proxy

import (
	"regexp"
	"strconv"
	"strings"
	"unicode"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/harness"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pyjson"
)

const (
	noticeShortLineMax = 150 // ipc_proxy.py NOTICE_SHORT_LINE_MAX: a watch line is shorter than this
	shortNameMin       = 4   // ipc_proxy.py SHORT_NAME_MIN
)

var (
	shortUntilRe = regexp.MustCompile(`\A[0-9]{4}-([0-9]{2})-([0-9]{2}) ([0-9]{2}:[0-9]{2})\z`)
	shortBreakRe = regexp.MustCompile(`[\n\t]+`)
)

// nameParts is _name_parts: name in pieces that are never cut: a character with what belongs to it (marks, joiners,
// tag characters, emoji modifiers, the second half of a flag).
func nameParts(name string) [][]rune {
	flag := func(r rune) bool { return r >= 0x1F1E6 && r <= 0x1F1FF }
	var out [][]rune
	for _, r := range name {
		if n := len(out); n > 0 {
			last := out[n-1]
			if unicode.IsMark(r) || r == 0x200D || (r >= 0x1F3FB && r <= 0x1F3FF) || (r >= 0xE0020 && r <= 0xE007F) ||
				last[len(last)-1] == 0x200D || (flag(r) && len(last) == 1 && flag(last[0])) {
				out[n-1] = append(last, r)
				continue
			}
		}
		out = append(out, []rune{r})
	}
	return out
}

func joinParts(parts [][]rune) string {
	var b strings.Builder
	for _, p := range parts {
		b.WriteString(string(p))
	}
	return b.String()
}

// shortNotice is short_notice: ShortNotices[form] about the cell peer, or "" when there is none or its line can't be
// short enough. until: as in the full text ("14:05", "2026-12-25 14:05"); ttlS: the mesh's time limit. The name is
// cleaned like the full text, on one line and without «», then shortened in the middle, never the words.
func shortNotice(form, peer, until string, ttlS int) string {
	t := ShortNotices[form]
	if t == "" {
		return ""
	}
	if m := shortUntilRe.FindStringSubmatch(until); m != nil {
		month, _ := strconv.Atoi(m[1])
		day, _ := strconv.Atoi(m[2])
		if month >= 1 && month <= len(ShortMonths) {
			until = strconv.Itoa(day) + " " + ShortMonths[month-1] + " " + m[3]
		}
	}
	name := shortBreakRe.ReplaceAllString(harness.HcNormalise(peer), " ")
	name = strings.TrimSpace(strings.NewReplacer("«", "", "»", "").Replace(name))
	if name == "" {
		return ""
	}
	t = strings.ReplaceAll(strings.ReplaceAll(t, "{time}", until), "{ttl}", FmtDur(ttlS))
	line := func(to string) string {
		text := harness.EnvTagNeutral(strings.ReplaceAll(t, "{to}", to))
		o := pyjson.Obj{{K: "type", V: "a4sx.notice"}, {K: "authority", V: "a4sx"}, {K: "text", V: text}}
		if len(pyjson.Compact(o)) < noticeShortLineMax {
			return text
		}
		return ""
	}
	if got := line(name); got != "" {
		return got
	}
	parts := nameParts(name)
	for n := len(parts) - 1; n >= shortNameMin; n-- {
		end := n * 2 / 5
		if got := line(joinParts(parts[:n-end]) + "…" + joinParts(parts[len(parts)-end:])); got != "" {
			return got
		}
	}
	return ""
}

// deliveryShort is the short form of DeliveryTexts[key] about peer, or "".
func deliveryShort(key, peer, until string, ttlS int) string {
	return shortNotice(DeliveryShort[key], peer, until, ttlS)
}

// rcptShort is the short form of RcptText's notice for the same arguments, or "".
func rcptShort(peer, status, detail string) string {
	key := status
	if _, ok := RcptTexts[status+"_"+detail]; detail != "" && ok {
		key = status + "_" + detail
	}
	return shortNotice(RcptShort[key], peer, "", 0)
}
