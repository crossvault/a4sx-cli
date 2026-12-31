package attachcmd

import (
	"sort"
	"unicode/utf8"
)

const (
	hangulSBase  = 0xAC00
	hangulLBase  = 0x1100
	hangulVBase  = 0x1161
	hangulTBase  = 0x11A7
	hangulLCount = 19
	hangulVCount = 21
	hangulTCount = 28
	hangulNCount = hangulVCount * hangulTCount // 588
	hangulSCount = hangulLCount * hangulNCount // 11172
)

func nfcCCC(r rune) uint8 {
	if r < 0x0300 {
		return 0
	}
	i := sort.Search(len(nfcCCCTable), func(i int) bool { return nfcCCCTable[i].r >= r })
	if i < len(nfcCCCTable) && nfcCCCTable[i].r == r {
		return nfcCCCTable[i].c
	}
	return 0
}

func nfcDecomposeRune(r rune, dst *[]rune) {
	if sIdx := r - hangulSBase; sIdx >= 0 && sIdx < hangulSCount {
		l := hangulLBase + sIdx/hangulNCount
		v := hangulVBase + (sIdx%hangulNCount)/hangulTCount
		t := hangulTBase + sIdx%hangulTCount
		*dst = append(*dst, l, v)
		if t != hangulTBase {
			*dst = append(*dst, t)
		}
		return
	}
	if r >= 0x00C0 {
		i := sort.Search(len(nfcDecompTable), func(i int) bool { return nfcDecompTable[i].r >= r })
		if i < len(nfcDecompTable) && nfcDecompTable[i].r == r {
			e := nfcDecompTable[i]
			nfcDecomposeRune(e.d1, dst)
			if e.d2 != 0 {
				nfcDecomposeRune(e.d2, dst)
			}
			return
		}
	}
	*dst = append(*dst, r)
}

func nfcComposePair(a, b rune) (rune, bool) {
	// Hangul L + V -> LV
	if lIdx := a - hangulLBase; lIdx >= 0 && lIdx < hangulLCount {
		if vIdx := b - hangulVBase; vIdx >= 0 && vIdx < hangulVCount {
			return hangulSBase + (lIdx*hangulVCount+vIdx)*hangulTCount, true
		}
	}
	// Hangul LV + T -> LVT
	if sIdx := a - hangulSBase; sIdx >= 0 && sIdx < hangulSCount && sIdx%hangulTCount == 0 {
		if tIdx := b - hangulTBase; tIdx > 0 && tIdx < hangulTCount {
			return a + tIdx, true
		}
	}
	i := sort.Search(len(nfcComposeTable), func(i int) bool {
		e := nfcComposeTable[i]
		return e.a > a || (e.a == a && e.b >= b)
	})
	if i < len(nfcComposeTable) && nfcComposeTable[i].a == a && nfcComposeTable[i].b == b {
		return nfcComposeTable[i].c, true
	}
	return 0, false
}

// normalizeNFC normalizes s to Unicode Normalization Form C (UAX #15), matching Python's unicodedata.normalize("NFC", s).
func normalizeNFC(s string) string {
	ascii := true
	for i := 0; i < len(s); i++ {
		if s[i] >= utf8.RuneSelf {
			ascii = false
			break
		}
	}
	if ascii {
		return s
	}
	// 1. Canonical decomposition (NFD)
	nfd := make([]rune, 0, len(s))
	for _, r := range s {
		nfcDecomposeRune(r, &nfd)
	}
	// 2. Canonical ordering (stable insertion sort on combining sequences)
	for i := 0; i < len(nfd); {
		if nfcCCC(nfd[i]) == 0 {
			i++
			continue
		}
		j := i + 1
		for j < len(nfd) && nfcCCC(nfd[j]) != 0 {
			j++
		}
		for k := i + 1; k < j; k++ {
			cur := nfd[k]
			curC := nfcCCC(cur)
			m := k - 1
			for m >= i && nfcCCC(nfd[m]) > curC {
				nfd[m+1] = nfd[m]
				m--
			}
			nfd[m+1] = cur
		}
		i = j
	}
	// 3. Canonical composition
	out := make([]rune, 0, len(nfd))
	lastStarter := -1
	lastCCC := uint8(0)
	for _, ch := range nfd {
		c := nfcCCC(ch)
		if lastStarter >= 0 && (lastCCC < c || lastCCC == 0) {
			if comp, ok := nfcComposePair(out[lastStarter], ch); ok {
				out[lastStarter] = comp
				continue
			}
		}
		if c == 0 {
			lastStarter = len(out)
			lastCCC = 0
		} else {
			lastCCC = c
		}
		out = append(out, ch)
	}
	return string(out)
}
