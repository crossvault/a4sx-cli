package cli

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
)

// Spec is one subcommand's arguments, as its argparse parser in cli/amdx.py declares them.
type Spec struct {
	Prog  string   // "a4sx mesh list", for the error line
	Bools []string // store_true flags: "--json"
	Vals  []string // flags that take one value: "--protocol"
	Opts  []string // flags whose value is optional (nargs="?", const ""): "--island"
	Pairs []string // flags that take two values (nargs=2): "--explain"
	Pos   []string // positional names, in order; "name?" is optional
}

// Args is a parsed command line.
type Args struct {
	Flags    map[string]bool
	Vals     map[string]*string
	Pairs    map[string]*[2]string
	Pos      map[string]*string
	PosLists map[string][]string
}

// Bool is a store_true flag.
func (a *Args) Bool(name string) bool { return a.Flags[name] }

// Val is a value flag (nil: not given).
func (a *Args) Val(name string) *string { return a.Vals[name] }

// Pair is a two-value flag (nil: not given).
func (a *Args) Pair(name string) *[2]string { return a.Pairs[name] }

// P is a positional (nil: not given).
func (a *Args) P(name string) *string { return a.Pos[name] }

// PList is a variadic positional ("name*").
func (a *Args) PList(name string) []string { return a.PosLists[name] }

// UsageError is argparse's error: "<prog>: error: <msg>" on stderr, exit 2.
type UsageError struct{ Prog, Msg string }

func (e *UsageError) Error() string { return ScrubSecrets(e.Prog + ": error: " + e.Msg) }

// Parse parses argv against spec the way argparse does for these parsers: long options by their full name or a
// unique prefix (allow_abbrev), `--flag=value` or `--flag value`, `--` ends the options, positionals in order.
func Parse(spec Spec, argv []string) (*Args, error) {
	a := &Args{Flags: map[string]bool{}, Vals: map[string]*string{}, Pairs: map[string]*[2]string{}, Pos: map[string]*string{}, PosLists: map[string][]string{}}
	all := append(append(append(append([]string{}, spec.Bools...), spec.Vals...), spec.Opts...), spec.Pairs...)
	isBool, isOpt, isPair := map[string]bool{}, map[string]bool{}, map[string]bool{}
	for _, b := range spec.Bools {
		isBool[b] = true
	}
	for _, o := range spec.Opts {
		isOpt[o] = true
	}
	for _, p := range spec.Pairs {
		isPair[p] = true
	}
	var pos, extra []string
	onlyPos := false
	isValTok := func(tok string) bool {
		return !strings.HasPrefix(tok, "-") || tok == "-" || negNumRE.MatchString(tok)
	}
	for i := 0; i < len(argv); i++ {
		t := argv[i]
		if onlyPos || t == "-" || !strings.HasPrefix(t, "-") || negNumRE.MatchString(t) {
			pos = append(pos, t)
			continue
		}
		if t == "--" {
			onlyPos = true
			continue
		}
		name, val, hasVal := t, "", false
		if j := strings.IndexByte(t, '='); j >= 0 && strings.HasPrefix(t, "--") {
			name, val, hasVal = t[:j], t[j+1:], true
		}
		full, err := match(spec.Prog, all, name)
		if err != nil {
			return nil, err
		}
		if full == "" {
			extra = append(extra, t)
			continue
		}
		if isBool[full] {
			if hasVal {
				return nil, &UsageError{spec.Prog, fmt.Sprintf(ArgPrefixText, full, fmt.Sprintf(ArgIgnoredExplicitText, "'"+val+"'"))}
			}
			a.Flags[full] = true
			continue
		}
		if isPair[full] {
			if hasVal || i+2 >= len(argv) || !isValTok(argv[i+1]) || !isValTok(argv[i+2]) {
				return nil, &UsageError{spec.Prog, fmt.Sprintf(ArgPrefixText, full, fmt.Sprintf(ArgExpectedNText, "2"))}
			}
			pair := [2]string{argv[i+1], argv[i+2]}
			a.Pairs[full] = &pair
			i += 2
			continue
		}
		if !hasVal {
			next := i+1 < len(argv) && isValTok(argv[i+1])
			if !next && isOpt[full] {
				v := "" // nargs="?" with no value: the const
				a.Vals[full] = &v
				continue
			}
			if !next {
				return nil, &UsageError{spec.Prog, fmt.Sprintf(ArgPrefixText, full, ArgExpectedOneText)}
			}
			i++
			val = argv[i]
		}
		v := val
		a.Vals[full] = &v
	}
	n := 0
	for idx, p := range spec.Pos {
		if strings.HasSuffix(p, "*") {
			name := strings.TrimSuffix(p, "*")
			a.PosLists[name] = append([]string{}, pos[n:]...)
			n = len(pos)
			continue
		}
		name := strings.TrimSuffix(p, "?")
		if n < len(pos) {
			v := pos[n]
			a.Pos[name] = &v
			n++
		} else if !strings.HasSuffix(p, "?") {
			var missing []string
			for _, q := range spec.Pos[idx:] {
				if !strings.HasSuffix(q, "?") && !strings.HasSuffix(q, "*") {
					missing = append(missing, q)
				}
			}
			return nil, &UsageError{spec.Prog, fmt.Sprintf(ArgRequiredText, strings.Join(missing, ", "))}
		}
	}
	extra = append(extra, pos[n:]...)
	if len(extra) > 0 {
		// argparse raises it from the top parser (parse_args), so its prog is the program's, not the subcommand's
		return nil, &UsageError{Prog, fmt.Sprintf(ArgUnrecognizedText, strings.Join(extra, " "))}
	}
	return a, nil
}

// negNumRE is argparse's _negative_number_matcher: with no option that looks like a negative number, "-1" is a
// positional.
var negNumRE = regexp.MustCompile(`^-\d+$|^-\d*\.\d+$`)

func match(prog string, all []string, name string) (string, error) {
	for _, f := range all {
		if f == name {
			return f, nil
		}
	}
	if !strings.HasPrefix(name, "--") {
		return "", nil
	}
	var hits []string
	for _, f := range all {
		if strings.HasPrefix(f, name) {
			hits = append(hits, f)
		}
	}
	sort.Strings(hits)
	switch len(hits) {
	case 0:
		return "", nil
	case 1:
		return hits[0], nil
	}
	return "", &UsageError{prog, fmt.Sprintf(ArgAmbiguousText, name, strings.Join(hits, ", "))}
}
