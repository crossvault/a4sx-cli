package main

import (
	"fmt"
	"strings"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
)

func init() {
	register("docs", docsCmd)
}

type docsTopic struct {
	name    string
	slug    string
	summary string
}

var docsTopicOrder = []docsTopic{
	{name: "launch", slug: "cli", summary: cli.DocsSummaryLaunch},
	{name: "mesh", slug: "meshes", summary: cli.DocsSummaryMesh},
	{name: "router", slug: "fleet-router", summary: cli.DocsSummaryRouter},
	{name: "library", slug: "session-library", summary: cli.DocsSummaryLibrary},
	{name: "connect", slug: "connect", summary: cli.DocsSummaryConnect},
	{name: "uninstall", slug: "cli", summary: cli.DocsSummaryUninstall},
}

var docsAliases = map[string]string{
	"remove":        "uninstall",
	"cell":          "mesh",
	"cells":         "mesh",
	"meshes":        "mesh",
	"profile":       "launch",
	"profiles":      "launch",
	"local-login":   "launch",
	"routers":       "router",
	"router-config": "router",
	"byo":           "router",
	"subscription":  "router",
	"push":          "library",
	"publish":       "library",
	"sell":          "library",
	"mcp":           "connect",
	"agent":         "connect",
}

func docsURL(slug string) string {
	return fmt.Sprintf(cli.DocsURLText, cli.PublicDomain, slug)
}

func docsCmd(s cli.Streams, argv []string) (int, error) {
	a, err := cli.Parse(cli.Spec{
		Prog: cli.Prog + " docs",
		Pos:  []string{"topic?"},
	}, argv)
	if err != nil {
		return 0, err
	}

	p := a.P("topic")
	if p == nil {
		fmt.Fprintln(s.Out, cli.Format(cli.DocsListHeader, "prog", cli.Prog))
		width := 0
		for _, t := range docsTopicOrder {
			if len(t.name) > width {
				width = len(t.name)
			}
		}
		width += 2
		for _, t := range docsTopicOrder {
			fmt.Fprintf(s.Out, "  %-*s%s\n", width, t.name, docsURL(t.slug))
		}
		return 0, nil
	}
	raw := strings.ToLower(strings.TrimSpace(*p))

	if canonical, ok := docsAliases[raw]; ok {
		raw = canonical
	}
	for _, t := range docsTopicOrder {
		if t.name == raw {
			fmt.Fprintln(s.Out, t.summary)
			fmt.Fprintf(s.Out, "Docs: %s\n", docsURL(t.slug))
			return 0, nil
		}
	}

	names := make([]string, 0, len(docsTopicOrder))
	for _, t := range docsTopicOrder {
		names = append(names, t.name)
	}
	fmt.Fprintln(s.Err, cli.Format(cli.DocsUnknownTopic,
		"prog", cli.Prog,
		"topic", cli.Clean(raw, 40),
		"topics", strings.Join(names, ", "),
	))
	return 2, nil
}
