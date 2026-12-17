package ops

import (
	"os"
	"regexp"
	"strings"

	"github.com/b070nd/cvewatch/app/src/projectfile"
)

func (s *Session) Locate(project string, matched []string) (string, int) {
	uri := "config/projects/" + project + ".yaml"
	path, err := projectfile.Path(s.projectsDir(), project)
	if err != nil {
		return uri, 1
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return uri, 1
	}
	return uri, techLine(string(data), matched)
}

func techLine(file string, matched []string) int {
	lines := strings.Split(file, "\n")
	for _, m := range matched {
		name, _, _ := strings.Cut(m, " ") // a match reads "php@8.2"; only the name is looked for
		if i := strings.LastIndex(name, "@"); i > 0 {
			name = name[:i]
		}
		if name == "" {
			continue
		}
		q := regexp.QuoteMeta(name)
		// "- name: php", "{name: php}" in a flow list, or the "php: 8.2" key under when@env
		re := regexp.MustCompile(`(?i)(^\s+|[\[{,]\s*|-\s+)(name:\s*["']?` + q + `["']?\s*([,}#]|$)|["']?` + q + `["']?\s*:)`)
		for i, l := range lines {
			if re.MatchString(l) {
				return i + 1
			}
		}
	}
	return 1
}
