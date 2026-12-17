package main

import (
	"errors"
	"flag"
	"fmt"
	"strings"

	"github.com/b070nd/cvewatch/app/src/findingsimport"
	"github.com/b070nd/cvewatch/app/src/model"
	"github.com/b070nd/cvewatch/app/src/ops"
)

func importCmd(s *ops.Session, args []string) error {
	fs := flag.NewFlagSet("import-findings", flag.ContinueOnError)
	project := fs.String("project", "", "the project the findings belong to")
	env := fs.String("env", "", "only this environment (default: every environment of the project)")
	var file string
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		file, args = args[0], args[1:]
	}
	if err := fs.Parse(args); err != nil {
		return err
	}
	if file == "" && fs.NArg() > 0 {
		file = fs.Arg(0)
	}
	if file == "" || fs.NArg() > 1 {
		return errors.New("usage: import-findings -project NAME [-env ENV] FILE.sarif")
	}
	data, err := findingsimport.Read(file)
	if err != nil {
		return err
	}
	out, err := s.ImportFindings(*project, model.Env(*env), data)
	if err != nil {
		return err
	}
	fmt.Printf("%s from %s: %s\n", *project, strings.Join(out.Tools, ", "), out.Summary())
	return reportWarning(out.Warning)
}
