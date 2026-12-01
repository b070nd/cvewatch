package mcpserver

import (
	"context"
	"errors"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/b070nd/cvewatch/app/src/findingsimport"
	"github.com/b070nd/cvewatch/app/src/model"
	"github.com/b070nd/cvewatch/app/src/ops"
)

type importIn struct {
	Project string `json:"project" jsonschema:"the project the findings belong to; it must exist"`
	Env     string `json:"env,omitempty" jsonschema:"only this environment of the project (default: every environment)"`
	SARIF   string `json:"sarif,omitempty" jsonschema:"the SARIF 2.1.0 document as text"`
	Path    string `json:"path,omitempty" jsonschema:"a SARIF file on the machine the server runs on, instead of sarif"`
}

type importOut struct {
	Added     int      `json:"added"`
	Unchanged int      `json:"unchanged"`
	Reopened  int      `json:"reopened"`
	Closed    int      `json:"closed"`
	AddedIDs  []string `json:"added_ids,omitempty"`
	ReopenIDs []string `json:"reopened_ids,omitempty"`
	ClosedIDs []string `json:"closed_ids,omitempty"`
	Tools     []string `json:"tools,omitempty"`
	Warning   string   `json:"warning,omitempty"`
}

func addImportTool(srv *mcp.Server, s *server) {
	mcp.AddTool(srv, &mcp.Tool{Name: "import_findings", Annotations: &mcp.ToolAnnotations{ReadOnlyHint: false, DestructiveHint: new(false), IdempotentHint: true, OpenWorldHint: new(false)},
		Description: "Import a scanner's SARIF 2.1.0 file as findings of a project (give sarif text or a path). Results become first-party findings that are ranked, owned and alerted like any other. Importing again keeps the status and owner of results still listed, adds new ones, reopens one that returns, and closes as fixed what the file no longer lists. Returns the counts and the ids."}, s.importFindings)
}

func (s *server) importFindings(_ context.Context, _ *mcp.CallToolRequest, in importIn) (*mcp.CallToolResult, importOut, error) {
	var out importOut
	data := []byte(in.SARIF)
	switch {
	case in.SARIF != "" && in.Path != "":
		return nil, out, errors.New("give sarif or path, not both")
	case in.Path != "":
		d, err := findingsimport.Read(in.Path)
		if err != nil {
			return nil, out, err
		}
		data = d
	case in.SARIF == "":
		return nil, out, errors.New("give sarif or path")
	}
	err := s.with(func(sess *ops.Session) error {
		r, err := sess.ImportFindings(in.Project, model.Env(in.Env), data)
		out = importOut{Added: len(r.Added), Unchanged: len(r.Unchanged), Reopened: len(r.Reopened), Closed: len(r.Closed),
			AddedIDs: r.Added, ReopenIDs: r.Reopened, ClosedIDs: r.Closed, Tools: r.Tools, Warning: warningText(r.Warning)}
		return err
	})
	return nil, out, err
}
