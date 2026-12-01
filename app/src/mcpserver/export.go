package mcpserver

import (
	"context"
	"strings"

	"github.com/google/jsonschema-go/jsonschema"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/b070nd/cvewatch/app/src/export"
	"github.com/b070nd/cvewatch/app/src/ops"
)

type exportIn struct {
	listIn
	Format string `json:"format" jsonschema:"export format"`
}

func exportSchema() (*jsonschema.Schema, error) {
	sc, err := jsonschema.For[exportIn](nil)
	if err != nil {
		return nil, err
	}
	for _, f := range export.Formats() {
		sc.Properties["format"].Enum = append(sc.Properties["format"].Enum, f)
	}
	return sc, nil
}

func addExportTool(srv *mcp.Server, s *server) {
	sc, err := exportSchema()
	if err != nil {
		panic(err)
	}
	mcp.AddTool(srv, &mcp.Tool{Name: "export_findings", InputSchema: sc, Annotations: &mcp.ToolAnnotations{ReadOnlyHint: true, DestructiveHint: new(false), IdempotentHint: true, OpenWorldHint: new(false)},
		Description: "Export findings as text: json, csv, md, sarif (SARIF 2.1.0, results point at the project file) or openvex (OpenVEX v0.2.0, one statement per vulnerability and environment). Same filters as list_findings; set include_closed to include fixed, ignored and not-affected environments."}, s.export)
}

func (s *server) export(_ context.Context, _ *mcp.CallToolRequest, in exportIn) (*mcp.CallToolResult, any, error) {
	f, err := ops.ParseTenantFilter(in.MinSeverity, in.Vendor, in.Project, in.Env)
	if err != nil {
		return nil, nil, err
	}
	f.All = in.IncludeUnaffected
	var b strings.Builder
	err = s.withRead(func(sess *ops.Session) error {
		var doc export.Document
		if in.IncludeClosed {
			d, err := sess.Export(f)
			if err != nil {
				return err
			}
			doc = d
		} else {
			issues, err := sess.List(f)
			if err != nil {
				return err
			}
			doc = export.New(issues, sess.Now())
		}
		doc.Locate = sess.Locate
		return export.Write(&b, in.Format, doc)
	})
	if err != nil {
		return nil, nil, err
	}
	return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: b.String()}}}, nil, nil
}
