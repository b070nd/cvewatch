package mcpserver

import (
	"context"
	"encoding/json"
	"log/slog"
	"os"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func TestANewClientGetsTheCurrentProtocolRevision(t *testing.T) {
	cs := connect(t, fixture(t), false)
	if got := cs.InitializeResult().ProtocolVersion; got != "2026-07-28" {
		t.Fatalf("negotiated %q, want 2026-07-28", got)
	}
}

func TestAnOlderClientKeepsItsProtocolRevision(t *testing.T) {
	for _, want := range []string{"2025-11-25", "2025-06-18"} {
		t.Run(want, func(t *testing.T) {
			ctx := context.Background()
			ct, st := mcp.NewInMemoryTransports()
			srv := build(fixture(t), slog.New(slog.NewTextHandler(os.Stderr, nil)), false)
			if _, err := srv.Connect(ctx, st, nil); err != nil {
				t.Fatal(err)
			}
			conn, err := ct.Connect(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			id, _ := jsonrpc.MakeID(float64(1))
			params, _ := json.Marshal(map[string]any{
				"protocolVersion": want,
				"capabilities":    map[string]any{},
				"clientInfo":      map[string]any{"name": "old", "version": "1"},
			})
			if err := conn.Write(ctx, &jsonrpc.Request{ID: id, Method: "initialize", Params: params}); err != nil {
				t.Fatal(err)
			}
			msg, err := conn.Read(ctx)
			if err != nil {
				t.Fatal(err)
			}
			resp, ok := msg.(*jsonrpc.Response)
			if !ok || resp.Error != nil {
				t.Fatalf("initialize answered %#v", msg)
			}
			var res struct {
				ProtocolVersion string `json:"protocolVersion"`
			}
			if err := json.Unmarshal(resp.Result, &res); err != nil {
				t.Fatal(err)
			}
			if res.ProtocolVersion != want {
				t.Fatalf("negotiated %q, want %q", res.ProtocolVersion, want)
			}
		})
	}
}
