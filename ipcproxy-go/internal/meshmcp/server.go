// Package meshmcp provides the shared JSON-RPC 2.0 stdio MCP server and loopback
// attach HTTP client used by both `agy-plugin mcp` and `cc-plugin mcp`.
package meshmcp

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"
	"unicode"
)

const (
	DefaultProtocolVersion = "2025-06-18"
	DefaultServerName      = "a4sx-mesh"
	DefaultServerVersion   = "0.1.0"
	DefaultMaxLineBytes    = 1 << 20
)

// ToolDef describes one MCP tool returned by tools/list.
type ToolDef struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	InputSchema map[string]any `json:"inputSchema"`
}

// ServerConfig configures ServeStdio.
type ServerConfig struct {
	ServerName       string
	Version          string
	MaxLineBytes     int
	UnknownMethodFmt string // optional fmt string with one %s (e.g. "Unknown method: %s"); default "method not found"
	Tools            []ToolDef
	// ListTools, if non-nil, is called on each tools/list request instead of returning static Tools.
	ListTools        func() []ToolDef
	CallTool         func(name string, args map[string]any) (text string, isErr bool)
	CallToolWithMeta func(name string, args map[string]any, meta map[string]any) (text string, isErr bool)
	OnPanic          func(recovered any) string // optional formatter when CallTool panics
	// ReviveProxy, if non-nil, runs asynchronously once when ServeStdio starts (never blocking
	// initialize/tools/list) to revive an exited ipc-proxy. Errors fail open and panics recover.
	ReviveProxy func(ctx context.Context) error
	// OnStart, if non-nil, runs asynchronously once when ServeStdio starts (after ReviveProxy,
	// if set). Its context is bounded by StartTimeout and cancelled when ServeStdio exits;
	// ServeStdio waits for startup hooks to finish before returning.
	OnStart      func(ctx context.Context)
	StartTimeout time.Duration
}

// ServeStdio serves newline-delimited JSON-RPC 2.0 MCP requests from r to w until EOF.
func ServeStdio(r io.Reader, w io.Writer, cfg ServerConfig) error {
	if r == nil {
		return errors.New("nil_reader")
	}
	if w == nil {
		return errors.New("nil_writer")
	}
	if cfg.ServerName == "" {
		cfg.ServerName = DefaultServerName
	}
	if cfg.Version == "" {
		cfg.Version = DefaultServerVersion
	}
	if cfg.MaxLineBytes <= 0 {
		cfg.MaxLineBytes = DefaultMaxLineBytes
	}
	if cfg.ReviveProxy != nil || cfg.OnStart != nil {
		timeout := cfg.StartTimeout
		if timeout <= 0 {
			timeout = DefaultReviveTimeout
		}
		startCtx, cancelStart := context.WithTimeout(context.Background(), timeout)
		startDone := make(chan struct{})
		go func() {
			defer close(startDone)
			if cfg.ReviveProxy != nil {
				_ = runReviveSafe(startCtx, cfg.ReviveProxy)
			}
			if cfg.OnStart != nil {
				defer func() { _ = recover() }()
				cfg.OnStart(startCtx)
			}
		}()
		defer func() {
			cancelStart()
			<-startDone
		}()
	}
	br := bufio.NewReaderSize(r, 64*1024)
	for {
		var line []byte
		tooLong, rerr := false, error(nil)
		for {
			frag, err := br.ReadSlice('\n')
			if !tooLong && len(line)+len(frag) > cfg.MaxLineBytes {
				tooLong, line = true, nil
			} else if !tooLong {
				line = append(line, frag...)
			}
			if !errors.Is(err, bufio.ErrBufferFull) {
				rerr = err
				break
			}
		}
		if !tooLong {
			if resp := handleRPCBytes(bytes.TrimSpace(line), cfg); resp != nil {
				b, err := json.Marshal(resp)
				if err != nil {
					return err
				}
				if _, werr := w.Write(append(b, '\n')); werr != nil {
					return werr
				}
			}
		}
		if rerr != nil {
			if errors.Is(rerr, io.EOF) {
				return nil
			}
			return rerr
		}
	}
}

func safeCallTool(cfg ServerConfig, name string, args map[string]any, meta map[string]any) (text string, isErr bool) {
	if cfg.CallToolWithMeta == nil && cfg.CallTool == nil {
		return "unknown_tool", true
	}
	defer func() {
		if r := recover(); r != nil {
			isErr = true
			if cfg.OnPanic != nil {
				text = cfg.OnPanic(r)
			} else {
				text = "internal_error"
			}
		}
	}()
	if cfg.CallToolWithMeta != nil {
		return cfg.CallToolWithMeta(name, args, meta)
	}
	return cfg.CallTool(name, args)
}

func sanitizeMethodName(s string) string {
	const maxRunes = 128
	var b strings.Builder
	n := 0
	for _, r := range s {
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f) || !unicode.IsPrint(r) || unicode.Is(unicode.Cf, r) {
			continue
		}
		b.WriteRune(r)
		n++
		if n >= maxRunes {
			break
		}
	}
	return b.String()
}

func handleRPCBytes(trimmed []byte, cfg ServerConfig) map[string]any {
	if len(trimmed) == 0 {
		return nil
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()
	var req map[string]any
	if err := dec.Decode(&req); err != nil || req == nil {
		return nil // unparsable or non-object lines are silently ignored (matching Python & agy)
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return nil
	}
	id, hasID := req["id"]
	if !hasID {
		return nil // notifications (including notifications/initialized) receive no reply
	}
	method, _ := req["method"].(string)
	params, _ := req["params"].(map[string]any)
	switch method {
	case "initialize":
		pv, _ := params["protocolVersion"].(string)
		if pv == "" {
			pv = DefaultProtocolVersion
		}
		return map[string]any{
			"jsonrpc": "2.0",
			"id":      id,
			"result": map[string]any{
				"protocolVersion": pv,
				"capabilities":    map[string]any{"tools": map[string]any{}},
				"serverInfo":      map[string]any{"name": cfg.ServerName, "version": cfg.Version},
			},
		}
	case "ping":
		return map[string]any{"jsonrpc": "2.0", "id": id, "result": map[string]any{}}
	case "tools/list":
		var tools []ToolDef
		if cfg.ListTools != nil {
			tools = cfg.ListTools()
		} else {
			tools = cfg.Tools
		}
		if tools == nil {
			tools = []ToolDef{}
		}
		return map[string]any{"jsonrpc": "2.0", "id": id, "result": map[string]any{"tools": tools}}
	case "tools/call":
		name, _ := params["name"].(string)
		var args map[string]any
		if rawArgs, hasArgs := params["arguments"]; hasArgs && rawArgs != nil {
			m, ok := rawArgs.(map[string]any)
			if !ok {
				return map[string]any{
					"jsonrpc": "2.0",
					"id":      id,
					"error":   map[string]any{"code": -32602, "message": "invalid params"},
				}
			}
			args = m
		}
		if args == nil {
			args = map[string]any{}
		}
		var meta map[string]any
		if rawMeta, hasMeta := params["_meta"]; hasMeta && rawMeta != nil {
			if m, ok := rawMeta.(map[string]any); ok {
				meta = m
			}
		}
		text, isErr := safeCallTool(cfg, name, args, meta)
		return map[string]any{
			"jsonrpc": "2.0",
			"id":      id,
			"result": map[string]any{
				"content": []map[string]any{{"type": "text", "text": text}},
				"isError": isErr,
			},
		}
	}
	msg := "method not found"
	if cfg.UnknownMethodFmt != "" {
		msg = fmt.Sprintf(cfg.UnknownMethodFmt, sanitizeMethodName(method))
	}
	return map[string]any{
		"jsonrpc": "2.0",
		"id":      id,
		"error":   map[string]any{"code": -32601, "message": msg},
	}
}
