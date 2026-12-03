// Package upstream talks to the real MCP server over streamable HTTP.
package upstream

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/example/mcp-policy-gateway/internal/jsonrpc"
)

const (
	maxResponseBytes = 8 << 20
	errorSnippetLen  = 300
)

// Client posts JSON-RPC requests to one MCP endpoint.
type Client struct {
	url  string
	http *http.Client
}

// New builds a client. The URL is the full MCP endpoint (e.g. https://host/mcp).
func New(url string) *Client {
	return &Client{
		url:  url,
		http: &http.Client{Timeout: 30 * time.Second},
	}
}

// Do forwards a request and decodes the JSON-RPC response. Notifications are
// forwarded without decoding a body.
func (c *Client) Do(ctx context.Context, req *jsonrpc.Request) (*jsonrpc.Response, error) {
	body, err := json.Marshal(req)
	if err != nil {
		return nil, fmt.Errorf("encode request: %w", err)
	}

	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, c.url, bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("build request: %w", err)
	}
	httpReq.Header.Set("Content-Type", "application/json")
	httpReq.Header.Set("Accept", "application/json")

	resp, err := c.http.Do(httpReq)
	if err != nil {
		return nil, fmt.Errorf("call upstream: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes))
	if err != nil {
		return nil, fmt.Errorf("read upstream response: %w", err)
	}
	if resp.StatusCode >= 300 {
		return nil, fmt.Errorf("upstream returned %d: %s", resp.StatusCode, snippet(raw))
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		if req.IsNotification() {
			return nil, nil
		}
		return nil, fmt.Errorf("upstream returned an empty body")
	}

	var out jsonrpc.Response
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, fmt.Errorf("decode upstream response: %w", err)
	}
	return &out, nil
}

func snippet(raw []byte) string {
	if len(raw) > errorSnippetLen {
		return string(raw[:errorSnippetLen]) + "..."
	}
	return string(raw)
}
