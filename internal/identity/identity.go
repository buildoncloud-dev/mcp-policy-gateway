// Package identity extracts the calling agent's identity from transport
// metadata. In production this would come from a verified workload identity
// (mTLS SPIFFE ID, OIDC token, signed request); the POC trusts a header so the
// policy wiring can be demonstrated without an identity provider.
package identity

import (
	"net/http"
	"strings"
)

// Agent is the caller identity used in policy input.
type Agent struct {
	ID        string
	Namespace string
}

// Headers used by the POC.
const (
	HeaderAgentID        = "X-Agent-Id"
	HeaderAgentNamespace = "X-Agent-Namespace"
)

const anonymous = "anonymous"

// FromHeaders builds an Agent from request headers, defaulting to "anonymous".
func FromHeaders(h http.Header) Agent {
	agent := Agent{
		ID:        strings.TrimSpace(h.Get(HeaderAgentID)),
		Namespace: strings.TrimSpace(h.Get(HeaderAgentNamespace)),
	}
	if agent.ID == "" {
		agent.ID = anonymous
	}
	return agent
}
