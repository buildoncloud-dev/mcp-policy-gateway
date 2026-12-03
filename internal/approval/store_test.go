package approval

import (
	"errors"
	"testing"
	"time"
)

func newTestStore(t *testing.T, ttl time.Duration) *Store {
	t.Helper()
	store, err := NewStore(t.TempDir(), ttl, []byte("test-key"))
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	return store
}

func TestDecideIssuesTokenBoundToAgentToolAndArguments(t *testing.T) {
	store := newTestStore(t, time.Minute)
	hash := HashArgs(map[string]any{"namespace": "default", "name": "web-1"})

	rec, err := store.Create(Request{
		AgentID:       "agent-a",
		Tool:          "k8s_delete_pod",
		ArgumentsHash: hash,
		Reasons:       []string{"approval_required"},
	})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}

	// Validate returns (Request, error).
	if _, err := store.Validate(rec.ID, "v1.0.bogus", "agent-a", "k8s_delete_pod", hash); !errors.Is(err, ErrNotApproved) {
		t.Fatalf("pending request must not validate, got %v", err)
	}

	decided, grant, err := store.Decide(rec.ID, "alice", true)
	if err != nil {
		t.Fatalf("Decide: %v", err)
	}
	if decided.Status != StatusApproved {
		t.Fatalf("status = %q, want approved", decided.Status)
	}
	if grant == "" {
		t.Fatal("approval returned an empty grant")
	}
	if _, err := store.Validate(rec.ID, grant, "agent-a", "k8s_delete_pod", hash); err != nil {
		t.Fatalf("valid grant rejected: %v", err)
	}

	// Same grant, different arguments: this is the replay we must stop.
	otherHash := HashArgs(map[string]any{"namespace": "default", "name": "api-2"})
	if _, err := store.Validate(rec.ID, grant, "agent-a", "k8s_delete_pod", otherHash); !errors.Is(err, ErrBadToken) {
		t.Fatalf("grant accepted for different arguments: %v", err)
	}

	// Same grant, different agent.
	if _, err := store.Validate(rec.ID, grant, "agent-b", "k8s_delete_pod", hash); !errors.Is(err, ErrBadToken) {
		t.Fatalf("grant accepted for a different agent: %v", err)
	}

	// Tampered grant.
	if _, err := store.Validate(rec.ID, grant+"x", "agent-a", "k8s_delete_pod", hash); !errors.Is(err, ErrBadToken) {
		t.Fatalf("tampered grant accepted: %v", err)
	}
}

func TestExpiredRequestCannotBeApprovedOrUsed(t *testing.T) {
	store := newTestStore(t, 20*time.Millisecond)
	rec, err := store.Create(Request{AgentID: "agent-a", Tool: "k8s_apply_deployment", ArgumentsHash: "abc"})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}

	time.Sleep(60 * time.Millisecond)

	if _, _, err := store.Decide(rec.ID, "alice", true); !errors.Is(err, ErrExpired) {
		t.Fatalf("expected ErrExpired when approving, got %v", err)
	}
	if _, err := store.Get(rec.ID); !errors.Is(err, ErrExpired) {
		t.Fatalf("expected ErrExpired from Get, got %v", err)
	}
}

func TestDeniedRequestCannotBeUsed(t *testing.T) {
	store := newTestStore(t, time.Minute)
	rec, err := store.Create(Request{AgentID: "agent-a", Tool: "k8s_delete_pod", ArgumentsHash: "abc"})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}

	if _, _, err := store.Decide(rec.ID, "alice", false); err != nil {
		t.Fatalf("Decide(deny): %v", err)
	}
	if _, err := store.Validate(rec.ID, "v1.0.x", "agent-a", "k8s_delete_pod", "abc"); !errors.Is(err, ErrDenied) {
		t.Fatalf("denied request must not validate, got %v", err)
	}
}

func TestCountPendingTracksOnlyOpenRequests(t *testing.T) {
	store := newTestStore(t, time.Minute)
	for i := 0; i < 2; i++ {
		if _, err := store.Create(Request{AgentID: "agent-a", Tool: "k8s_delete_pod", ArgumentsHash: "abc"}); err != nil {
			t.Fatalf("Create: %v", err)
		}
	}
	third, err := store.Create(Request{AgentID: "agent-a", Tool: "k8s_apply_deployment", ArgumentsHash: "def"})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if _, _, err := store.Decide(third.ID, "alice", true); err != nil {
		t.Fatalf("Decide: %v", err)
	}

	pending, err := store.CountPending()
	if err != nil {
		t.Fatalf("CountPending: %v", err)
	}
	if pending != 2 {
		t.Fatalf("pending = %d, want 2", pending)
	}
}

func TestIDsAreNotPathTraversable(t *testing.T) {
	store := newTestStore(t, time.Minute)
	if _, err := store.Get("../../etc/passwd"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound for a path-like id, got %v", err)
	}
	// Decide returns (Request, token, error).
	if _, _, err := store.Decide("ap_../../x", "alice", true); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound for a path-like id, got %v", err)
	}
}
