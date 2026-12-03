// Package approval implements human-in-the-loop approval for risky tool calls.
//
// A held call is written to a state directory as a JSON record, which the
// `mcp-gateway-approve` CLI reads and flips to approved or denied. The gateway
// and the CLI are separate processes, so the state directory is the handoff
// point; there is no shared database in the POC.
//
// The token handed back to the agent is an HMAC over
// (approval id, agent id, tool name, argument hash, expiry). That binding is the
// point: an approval granted for "delete pod web-1" is worthless for
// "delete pod api-2".
package approval

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// DevKey is used when APPROVAL_HMAC_KEY is unset so the demo runs out of the box.
const DevKey = "dev-only-insecure-approval-key"

// Record statuses.
const (
	StatusPending  = "pending"
	StatusApproved = "approved"
	StatusDenied   = "denied"
)

var (
	ErrNotFound    = errors.New("approval request not found")
	ErrExpired     = errors.New("approval request expired")
	ErrNotApproved = errors.New("approval not granted")
	ErrDenied      = errors.New("approval denied by operator")
	ErrBadToken    = errors.New("approval token invalid for this agent, tool or arguments")
)

// Request is a held tool call.
type Request struct {
	ID             string     `json:"id"`
	AgentID        string     `json:"agent_id"`
	AgentNamespace string     `json:"agent_namespace,omitempty"`
	Tool           string     `json:"tool"`
	ArgumentsHash  string     `json:"arguments_hash"`
	Reasons        []string   `json:"reasons"`
	Status         string     `json:"status"`
	Approver       string     `json:"approver,omitempty"`
	CreatedAt      time.Time  `json:"created_at"`
	ExpiresAt      time.Time  `json:"expires_at"`
	DecidedAt      *time.Time `json:"decided_at,omitempty"`
	TokenExpiresAt time.Time  `json:"token_expires_at,omitempty"`
}

// Store persists approval requests under a directory.
type Store struct {
	dir string
	ttl time.Duration
	key []byte
	mu  sync.Mutex
}

// NewStore creates the state directory if needed.
func NewStore(dir string, ttl time.Duration, key []byte) (*Store, error) {
	if strings.TrimSpace(dir) == "" {
		return nil, errors.New("approval store: state directory is required")
	}
	if len(key) == 0 {
		return nil, errors.New("approval store: hmac key is required")
	}
	if ttl <= 0 {
		ttl = 15 * time.Minute
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("approval store: %w", err)
	}
	return &Store{dir: dir, ttl: ttl, key: key}, nil
}

// HashArgs returns a short stable digest of the tool arguments. encoding/json
// sorts map keys, so the same arguments always hash the same way.
func HashArgs(args map[string]any) string {
	if args == nil {
		args = map[string]any{}
	}
	raw, err := json.Marshal(args)
	if err != nil {
		return "unhashable"
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:8])
}

// Create records a new pending request.
func (s *Store) Create(req Request) (Request, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	id, err := newID()
	if err != nil {
		return Request{}, err
	}
	now := time.Now().UTC()
	req.ID = id
	req.Status = StatusPending
	req.CreatedAt = now
	if req.ExpiresAt.IsZero() {
		req.ExpiresAt = now.Add(s.ttl)
	}
	req.ExpiresAt = req.ExpiresAt.UTC()
	if err := s.write(req); err != nil {
		return Request{}, err
	}
	return req, nil
}

// Get loads one request, reporting expiry separately so callers can tell
// "expired" from "never existed".
func (s *Store) Get(id string) (Request, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.read(id)
}

// List returns every record, newest first.
func (s *Store) List() ([]Request, error) {
	entries, err := os.ReadDir(s.dir)
	if err != nil {
		return nil, fmt.Errorf("approval store: %w", err)
	}

	out := make([]Request, 0, len(entries))
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".json") {
			continue
		}
		id := strings.TrimSuffix(entry.Name(), ".json")
		rec, err := s.read(id)
		if err != nil && !errors.Is(err, ErrExpired) {
			continue
		}
		out = append(out, rec)
	}

	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	return out, nil
}

// CountPending reports how many requests are still waiting and unexpired. It
// backs the mcp_approvals_pending gauge.
func (s *Store) CountPending() (int, error) {
	records, err := s.List()
	if err != nil {
		return 0, err
	}
	now := time.Now().UTC()
	count := 0
	for _, rec := range records {
		if rec.Status == StatusPending && now.Before(rec.ExpiresAt) {
			count++
		}
	}
	return count, nil
}

// Decide records a human decision. The returned token is only non-empty for
// approvals and must be delivered to the agent out of band.
func (s *Store) Decide(id, approver string, approve bool) (Request, string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	rec, err := s.read(id)
	if err != nil {
		return rec, "", err
	}
	if rec.Status != StatusPending {
		return rec, "", fmt.Errorf("approval %s is already %s", rec.ID, rec.Status)
	}
	if approver == "" {
		approver = "unknown-operator"
	}

	now := time.Now().UTC()
	rec.DecidedAt = &now
	rec.Approver = approver

	if !approve {
		rec.Status = StatusDenied
		return rec, "", s.write(rec)
	}

	rec.Status = StatusApproved
	rec.TokenExpiresAt = now.Add(s.ttl)
	if err := s.write(rec); err != nil {
		return rec, "", err
	}
	return rec, s.sign(rec.ID, rec.AgentID, rec.Tool, rec.ArgumentsHash, rec.TokenExpiresAt), nil
}

// Validate checks a token against the stored request and the call in flight.
func (s *Store) Validate(id, token, agentID, tool, argumentsHash string) (Request, error) {
	rec, err := s.read(id)
	if err != nil {
		return rec, err
	}

	switch rec.Status {
	case StatusApproved:
	case StatusDenied:
		return rec, ErrDenied
	default:
		return rec, ErrNotApproved
	}

	if rec.AgentID != agentID || rec.Tool != tool || rec.ArgumentsHash != argumentsHash {
		return rec, ErrBadToken
	}
	if err := s.verify(token, rec.ID, rec.AgentID, rec.Tool, rec.ArgumentsHash); err != nil {
		return rec, err
	}
	if !rec.TokenExpiresAt.IsZero() && time.Now().UTC().After(rec.TokenExpiresAt) {
		return rec, ErrExpired
	}
	return rec, nil
}

func (s *Store) sign(id, agentID, tool, argumentsHash string, exp time.Time) string {
	payload := strings.Join([]string{"v1", id, agentID, tool, argumentsHash, strconv.FormatInt(exp.Unix(), 10)}, "|")
	mac := hmac.New(sha256.New, s.key)
	mac.Write([]byte(payload))
	return "v1." + strconv.FormatInt(exp.Unix(), 10) + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

func (s *Store) verify(token, id, agentID, tool, argumentsHash string) error {
	parts := strings.Split(token, ".")
	if len(parts) != 3 || parts[0] != "v1" {
		return ErrBadToken
	}
	expUnix, err := strconv.ParseInt(parts[1], 10, 64)
	if err != nil {
		return ErrBadToken
	}
	exp := time.Unix(expUnix, 0).UTC()
	if time.Now().UTC().After(exp) {
		return ErrExpired
	}
	want := s.sign(id, agentID, tool, argumentsHash, exp)
	if subtle.ConstantTimeCompare([]byte(want), []byte(token)) != 1 {
		return ErrBadToken
	}
	return nil
}

func (s *Store) read(id string) (Request, error) {
	if !validID(id) {
		return Request{}, ErrNotFound
	}
	raw, err := os.ReadFile(s.path(id))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return Request{}, ErrNotFound
		}
		return Request{}, fmt.Errorf("approval store: %w", err)
	}
	var rec Request
	if err := json.Unmarshal(raw, &rec); err != nil {
		return Request{}, fmt.Errorf("approval store: corrupt record %s: %w", id, err)
	}
	if time.Now().UTC().After(rec.ExpiresAt) {
		return rec, ErrExpired
	}
	return rec, nil
}

func (s *Store) write(rec Request) error {
	raw, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		return fmt.Errorf("approval store: %w", err)
	}
	tmp := s.path(rec.ID) + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return fmt.Errorf("approval store: %w", err)
	}
	if err := os.Rename(tmp, s.path(rec.ID)); err != nil {
		return fmt.Errorf("approval store: %w", err)
	}
	return nil
}

func (s *Store) path(id string) string {
	return filepath.Join(s.dir, id+".json")
}

func newID() (string, error) {
	buf := make([]byte, 8)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("approval store: %w", err)
	}
	return "ap_" + hex.EncodeToString(buf), nil
}

// validID keeps path traversal out of the state directory.
func validID(id string) bool {
	if !strings.HasPrefix(id, "ap_") || len(id) != 19 {
		return false
	}
	for _, c := range id[3:] {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}
