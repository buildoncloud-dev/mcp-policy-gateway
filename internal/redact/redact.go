// Package redact removes secrets from MCP tool results before they are returned
// to the agent.
//
// The rules themselves are policy: the gateway asks Rego for the sensitive key
// names and value patterns on every call, so adding a secret type is a policy
// change, not a code change.
package redact

import (
	"regexp"
	"strings"
)

// Mask replaces a redacted value.
const Mask = "***REDACTED***"

const maxDepth = 64

// Redactor applies key-name and value-pattern rules recursively.
type Redactor struct {
	keys     []string
	patterns []*regexp.Regexp
}

// New compiles the rules. Invalid patterns are skipped rather than failing a
// tool call that would otherwise be allowed.
func New(keys, patterns []string) *Redactor {
	r := &Redactor{}
	for _, key := range keys {
		if normalized := normalize(key); normalized != "" {
			r.keys = append(r.keys, normalized)
		}
	}
	for _, pattern := range patterns {
		re, err := regexp.Compile(pattern)
		if err != nil {
			continue
		}
		r.patterns = append(r.patterns, re)
	}
	return r
}

// Apply returns a redacted copy of v and the number of redactions performed.
// The original value is never mutated.
func (r *Redactor) Apply(v any) (any, int) {
	return r.apply(v, 0)
}

func (r *Redactor) apply(v any, depth int) (any, int) {
	if depth > maxDepth {
		return v, 0
	}

	switch typed := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(typed))
		count := 0
		for key, value := range typed {
			if r.sensitiveKey(key) {
				if isEmpty(value) {
					out[key] = value
					continue
				}
				out[key] = Mask
				count++
				continue
			}
			redacted, n := r.apply(value, depth+1)
			out[key] = redacted
			count += n
		}
		return out, count
	case []any:
		out := make([]any, len(typed))
		count := 0
		for i, value := range typed {
			redacted, n := r.apply(value, depth+1)
			out[i] = redacted
			count += n
		}
		return out, count
	case string:
		return r.redactString(typed)
	default:
		return v, 0
	}
}

func (r *Redactor) redactString(s string) (any, int) {
	count := 0
	for _, re := range r.patterns {
		if !re.MatchString(s) {
			continue
		}
		s = re.ReplaceAllString(s, Mask)
		count++
	}
	return s, count
}

func (r *Redactor) sensitiveKey(key string) bool {
	candidate := normalize(key)
	for _, sensitive := range r.keys {
		if candidate == sensitive || strings.Contains(candidate, sensitive) {
			return true
		}
	}
	return false
}

func normalize(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	return strings.NewReplacer("_", "", "-", "", " ", "", ".", "").Replace(s)
}

func isEmpty(v any) bool {
	if v == nil {
		return true
	}
	if s, ok := v.(string); ok {
		return s == ""
	}
	return false
}
