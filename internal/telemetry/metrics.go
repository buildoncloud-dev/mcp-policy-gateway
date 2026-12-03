// Package telemetry wires the metrics and traces the gateway emits.
package telemetry

import (
	"net/http"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

// Metrics holds every gateway metric on a private registry, so embedding the
// gateway as a library never collides with an application's default registry.
type Metrics struct {
	registry *prometheus.Registry

	Decisions       *prometheus.CounterVec
	RequestSeconds  *prometheus.HistogramVec
	UpstreamSeconds *prometheus.HistogramVec
	PolicySeconds   prometheus.Histogram
	RateLimited     *prometheus.CounterVec
	Redactions      *prometheus.CounterVec
	EvalErrors      prometheus.Counter
}

// NewMetrics builds the registry. pending is polled on scrape to populate the
// approvals gauge (the store owns that count).
func NewMetrics(pending func() float64) *Metrics {
	if pending == nil {
		pending = func() float64 { return 0 }
	}

	m := &Metrics{
		registry: prometheus.NewRegistry(),
		Decisions: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "mcp_policy_decisions_total",
			Help: "Policy decisions taken by the gateway, by outcome.",
		}, []string{"decision", "reason", "tool", "agent"}),
		RequestSeconds: prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Name:    "mcp_gateway_request_duration_seconds",
			Help:    "End-to-end time the gateway spends on a tool call, including policy and upstream.",
			Buckets: []float64{0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5},
		}, []string{"tool", "decision"}),
		UpstreamSeconds: prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Name:    "mcp_upstream_duration_seconds",
			Help:    "Time spent waiting for the upstream MCP server.",
			Buckets: []float64{0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1},
		}, []string{"tool"}),
		PolicySeconds: prometheus.NewHistogram(prometheus.HistogramOpts{
			Name:    "mcp_policy_evaluation_duration_seconds",
			Help:    "Time spent evaluating the Rego policy.",
			Buckets: []float64{0.00005, 0.0001, 0.00025, 0.0005, 0.001, 0.0025, 0.005, 0.01, 0.05},
		}),
		RateLimited: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "mcp_rate_limited_total",
			Help: "Tool calls rejected because the agent ran out of budget.",
		}, []string{"agent"}),
		Redactions: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "mcp_redactions_total",
			Help: "Secret values removed from tool results before they reached the agent.",
		}, []string{"tool"}),
		EvalErrors: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "mcp_policy_eval_errors_total",
			Help: "Policy evaluations that failed to produce a decision.",
		}),
	}

	m.registry.MustRegister(
		prometheus.NewGoCollector(),
		prometheus.NewProcessCollector(prometheus.ProcessCollectorOpts{}),
		m.Decisions,
		m.RequestSeconds,
		m.UpstreamSeconds,
		m.PolicySeconds,
		m.RateLimited,
		m.Redactions,
		m.EvalErrors,
		prometheus.NewGaugeFunc(prometheus.GaugeOpts{
			Name: "mcp_approvals_pending",
			Help: "Tool calls currently waiting for a human decision.",
		}, pending),
	)

	return m
}

// Handler serves /metrics.
func (m *Metrics) Handler() http.Handler {
	return promhttp.HandlerFor(m.registry, promhttp.HandlerOpts{})
}
