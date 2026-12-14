package waf

import (
	"runtime"

	"github.com/prometheus/client_golang/prometheus"
)

var (
	dependencyEnabled = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "synit_waf_dependency_enabled",
		Help: "Whether the active configuration uses this dependency.",
	}, []string{"component"})
	dependencyHealthy = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "synit_waf_dependency_last_success",
		Help: "Whether the most recently completed interaction with this component succeeded.",
	}, []string{"component", "tenant"})
	dependencyLastSuccess = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "synit_waf_dependency_last_success_timestamp_seconds",
		Help: "Unix time of the most recent successful interaction with this component.",
	}, []string{"component", "tenant"})

	configSynced   = prometheus.NewGauge(prometheus.GaugeOpts{Name: "synit_waf_config_synced", Help: "Whether the latest observed configuration was applied successfully."})
	watcherHealthy = prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "synit_waf_config_watcher_healthy",
		Help: "Whether configuration watches are installed.",
	})
	reloadTimestamp = prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "synit_waf_config_last_success_timestamp_seconds",
		Help: "Unix time of the last successful configuration load.",
	})

	certificateRegistrationsPending = prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "synit_waf_certificate_registrations_pending",
		Help: "Added domains awaiting a managed certificate, including retries.",
	})
	certificateRegistrationFailures = prometheus.NewCounter(prometheus.CounterOpts{
		Name: "synit_waf_certificate_registration_failures_total",
		Help: "Failed attempts to load or obtain certificates for added domains.",
	})

	requestTotal = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Name: "synit_waf_http_requests_total",
			Help: "Total number of HTTP requests processed by Synit WAF.",
		},
		[]string{"tenant", "status_class"},
	)

	blockedTotal = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Name: "synit_waf_blocked_requests_total",
			Help: "Total number of blocked requests by decision source.",
		},
		[]string{"source", "tenant"},
	)

	upstreamHealthy = prometheus.NewGaugeVec(
		prometheus.GaugeOpts{
			Name: "synit_waf_upstream_healthy",
			Help: "Whether an upstream is currently healthy (1 healthy, 0 unhealthy).",
		},
		[]string{"tenant", "upstream"},
	)

	configReloadTotal = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Name: "synit_waf_config_reload_total",
			Help: "Total number of configuration reload attempts.",
		},
		[]string{"result"},
	)

	auditModeEventsTotal = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Name: "synit_waf_audit_mode_events_total",
			Help: "Total number of requests that would have been blocked but were allowed due to audit mode.",
		},
		[]string{"tenant"},
	)

	requestDuration = prometheus.NewHistogramVec(
		prometheus.HistogramOpts{
			Name:    "synit_waf_http_request_duration_seconds",
			Help:    "Time from request arrival to the end of the response, including upstream time.",
			Buckets: []float64{0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 30},
		},
		[]string{"tenant"},
	)

	upstreamRequestsTotal = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Name: "synit_waf_upstream_requests_total",
			Help: "Total number of proxied requests by upstream and result (status class or error).",
		},
		[]string{"tenant", "upstream", "result"},
	)

	ruleMatchesTotal = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Name: "synit_waf_rule_matches_total",
			Help: "Total number of matched WAF rules that carry the log action.",
		},
		[]string{"tenant", "rule_id"},
	)

	buildInfo = prometheus.NewGaugeVec(
		prometheus.GaugeOpts{
			Name: "synit_waf_build_info",
			Help: "Build information; the value is always 1.",
		},
		[]string{"version", "goversion"},
	)

	logForwardDroppedTotal = prometheus.NewCounter(
		prometheus.CounterOpts{
			Name: "synit_waf_log_forward_dropped_total",
			Help: "Total log events dropped because of size, queue saturation, or delivery failure.",
		},
	)
)

func init() {
	prometheus.MustRegister(dependencyEnabled, configSynced, dependencyHealthy, dependencyLastSuccess, watcherHealthy, reloadTimestamp, certificateRegistrationsPending, certificateRegistrationFailures)
	prometheus.MustRegister(requestTotal)
	prometheus.MustRegister(blockedTotal)
	prometheus.MustRegister(upstreamHealthy)
	prometheus.MustRegister(configReloadTotal)
	prometheus.MustRegister(auditModeEventsTotal)
	prometheus.MustRegister(logForwardDroppedTotal)
	prometheus.MustRegister(requestDuration)
	prometheus.MustRegister(upstreamRequestsTotal)
	prometheus.MustRegister(ruleMatchesTotal)
	prometheus.MustRegister(buildInfo)
	buildInfo.WithLabelValues(Version, runtime.Version()).Set(1)
}

// Observations are attached to a published configuration. A deleted
// Prometheus child can still be updated by its old owner without reviving it.
type dependencyObservation struct {
	status      prometheus.Gauge
	lastSuccess prometheus.Gauge
}

func newObservation(component, tenant string) *dependencyObservation {
	return &dependencyObservation{
		status:      dependencyHealthy.WithLabelValues(component, tenant),
		lastSuccess: dependencyLastSuccess.WithLabelValues(component, tenant),
	}
}

func (o *dependencyObservation) record(success bool) {
	if o == nil {
		return
	}
	if !success {
		o.status.Set(0)
		return
	}
	o.status.Set(1)
	o.lastSuccess.SetToCurrentTime()
}

func resetDependency(component string, enabled bool) {
	labels := prometheus.Labels{"component": component}
	dependencyHealthy.DeletePartialMatch(labels)
	dependencyLastSuccess.DeletePartialMatch(labels)
	dependencyEnabled.WithLabelValues(component).Set(0)
	if enabled {
		dependencyEnabled.WithLabelValues(component).Set(1)
	}
}

func globalObservation(component string, enabled bool) *dependencyObservation {
	resetDependency(component, enabled)
	if !enabled {
		return nil
	}
	observation := newObservation(component, "global")
	observation.status.Set(-1)
	return observation
}

// Keep observations for unchanged guard endpoints. Labels come only from
// configured tenant keys, never a request host, URL or bearer credential.
func publishGuardObservations(previous, current map[string]Entry) {
	for tenant, old := range previous {
		if old.state == nil || old.state.guardObservation == nil {
			continue
		}
		next, ok := current[tenant]
		before, after := old.Tenant.Security.LLMProtection, next.Tenant.Security.LLMProtection
		if ok && after.Enabled && after.Mode != "rules" && after.SidecarURL == before.SidecarURL && after.SidecarToken == before.SidecarToken {
			next.state.guardObservation = old.state.guardObservation
			continue
		}
		dependencyHealthy.DeleteLabelValues("llm_guard", tenant)
		dependencyLastSuccess.DeleteLabelValues("llm_guard", tenant)
	}
	enabled := false
	for tenant, entry := range current {
		policy := entry.Tenant.Security.LLMProtection
		if !policy.Enabled || policy.Mode == "rules" {
			continue
		}
		enabled = true
		if entry.state.guardObservation == nil {
			entry.state.guardObservation = newObservation("llm_guard", tenant)
			entry.state.guardObservation.status.Set(-1)
		}
	}
	dependencyEnabled.WithLabelValues("llm_guard").Set(0)
	if enabled {
		dependencyEnabled.WithLabelValues("llm_guard").Set(1)
	}
}
