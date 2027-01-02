// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package launcher

import (
	"cmp"
	"context"
	"errors"
	"net/http"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

// launcherMetrics belongs to one launcher and reads only local state.
type launcherMetrics struct {
	handler      http.Handler
	offered      prometheus.Gauge
	lastBeat     prometheus.Gauge
	heartbeats   *prometheus.CounterVec
	acquisitions *prometheus.CounterVec
	claimTime    *prometheus.HistogramVec
	placeTime    *prometheus.HistogramVec
}

func newLauncherMetrics(l *Launcher) *launcherMetrics {
	registry := prometheus.NewRegistry()
	gauge := func(name, help string) prometheus.GaugeOpts {
		return prometheus.GaugeOpts{Namespace: "stackweaver", Subsystem: "launcher", Name: name, Help: help}
	}
	duration := func(name, help string) *prometheus.HistogramVec {
		return prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Namespace: "stackweaver", Subsystem: "launcher", Name: name, Help: help,
			Buckets: []float64{0.01, 0.1, 0.5, 1, 2.5, 5, 10, 30, 60, 120},
		}, []string{"engine"})
	}
	m := &launcherMetrics{
		handler:  promhttp.HandlerFor(registry, promhttp.HandlerOpts{MaxRequestsInFlight: 2}),
		offered:  prometheus.NewGauge(gauge("capacity_offered", "Available slots reported in the latest heartbeat request.")),
		lastBeat: prometheus.NewGauge(gauge("last_heartbeat_timestamp_seconds", "Unix time of the last successful heartbeat response, or zero.")),
		heartbeats: prometheus.NewCounterVec(prometheus.CounterOpts{
			Namespace: "stackweaver", Subsystem: "launcher", Name: "heartbeats_total",
			Help: "Heartbeat requests by result.",
		}, []string{"result"}),
		acquisitions: prometheus.NewCounterVec(prometheus.CounterOpts{
			Namespace: "stackweaver", Subsystem: "launcher", Name: "acquisitions_total",
			Help: "Job acquisitions by engine and outcome.",
		}, []string{"engine", "outcome"}),
		claimTime: duration("claim_duration_seconds", "Time spent requesting a claim, including retries."),
		placeTime: duration("placement_duration_seconds", "Time spent placing a job with the driver."),
	}
	for _, result := range []string{"answered", "http_error", "timeout", "other_error"} {
		m.heartbeats.WithLabelValues(result)
	}
	for _, engine := range []string{EngineTofu, EngineAnsible, "other"} {
		m.claimTime.WithLabelValues(engine)
		m.placeTime.WithLabelValues(engine)
		for _, outcome := range []string{"placed", "not_started", "startup_failed", "driver_unavailable", "place_failed"} {
			m.acquisitions.WithLabelValues(engine, outcome)
		}
	}
	info := prometheus.NewGauge(prometheus.GaugeOpts{
		Namespace: "stackweaver", Subsystem: "launcher", Name: "info", Help: "The launcher's driver and release, always 1.",
		ConstLabels: prometheus.Labels{"driver": l.driver.Name(), "version": cmp.Or(l.cfg.Release, "unknown")},
	})
	info.Set(1)
	registry.MustRegister(
		info,
		collectors.NewGoCollector(),
		collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}),
		prometheus.NewGaugeFunc(gauge("slots", "Configured job slots."), func() float64 { return float64(l.cfg.Capacity) }),
		prometheus.NewGaugeFunc(gauge("slots_occupied", "Slots occupied by jobs being acquired, supervised, or recovered."), func() float64 { return float64(l.running()) }),
		m.offered, m.lastBeat, m.heartbeats, m.acquisitions, m.claimTime, m.placeTime,
	)
	return m
}

func metricEngine(engine string) string {
	switch engine {
	case EngineTofu, EngineAnsible:
		return engine
	default:
		return "other"
	}
}

func (m *launcherMetrics) acquired(engine, outcome string) {
	if m != nil {
		m.acquisitions.WithLabelValues(metricEngine(engine), outcome).Inc()
	}
}

// heartbeat counts one heartbeat by the status the API answered with, 0 without an answer, and its error.
func (m *launcherMetrics) heartbeat(status int, err error) {
	result := "answered"
	switch {
	case err == nil:
		m.lastBeat.SetToCurrentTime()
	case errors.Is(err, context.Canceled):
		return
	case status != 0 && (status < 200 || status > 299):
		result = "http_error"
	case errors.Is(err, context.DeadlineExceeded):
		result = "timeout"
	default:
		result = "other_error"
	}
	m.heartbeats.WithLabelValues(result).Inc()
}
