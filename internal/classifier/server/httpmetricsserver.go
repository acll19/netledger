package server

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/acll19/netledger/internal/classifier"
	"github.com/acll19/netledger/internal/classifier/metrics"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

// HTTPMetricsServer exposes the agent's metric snapshot over HTTP.
type HTTPMetricsServer struct {
	mutex         sync.RWMutex
	ingStatistics metrics.StatisticMap
	egStatistics  metrics.StatisticMap
	matcherHolder *classifier.MatcherHolder
}

func NewHTTPMetricsServer(matcherHolder *classifier.MatcherHolder) (*HTTPMetricsServer, error) {
	if matcherHolder == nil {
		return nil, fmt.Errorf("matcher holder is required")
	}
	return &HTTPMetricsServer{
		ingStatistics: make(metrics.StatisticMap),
		egStatistics:  make(metrics.StatisticMap),
		matcherHolder: matcherHolder,
	}, nil
}

func (s *HTTPMetricsServer) SetStatistics(ingress, egress metrics.StatisticMap) {
	s.mutex.Lock()
	s.ingStatistics = copyStatistics(ingress)
	s.egStatistics = copyStatistics(egress)
	s.mutex.Unlock()
}

func copyStatistics(source metrics.StatisticMap) metrics.StatisticMap {
	statistics := make(metrics.StatisticMap, len(source))
	for key, value := range source {
		statistics[key] = value
	}
	return statistics
}

func (s *HTTPMetricsServer) Start(ctx context.Context) error {
	registry := prometheus.NewRegistry()
	registry.MustRegister(s)

	mux := http.NewServeMux()
	mux.Handle(
		"/metrics",
		instrumentHandler(
			registry,
			"metrics",
			promhttp.HandlerFor(registry, promhttp.HandlerOpts{}),
		),
	)

	httpServer := &http.Server{
		Addr:    ":8080",
		Handler: mux,
	}
	listenErr := make(chan error, 1)
	go func() {
		listenErr <- httpServer.ListenAndServe()
	}()

	select {
	case err := <-listenErr:
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			return fmt.Errorf("listen for metrics: %w", err)
		}
		return nil
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := httpServer.Shutdown(shutdownCtx); err != nil {
			return fmt.Errorf("shut down metrics server: %w", err)
		}
		if err := <-listenErr; err != nil && !errors.Is(err, http.ErrServerClosed) {
			return fmt.Errorf("serve metrics: %w", err)
		}
		return nil
	}
}

func (s *HTTPMetricsServer) Describe(ch chan<- *prometheus.Desc) {
	ch <- metrics.IngressDesc
	ch <- metrics.EgressDesc
	ch <- metrics.ConfigReloadsDesc
	ch <- metrics.ConfigHashDesc
}

func (s *HTTPMetricsServer) Collect(ch chan<- prometheus.Metric) {
	s.mutex.RLock()
	defer s.mutex.RUnlock()

	for flowKey, size := range s.ingStatistics {
		ch <- prometheus.MustNewConstMetric(
			metrics.IngressDesc,
			prometheus.CounterValue,
			float64(size.Traffic),
			flowKey.Namespace,
			flowKey.PodName,
			strconv.FormatBool(flowKey.Internet),
			strconv.FormatBool(flowKey.NatGateway),
			strconv.FormatBool(flowKey.SameRegion),
			strconv.FormatBool(flowKey.SameZone),
		)
	}

	for flowKey, size := range s.egStatistics {
		ch <- prometheus.MustNewConstMetric(
			metrics.EgressDesc,
			prometheus.CounterValue,
			float64(size.Traffic),
			flowKey.Namespace,
			flowKey.PodName,
			strconv.FormatBool(flowKey.Internet),
			strconv.FormatBool(flowKey.NatGateway),
			strconv.FormatBool(flowKey.SameRegion),
			strconv.FormatBool(flowKey.SameZone),
		)
	}

	ch <- prometheus.MustNewConstMetric(
		metrics.ConfigReloadsDesc,
		prometheus.CounterValue,
		float64(s.matcherHolder.ReloadSuccesses()),
		"success",
	)
	ch <- prometheus.MustNewConstMetric(
		metrics.ConfigReloadsDesc,
		prometheus.CounterValue,
		float64(s.matcherHolder.ReloadFailures()),
		"failure",
	)
	ch <- prometheus.MustNewConstMetric(
		metrics.ConfigHashDesc,
		prometheus.GaugeValue,
		1,
		s.matcherHolder.SHA256(),
	)
}

func instrumentHandler(reg prometheus.Registerer, handlerName string, handler http.Handler) http.Handler {
	reg = prometheus.WrapRegistererWith(prometheus.Labels{"handler": handlerName}, reg)
	requestsTotal := promauto.With(reg).NewCounterVec(
		prometheus.CounterOpts{
			Name: "http_requests_total",
			Help: "Tracks the number of HTTP requests.",
		},
		[]string{"method", "code"},
	)
	return promhttp.InstrumentHandlerCounter(requestsTotal, handler)
}
