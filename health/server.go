package health

import (
    "encoding/json"
    "fmt"
    "log"
    "net/http"
    "net/http/pprof"
    "sync/atomic"
    "time"
)

type HealthCheck interface {
    HealthCheck() error
    GetStats() map[string]interface{}
}

type Server struct {
    port         string
    collector    HealthCheck
    isReady      *atomic.Value
    lastError    string
    errorTime    time.Time
    startTime    time.Time
}

func NewServer(port string, collector HealthCheck) *Server {
    isReady := &atomic.Value{}
    isReady.Store(false)
    
    return &Server{
        port:      port,
        collector: collector,
        isReady:   isReady,
        startTime: time.Now(),
    }
}

func (s *Server) Start() {
    s.setupRoutes()
    
    go func() {
        log.Printf("Starting health server on :%s", s.port)
        if err := http.ListenAndServe(":"+s.port, nil); err != nil {
            log.Printf("Health server failed: %v", err)
        }
    }()
    
    go s.monitorReadiness()
}

func (s *Server) setupRoutes() {
    http.HandleFunc("/health", s.healthHandler)
    http.HandleFunc("/ready", s.readyHandler)
    http.HandleFunc("/metrics", s.metricsHandler)
    http.HandleFunc("/stats", s.statsHandler)
    http.HandleFunc("/status", s.statusHandler)
    
    // pprof endpoints
    http.HandleFunc("/debug/pprof/", pprof.Index)
    http.HandleFunc("/debug/pprof/cmdline", pprof.Cmdline)
    http.HandleFunc("/debug/pprof/profile", pprof.Profile)
    http.HandleFunc("/debug/pprof/symbol", pprof.Symbol)
    http.HandleFunc("/debug/pprof/trace", pprof.Trace)
}

func (s *Server) healthHandler(w http.ResponseWriter, r *http.Request) {
    if err := s.collector.HealthCheck(); err != nil {
        s.lastError = err.Error()
        s.errorTime = time.Now()
        http.Error(w, fmt.Sprintf("UNHEALTHY: %s", err), http.StatusServiceUnavailable)
        return
    }
    
    w.Header().Set("Content-Type", "application/json")
    json.NewEncoder(w).Encode(map[string]interface{}{
        "status":    "healthy",
        "timestamp": time.Now().UTC(),
        "uptime":    time.Since(s.startTime).String(),
    })
}

func (s *Server) readyHandler(w http.ResponseWriter, r *http.Request) {
    if ready := s.isReady.Load(); ready != nil && ready.(bool) {
        w.Header().Set("Content-Type", "application/json")
        json.NewEncoder(w).Encode(map[string]interface{}{
            "status":    "ready",
            "timestamp": time.Now().UTC(),
        })
        return
    }
    
    http.Error(w, "NOT_READY", http.StatusServiceUnavailable)
}

func (s *Server) metricsHandler(w http.ResponseWriter, r *http.Request) {
    stats := s.collector.GetStats()
    
    w.Header().Set("Content-Type", "text/plain")
    w.Write([]byte("# HELP netflow_collector_stats NetFlow Collector Statistics\n"))
    w.Write([]byte("# TYPE netflow_collector_stats gauge\n"))
    
    for key, value := range stats {
        fmt.Fprintf(w, "netflow_%s %v\n", key, value)
    }
    
    // System metrics
    fmt.Fprintf(w, "netflow_uptime_seconds %f\n", time.Since(s.startTime).Seconds())
    fmt.Fprintf(w, "netflow_health_status 1\n")
    
    if s.lastError != "" {
        fmt.Fprintf(w, "netflow_last_error_time %d\n", s.errorTime.Unix())
        fmt.Fprintf(w, "netflow_errors_total 1\n")
    }
}

func (s *Server) statsHandler(w http.ResponseWriter, r *http.Request) {
    stats := s.collector.GetStats()
    
    w.Header().Set("Content-Type", "application/json")
    json.NewEncoder(w).Encode(map[string]interface{}{
        "status":     "running",
        "timestamp":  time.Now().UTC(),
        "uptime":     time.Since(s.startTime).String(),
        "metrics":    stats,
        "last_error": s.lastError,
        "error_time": s.errorTime,
        "ready":      s.isReady.Load(),
    })
}

func (s *Server) statusHandler(w http.ResponseWriter, r *http.Request) {
    healthStatus := "healthy"
    if err := s.collector.HealthCheck(); err != nil {
        healthStatus = "unhealthy"
    }
    
    readyStatus := "ready"
    if ready := s.isReady.Load(); ready == nil || !ready.(bool) {
        readyStatus = "not_ready"
    }
    
    w.Header().Set("Content-Type", "application/json")
    json.NewEncoder(w).Encode(map[string]interface{}{
        "status":   healthStatus,
        "ready":    readyStatus,
        "uptime":   time.Since(s.startTime).String(),
        "version":  "1.0.0",
        "services": map[string]string{
            "clickhouse": healthStatus,
        },
    })
}

func (s *Server) monitorReadiness() {
    ticker := time.NewTicker(10 * time.Second)
    defer ticker.Stop()
    
    // Первая проверка сразу при старте
    if err := s.collector.HealthCheck(); err == nil {
        s.isReady.Store(true)
    } else {
        s.lastError = err.Error()
        s.errorTime = time.Now()
    }
    
    for range ticker.C {
        if err := s.collector.HealthCheck(); err == nil {
            s.isReady.Store(true)
            s.lastError = ""
        } else {
            s.isReady.Store(false)
            s.lastError = err.Error()
            s.errorTime = time.Now()
        }
    }
}

func (s *Server) SetReady(ready bool) {
    s.isReady.Store(ready)
}