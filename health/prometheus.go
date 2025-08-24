package health

import (
    "fmt"
    "net/http"
    "time"
)


func (s *Server) prometheusHandler(w http.ResponseWriter, r *http.Request) {
    stats := s.collector.GetStats()
    
    w.Header().Set("Content-Type", "text/plain; version=0.0.4")
    
    // Prometheus metrics format
    for key, value := range stats {
        switch v := value.(type) {
        case int, int64, uint64:
            fmt.Fprintf(w, "netflow_%s %d\n", key, v)
        case float64:
            fmt.Fprintf(w, "netflow_%s %f\n", key, v)
        case string:
            fmt.Fprintf(w, "netflow_%s{value=\"%s\"} 1\n", key, v)
        default:
            fmt.Fprintf(w, "netflow_%s %v\n", key, v)
        }
    }
    
    // Добавляем стандартные метрики
    fmt.Fprintf(w, "netflow_up 1\n")
    fmt.Fprintf(w, "netflow_health_check_timestamp %d\n", time.Now().Unix())
}