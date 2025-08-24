package clickhouse

import (
    "context"
    "encoding/binary"
    "fmt"
    "log"
    "strings"
    "time"
    "netflow-collector/netflow"
    
    "github.com/ClickHouse/ch-go"
    "github.com/ClickHouse/ch-go/proto"
)

type Writer struct {
    client  *ch.Client
    table   string
    cfg     *Config
    batchCh chan []netflow.NetFlowRecord
}

type Config struct {
    Host           string
    Port           int
    Database       string
    Table          string
    Username       string
    Password       string
    BatchSize      int
    FlushInterval  time.Duration
    MaxConnections int
    FieldNames     []string
    FieldTypes     map[string]string
    MaxRetries     int
    RetryDelay     time.Duration
}

func NewWriter(cfg *Config) (*Writer, error) {
    if cfg.MaxRetries == 0 {
        cfg.MaxRetries = 3
    }
    if cfg.RetryDelay == 0 {
        cfg.RetryDelay = 1 * time.Second
    }
    
    opts := ch.Options{
        Address:  fmt.Sprintf("%s:%d", cfg.Host, cfg.Port),
        Database: cfg.Database,
        User:     cfg.Username,
        Password: cfg.Password,
        Compression: ch.CompressionLZ4,
    }
    
    client, err := ch.Dial(context.Background(), opts)
    if err != nil {
        return nil, fmt.Errorf("failed to connect: %v", err)
    }
    
    writer := &Writer{
        client:  client,
        table:   cfg.Table,
        cfg:     cfg,
        batchCh: make(chan []netflow.NetFlowRecord, 1000),
    }
    
    go writer.batchProcessor()
    return writer, nil
}

func (w *Writer) Write(records []netflow.NetFlowRecord) error {
    w.batchCh <- records
    return nil
}

func (w *Writer) batchProcessor() {
    ticker := time.NewTicker(w.cfg.FlushInterval)
    defer ticker.Stop()
    
    // Используем пул для батча
    batch := netflow.GetBatch()
    defer netflow.PutBatch(batch) // Гарантируем возврат в пул
    
    batchSize := 0
    
    for {
        select {
        case records, ok := <-w.batchCh:
            if !ok {
                w.flushBatchWithRetry(batch)
                return
            }
            
            batch = append(batch, records...)
            batchSize += len(records)
            
            if batchSize >= w.cfg.BatchSize {
                w.flushBatchWithRetry(batch)
                
                // Возвращаем старый батч и берем новый из пула
                netflow.PutBatch(batch)
                batch = netflow.GetBatch()
                batchSize = 0
            }
            
        case <-ticker.C:
            if len(batch) > 0 {
                w.flushBatchWithRetry(batch)
                netflow.PutBatch(batch)
                batch = netflow.GetBatch()
                batchSize = 0
            }
        }
    }
}

func (w *Writer) flushBatchWithRetry(records []netflow.NetFlowRecord) error {
    if len(records) == 0 {
        return nil
    }
    
    var lastErr error
    
    for attempt := 1; attempt <= w.cfg.MaxRetries; attempt++ {
        err := w.tryFlushBatch(records, attempt)
        if err == nil {
            return nil
        }
        
        lastErr = err
        if attempt < w.cfg.MaxRetries {
            time.Sleep(w.calculateRetryDelay(attempt))
        }
    }
    
    return fmt.Errorf("failed after %d attempts: %v", w.cfg.MaxRetries, lastErr)
}

func (w *Writer) tryFlushBatch(records []netflow.NetFlowRecord, attempt int) error {
    ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
    defer cancel()
    
    input, err := w.prepareInput(records)
    if err != nil {
        return fmt.Errorf("prepare input: %v", err)
    }
    
    start := time.Now()
    err = w.client.Do(ctx, ch.Query{
        Body:  input.Into(w.table),
        Input: input,
    })
    duration := time.Since(start)
    
    if err != nil {
        return fmt.Errorf("clickhouse operation failed (attempt %d, duration %v): %v", 
            attempt, duration, err)
    }
    
    log.Printf("Insert successful: %d records in %v (attempt %d)", 
        len(records), duration, attempt)
    return nil
}

func (w *Writer) calculateRetryDelay(attempt int) time.Duration {
    delay := w.cfg.RetryDelay * time.Duration(1<<uint(attempt-1))
    
    if delay > 30*time.Second {
        delay = 30 * time.Second
    }
    
    return delay
}

func (w *Writer) prepareInput(records []netflow.NetFlowRecord) (proto.Input, error) {
    input := proto.Input{}
    
    for _, field := range w.cfg.FieldNames {
        switch field {
        case "timestamp":
            col := &proto.ColDateTime64{Precision: proto.PrecisionNano}
            for _, r := range records {
                col.Append(r.Timestamp)
            }
            input = append(input, proto.InputColumn{Name: field, Data: col})
            
        case "src_ip":
            col := &proto.ColIPv4{}
            for _, r := range records {
                if r.SrcIP != nil {
                    if ipv4 := r.SrcIP.To4(); ipv4 != nil {
                        // Правильное преобразование IPv4
                        col.Append(proto.IPv4(binary.BigEndian.Uint32(ipv4)))
                    } else {
                        // Если не IPv4, добавляем нулевой адрес
                        col.Append(proto.IPv4(0))
                    }
                } else {
                    col.Append(proto.IPv4(0))
                }
            }
            input = append(input, proto.InputColumn{Name: field, Data: col})
            
        case "dst_ip":
            col := &proto.ColIPv4{}
            for _, r := range records {
                if r.DstIP != nil {
                    if ipv4 := r.DstIP.To4(); ipv4 != nil {
                        col.Append(proto.IPv4(binary.BigEndian.Uint32(ipv4)))
                    } else {
                        col.Append(proto.IPv4(0))
                    }
                } else {
                    col.Append(proto.IPv4(0))
                }
            }
            input = append(input, proto.InputColumn{Name: field, Data: col})
            
        case "next_hop":
            col := &proto.ColIPv4{}
            for _, r := range records {
                if r.NextHop != nil {
                    if ipv4 := r.NextHop.To4(); ipv4 != nil {
                        col.Append(proto.IPv4(binary.BigEndian.Uint32(ipv4)))
                    } else {
                        col.Append(proto.IPv4(0))
                    }
                } else {
                    col.Append(proto.IPv4(0))
                }
            }
            input = append(input, proto.InputColumn{Name: field, Data: col})
            
        case "src_port":
            col := &proto.ColUInt16{}
            for _, r := range records {
                col.Append(r.SrcPort)
            }
            input = append(input, proto.InputColumn{Name: field, Data: col})
            
        case "dst_port":
            col := &proto.ColUInt16{}
            for _, r := range records {
                col.Append(r.DstPort)
            }
            input = append(input, proto.InputColumn{Name: field, Data: col})
            
        case "protocol":
            col := &proto.ColUInt8{}
            for _, r := range records {
                col.Append(r.Protocol)
            }
            input = append(input, proto.InputColumn{Name: field, Data: col})
            
        case "in_bytes":
            col := &proto.ColUInt64{}
            for _, r := range records {
                col.Append(r.InBytes)
            }
            input = append(input, proto.InputColumn{Name: field, Data: col})
            
        case "in_packets":
            col := &proto.ColUInt64{}
            for _, r := range records {
                col.Append(r.InPackets)
            }
            input = append(input, proto.InputColumn{Name: field, Data: col})
            
        case "out_bytes":
            col := &proto.ColUInt64{}
            for _, r := range records {
                col.Append(r.OutBytes)
            }
            input = append(input, proto.InputColumn{Name: field, Data: col})
            
        case "out_packets":
            col := &proto.ColUInt64{}
            for _, r := range records {
                col.Append(r.OutPackets)
            }
            input = append(input, proto.InputColumn{Name: field, Data: col})
            
        case "first_seen":
            col := &proto.ColDateTime64{Precision: proto.PrecisionNano}
            for _, r := range records {
                col.Append(r.FirstSeen)
            }
            input = append(input, proto.InputColumn{Name: field, Data: col})
            
        case "last_seen":
            col := &proto.ColDateTime64{Precision: proto.PrecisionNano}
            for _, r := range records {
                col.Append(r.LastSeen)
            }
            input = append(input, proto.InputColumn{Name: field, Data: col})
            
        case "tcp_flags":
            col := &proto.ColUInt8{}
            for _, r := range records {
                col.Append(r.TCPFlags)
            }
            input = append(input, proto.InputColumn{Name: field, Data: col})
            
        case "tos":
            col := &proto.ColUInt8{}
            for _, r := range records {
                col.Append(r.ToS)
            }
            input = append(input, proto.InputColumn{Name: field, Data: col})
            
        case "src_as":
            col := &proto.ColUInt32{}
            for _, r := range records {
                col.Append(r.SrcAS)
            }
            input = append(input, proto.InputColumn{Name: field, Data: col})
            
        case "dst_as":
            col := &proto.ColUInt32{}
            for _, r := range records {
                col.Append(r.DstAS)
            }
            input = append(input, proto.InputColumn{Name: field, Data: col})
            
        case "src_mask":
            col := &proto.ColUInt8{}
            for _, r := range records {
                col.Append(r.SrcMask)
            }
            input = append(input, proto.InputColumn{Name: field, Data: col})
            
        case "dst_mask":
            col := &proto.ColUInt8{}
            for _, r := range records {
                col.Append(r.DstMask)
            }
            input = append(input, proto.InputColumn{Name: field, Data: col})
            
        case "src_vlan":
            col := &proto.ColUInt16{}
            for _, r := range records {
                col.Append(r.SrcVlan)
            }
            input = append(input, proto.InputColumn{Name: field, Data: col})
            
        case "dst_vlan":
            col := &proto.ColUInt16{}
            for _, r := range records {
                col.Append(r.DstVlan)
            }
            input = append(input, proto.InputColumn{Name: field, Data: col})
            
        default:
            return nil, fmt.Errorf("unknown field: %s", field)
        }
    }
    
    return input, nil
}

// HealthCheck проверяет соединение с ClickHouse
func (w *Writer) HealthCheck() error {
    ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
    defer cancel()
    
    if err := w.client.Do(ctx, ch.Query{
        Body: "SELECT 1",
    }); err != nil {
        return fmt.Errorf("clickhouse health check failed: %v", err)
    }
    
    return nil
}

// GetStats возвращает статистику writer'а
func (w *Writer) GetStats() map[string]interface{} {
    return map[string]interface{}{
        "queue_length": len(w.batchCh),
        "queue_capacity": cap(w.batchCh),
        "queue_usage_percent": float64(len(w.batchCh)) / float64(cap(w.batchCh)) * 100,
    }
}

func (w *Writer) Close() error {
    close(w.batchCh)
    return w.client.Close()
}

func (w *Writer) CreateTable() error {
    var columns []string
    
    for _, field := range w.cfg.FieldNames {
        columnType, exists := w.cfg.FieldTypes[field]
        if !exists {
            columnType = "String"
        }
        columns = append(columns, fmt.Sprintf("%s %s", field, columnType))
    }
    
    query := fmt.Sprintf(`
        CREATE TABLE IF NOT EXISTS %s (
            %s
        ) ENGINE = MergeTree()
        PARTITION BY toYYYYMMDD(timestamp)
        ORDER BY (timestamp, src_ip, dst_ip)
        TTL timestamp + INTERVAL 30 DAY
        SETTINGS index_granularity = 8192
    `, w.table, strings.Join(columns, ",\n            "))
    
    ctx := context.Background()
    return w.client.Do(ctx, ch.Query{
        Body: query,
    })
}