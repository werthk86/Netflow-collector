package main

import (
	"fmt"
	"log"
	"net"
	"os"
	"os/signal"
	"sync/atomic"
	"syscall"
	"time"

	"netflow-collector/clickhouse"
	"netflow-collector/config"
	"netflow-collector/health"
	"netflow-collector/netflow"
)

type Collector struct {
	cfg             *config.Config
	parser          *netflow.Parser
	writer          *clickhouse.Writer
	filter          *netflow.FastFilterConfig
	stats           *Statistics
	stopChan        chan struct{}
	startTime       time.Time
	filteredRecords uint64
	totalRecords    uint64
}

type Statistics struct {
	PacketsReceived uint64
	RecordsParsed   uint64
	RecordsWritten  uint64
	Errors          uint64
}

func (s *Statistics) IncPacketsReceived() {
	atomic.AddUint64(&s.PacketsReceived, 1)
}

func (s *Statistics) AddRecordsParsed(count uint64) {
	atomic.AddUint64(&s.RecordsParsed, count)
}

func (s *Statistics) AddRecordsWritten(count uint64) {
	atomic.AddUint64(&s.RecordsWritten, count)
}

func (s *Statistics) IncErrors() {
	atomic.AddUint64(&s.Errors, 1)
}

func (s *Statistics) GetPacketsReceived() uint64 {
	return atomic.LoadUint64(&s.PacketsReceived)
}

func (s *Statistics) GetRecordsParsed() uint64 {
	return atomic.LoadUint64(&s.RecordsParsed)
}

func (s *Statistics) GetRecordsWritten() uint64 {
	return atomic.LoadUint64(&s.RecordsWritten)
}

func (s *Statistics) GetErrors() uint64 {
	return atomic.LoadUint64(&s.Errors)
}

// HealthCheck проверяет здоровье всего коллектора
func (c *Collector) HealthCheck() error {
	if err := c.writer.HealthCheck(); err != nil {
		return fmt.Errorf("clickhouse: %v", err)
	}
	return nil
}

// GetStats возвращает comprehensive статистику
func (c *Collector) GetStats() map[string]interface{} {
	stats := map[string]interface{}{
		"packets_received": c.stats.GetPacketsReceived(),
		"records_parsed":   c.stats.GetRecordsParsed(),
		"records_written":  c.stats.GetRecordsWritten(),
		"errors_total":     c.stats.GetErrors(),
		"workers":          c.cfg.Workers,
		"buffer_size":      c.cfg.Buffer,
		"uptime_seconds":   time.Since(c.startTime).Seconds(),
		"timestamp":        time.Now().UTC(),
		"filtered_records": atomic.LoadUint64(&c.filteredRecords),
		"total_records":    atomic.LoadUint64(&c.totalRecords),
		"filter_ratio":     float64(atomic.LoadUint64(&c.filteredRecords)) / float64(atomic.LoadUint64(&c.totalRecords)),
	}

	// Добавляем ClickHouse stats
	chStats := c.writer.GetStats()
	for k, v := range chStats {
		stats["clickhouse_"+k] = v
	}

	// Расчет rates
	uptime := time.Since(c.startTime).Seconds()
	if uptime > 0 {
		stats["packets_per_second"] = float64(c.stats.GetPacketsReceived()) / uptime
		stats["records_per_second"] = float64(c.stats.GetRecordsParsed()) / uptime
		stats["write_errors_per_second"] = float64(c.stats.GetErrors()) / uptime
	}

	return stats
}

func NewCollector(cfg *config.Config) (*Collector, error) {
	netflowCfg := &netflow.Config{
		Versions: cfg.NetFlow.Versions,
		Fields:   cfg.GetFieldNames(),
	}

	chCfg := &clickhouse.Config{
		Host:           cfg.ClickHouse.Host,
		Port:           cfg.ClickHouse.Port,
		Database:       cfg.ClickHouse.Database,
		Table:          cfg.ClickHouse.Table,
		Username:       cfg.ClickHouse.Username,
		Password:       cfg.ClickHouse.Password,
		BatchSize:      cfg.ClickHouse.BatchSize,
		FlushInterval:  cfg.ClickHouse.FlushInterval,
		MaxConnections: cfg.ClickHouse.MaxConnections,
		FieldNames:     cfg.GetFieldNames(),
		FieldTypes:     cfg.GetFieldTypes(),
		MaxRetries:     cfg.ClickHouse.MaxRetries,
		RetryDelay:     cfg.ClickHouse.RetryDelay,
	}

	writer, err := clickhouse.NewWriter(chCfg)
	if err != nil {
		return nil, err
	}

	if err := writer.CreateTable(); err != nil {
		log.Printf("Warning: could not create table: %v", err)
	}

	var filter *netflow.FastFilterConfig
	if filterCfg, err := cfg.GetFilterConfig(); err != nil {
		return nil, err
	} else if filterCfg != nil {
		// Convert config.FilterConfig to netflow.FilterConfig
		netflowFilterCfg := &netflow.FilterConfig{
			AllowedNetworks:  filterCfg.AllowedNetworks,
			DeniedNetworks:   filterCfg.DeniedNetworks,
			AllowedProtocols: filterCfg.AllowedProtocols,
			DeniedProtocols:  filterCfg.DeniedProtocols,
			MinPackets:       filterCfg.MinPackets,
			MinBytes:         filterCfg.MinBytes,
		}
		filter = netflow.NewFastFilter(netflowFilterCfg)

		// Count total networks for logging
		networkCount := len(filterCfg.AllowedNetworks) + len(filterCfg.DeniedNetworks)
		hasProtocolFilters := len(filterCfg.AllowedProtocols) > 0 || len(filterCfg.DeniedProtocols) > 0

		log.Printf("Fast filters enabled: protocols=%v, networks=%d",
			hasProtocolFilters, networkCount)
	}

	return &Collector{
		cfg:       cfg,
		parser:    netflow.NewParser(cfg.Workers, netflowCfg),
		writer:    writer,
		filter:    filter,
		stats:     &Statistics{},
		stopChan:  make(chan struct{}),
		startTime: time.Now(),
	}, nil
}

func (c *Collector) Start() error {
	addr := fmt.Sprintf("%s:%d", c.cfg.UDP.Addr, c.cfg.UDP.Port)
	pc, err := net.ListenPacket("udp", addr)
	if err != nil {
		return err
	}
	defer pc.Close()

	log.Printf("Starting NetFlow collector on %s", addr)

	packetChan := make(chan *netflow.NetFlowPacket, c.cfg.Buffer)

	for i := 0; i < c.cfg.Workers; i++ {
		go c.packetWorker(packetChan)
	}

	go c.printStats()

	for {
		select {
		case <-c.stopChan:
			close(packetChan)
			return nil
		default:
			packet := netflow.PacketPool.Get().(*netflow.NetFlowPacket)

			pc.SetReadDeadline(time.Now().Add(1 * time.Second))
			n, addr, err := pc.ReadFrom(packet.Data)
			if err != nil {
				if netErr, ok := err.(net.Error); ok && netErr.Timeout() {
					netflow.PacketPool.Put(packet)
					continue
				}
				log.Printf("Read error: %v", err)
				netflow.PacketPool.Put(packet)
				continue
			}

			c.stats.IncPacketsReceived()

			packet.Addr = addr.String()
			packet.Length = n

			packetChan <- packet
		}
	}
}

func (c *Collector) packetWorker(packets <-chan *netflow.NetFlowPacket) {
	for packet := range packets {
		records, err := c.parser.ParsePacket(packet.Data[:packet.Length])
		if err != nil {
			c.stats.IncErrors()
			log.Printf("Parse error: %v", err)
			netflow.PacketPool.Put(packet)
			continue
		}

		if len(records) > 0 {
			filteredRecords := c.applyFilters(records) // Применяем фильтры
			c.stats.AddRecordsParsed(uint64(len(records)))

			// Use filtered records for writing
			recordsToWrite := records
			if c.filter != nil {
				recordsToWrite = filteredRecords
			}

			if err := c.writer.Write(recordsToWrite); err != nil {
				c.stats.IncErrors()
				log.Printf("Write error: %v", err)
			} else {
				c.stats.AddRecordsWritten(uint64(len(recordsToWrite)))
			}

			// ВОЗВРАЩАЕМ RECORDS В ПУЛ!
			c.parser.ReleaseRecords(records)
		}

		netflow.PacketPool.Put(packet)
	}
}

func (c *Collector) applyFilters(records []netflow.NetFlowRecord) []netflow.NetFlowRecord {
	if c.filter == nil {
		return records // Фильтрация отключена
	}

	filtered := netflow.GetBatch() // Используем пул
	defer netflow.PutBatch(filtered)

	for i := range records {
		if c.filter.FastFilterRecord(&records[i]) {
			filtered = append(filtered, records[i])
		}
	}

	// Возвращаем копию отфильтрованных записей
	result := make([]netflow.NetFlowRecord, len(filtered))
	copy(result, filtered)

	return result
}

func (c *Collector) printStats() {
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()

	var lastPackets, lastRecords, lastErrors uint64

	for {
		select {
		case <-ticker.C:
			currentPackets := c.stats.GetPacketsReceived()
			currentRecords := c.stats.GetRecordsParsed()
			recordsWritten := c.stats.GetRecordsWritten()
			errors := c.stats.GetErrors()

			pps := (currentPackets - lastPackets) / 10
			rps := (currentRecords - lastRecords) / 10
			eps := (errors - lastErrors) / 10

			log.Printf("Stats: packets=%d (%.0f pps), records=%d (%.0f rps), written=%d, errors=%d (%.0f eps)",
				currentPackets, float64(pps),
				currentRecords, float64(rps),
				recordsWritten, errors, float64(eps))

			lastPackets = currentPackets
			lastRecords = currentRecords
			lastErrors = errors

		case <-c.stopChan:
			return
		}
	}
}

func (c *Collector) Stop() {
	close(c.stopChan)
	c.writer.Close()
}

func main() {
	cfg := config.DefaultConfig()

	collector, err := NewCollector(cfg)
	if err != nil {
		log.Fatalf("Failed to create collector: %v", err)
	}

	// Запускаем health server если enabled
	if cfg.Health.Enabled {
		healthServer := health.NewServer(cfg.Health.Port, collector)
		healthServer.Start()
		log.Printf("Health server started on port %s", cfg.Health.Port)
	}

	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, syscall.SIGINT, syscall.SIGTERM)

	go func() {
		<-sigChan
		log.Println("Shutting down...")
		collector.Stop()
	}()

	if err := collector.Start(); err != nil {
		log.Fatalf("Collector failed: %v", err)
	}

	log.Println("Collector stopped gracefully")
}
