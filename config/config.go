package config

import (
    "fmt"
	"net"
    "time"
)

type Config struct {
    UDP struct {
        Addr string `yaml:"addr"`
        Port int    `yaml:"port"`
    } `yaml:"udp"`
    
    NetFlow struct {
        Versions []int    `yaml:"versions"`
        Fields   []string `yaml:"fields"`
    } `yaml:"netflow"`
    
    ClickHouse struct {
        Host           string        `yaml:"host"`
        Port           int           `yaml:"port"`
        Database       string        `yaml:"database"`
        Username       string        `yaml:"username"`
        Password       string        `yaml:"password"`
        Table          string        `yaml:"table"`
        BatchSize      int           `yaml:"batch_size"`
        FlushInterval  time.Duration `yaml:"flush_interval"`
        MaxConnections int           `yaml:"max_connections"`
        MaxRetries     int           `yaml:"max_retries"`
        RetryDelay     time.Duration `yaml:"retry_delay"`
    } `yaml:"clickhouse"`
    
    Health struct {
        Port    string `yaml:"port"`
        Enabled bool   `yaml:"enabled"`
    } `yaml:"health"`
    
    Filters struct {
        Enabled          bool     `yaml:"enabled"`
        AllowedNetworks  []string `yaml:"allowed_networks"`
        DeniedNetworks   []string `yaml:"denied_networks"`
        AllowedProtocols []string `yaml:"allowed_protocols"`
        DeniedProtocols  []string `yaml:"denied_protocols"`
        MinPackets       uint64   `yaml:"min_packets"`
        MinBytes         uint64   `yaml:"min_bytes"`
    } `yaml:"filters"`
    
    Workers int `yaml:"workers"`
    Buffer  int `yaml:"buffer"`
    
    validatedFields []string
}

type FilterConfig struct {
    Enabled          bool
    AllowedNetworks  []*net.IPNet
    DeniedNetworks   []*net.IPNet
    AllowedProtocols []uint8
    DeniedProtocols  []uint8
    MinPackets       uint64
    MinBytes         uint64
}

func DefaultConfig() *Config {
    cfg := &Config{}
    cfg.UDP.Addr = "0.0.0.0"
    cfg.UDP.Port = 2055
    
    cfg.NetFlow.Versions = []int{5, 9}
    cfg.NetFlow.Fields = []string{}
    
    cfg.ClickHouse.Host = "localhost"
    cfg.ClickHouse.Port = 9000
    cfg.ClickHouse.Database = "default"
    cfg.ClickHouse.Table = "netflow"
    cfg.ClickHouse.BatchSize = 1000
    cfg.ClickHouse.FlushInterval = 5 * time.Second
    cfg.ClickHouse.MaxConnections = 10
    cfg.ClickHouse.MaxRetries = 3
    cfg.ClickHouse.RetryDelay = 1 * time.Second
    
    cfg.Health.Port = "8080"
    cfg.Health.Enabled = true
    
    cfg.Workers = 16
    cfg.Buffer = 10000
    
    if err := cfg.Validate(); err != nil {
        panic(fmt.Sprintf("Invalid default config: %v", err))
    }
    
    return cfg
}

// Validate проверяет и нормализует конфигурацию
func (c *Config) Validate() error {
    validatedFields, err := ValidateFields(c.NetFlow.Fields)
    if err != nil {
        return err
    }
    c.validatedFields = validatedFields
    return nil
}

// GetFieldNames возвращает валидированный список полей
func (c *Config) GetFieldNames() []string {
    if len(c.validatedFields) == 0 {
        return GetDefaultFields()
    }
    return c.validatedFields
}

// GetFieldTypes возвращает типы полей для создания таблицы
func (c *Config) GetFieldTypes() map[string]string {
    types := make(map[string]string)
    for _, field := range c.GetFieldNames() {
        types[field] = GetFieldType(field)
    }
    return types
}

// GetAvailableFields возвращает все доступные поля с описаниями
func (c *Config) GetAvailableFields() map[string]string {
    fields := make(map[string]string)
    for name, def := range AvailableFields {
        fields[name] = def.Description
    }
    return fields
}

// GetFilterConfig возвращает конфигурацию фильтров
func (c *Config) GetFilterConfig() (*FilterConfig, error) {
    if !c.Filters.Enabled {
        return nil, nil // Фильтрация отключена
    }
    
    cfg := &FilterConfig{
        MinPackets: c.Filters.MinPackets,
        MinBytes:   c.Filters.MinBytes,
    }
    
    // Парсим сети
    var err error
    cfg.AllowedNetworks, err = parseNetworks(c.Filters.AllowedNetworks)
    if err != nil {
        return nil, err
    }
    
    cfg.DeniedNetworks, err = parseNetworks(c.Filters.DeniedNetworks)
    if err != nil {
        return nil, err
    }
    
    // Парсим протоколы
    cfg.AllowedProtocols, err = parseProtocols(c.Filters.AllowedProtocols)
    if err != nil {
        return nil, err
    }
    
    cfg.DeniedProtocols, err = parseProtocols(c.Filters.DeniedProtocols)
    if err != nil {
        return nil, err
    }
    
    return cfg, nil
}

// parseNetworks парсит сети из строковых представлений
func parseNetworks(networks []string) ([]*net.IPNet, error) {
    var result []*net.IPNet
    for _, n := range networks {
        ipnet, err := ParseNetwork(n)
        if err != nil {
            return nil, fmt.Errorf("invalid network %s: %v", n, err)
        }
        result = append(result, ipnet)
    }
    return result, nil
}

// parseProtocols парсит протоколы из строковых представлений
func parseProtocols(protocols []string) ([]uint8, error) {
    var result []uint8
    for _, p := range protocols {
        if num, ok := ProtocolNumber(p); ok {
            result = append(result, num)
        } else {
            return nil, fmt.Errorf("unknown protocol: %s", p)
        }
    }
    return result, nil
}