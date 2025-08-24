package config

import (
    "fmt"
    "net"
)

// FieldDefinition определяет метаданные поля
type FieldDefinition struct {
    Name           string
    Required       bool
    Default        bool
    ClickHouseType string
    Description    string
}

// AvailableFields содержит все поддерживаемые поля с их метаданными
var AvailableFields = map[string]FieldDefinition{
    "timestamp":   {Name: "timestamp", Required: true, Default: true, ClickHouseType: "DateTime64(3)", Description: "Время получения записи"},
    "src_ip":      {Name: "src_ip", Required: true, Default: true, ClickHouseType: "IPv4", Description: "IP-адрес источника"},
    "dst_ip":      {Name: "dst_ip", Required: true, Default: true, ClickHouseType: "IPv4", Description: "IP-адрес назначения"},
    "src_port":    {Name: "src_port", Required: false, Default: true, ClickHouseType: "UInt16", Description: "Порт источника"},
    "dst_port":    {Name: "dst_port", Required: false, Default: true, ClickHouseType: "UInt16", Description: "Порт назначения"},
    "protocol":    {Name: "protocol", Required: false, Default: true, ClickHouseType: "UInt8", Description: "Протокол (6=TCP, 17=UDP)"},
    "in_bytes":    {Name: "in_bytes", Required: false, Default: true, ClickHouseType: "UInt64", Description: "Входящие байты"},
    "in_packets":  {Name: "in_packets", Required: false, Default: true, ClickHouseType: "UInt64", Description: "Входящие пакеты"},
    "out_bytes":   {Name: "out_bytes", Required: false, Default: false, ClickHouseType: "UInt64", Description: "Исходящие байты"},
    "out_packets": {Name: "out_packets", Required: false, Default: false, ClickHouseType: "UInt64", Description: "Исходящие пакеты"},
    "first_seen":  {Name: "first_seen", Required: false, Default: true, ClickHouseType: "DateTime64(3)", Description: "Время первого пакета в flow"},
    "last_seen":   {Name: "last_seen", Required: false, Default: true, ClickHouseType: "DateTime64(3)", Description: "Время последнего пакета в flow"},
    "tcp_flags":   {Name: "tcp_flags", Required: false, Default: true, ClickHouseType: "UInt8", Description: "Флаги TCP"},
    "tos":         {Name: "tos", Required: false, Default: true, ClickHouseType: "UInt8", Description: "Type of Service"},
    "src_as":      {Name: "src_as", Required: false, Default: true, ClickHouseType: "UInt64", Description: "AS номер источника"},
    "dst_as":      {Name: "dst_as", Required: false, Default: true, ClickHouseType: "UInt64", Description: "AS номер назначения"},
    "src_mask":    {Name: "src_mask", Required: false, Default: true, ClickHouseType: "UInt8", Description: "Маска источника"},
    "dst_mask":    {Name: "dst_mask", Required: false, Default: true, ClickHouseType: "UInt8", Description: "Маска назначения"},
    "next_hop":    {Name: "next_hop", Required: false, Default: true, ClickHouseType: "IPv4", Description: "Следующий хоп"},
    "src_vlan":    {Name: "src_vlan", Required: false, Default: false, ClickHouseType: "UInt16", Description: "VLAN источника"},
    "dst_vlan":    {Name: "dst_vlan", Required: false, Default: false, ClickHouseType: "UInt16", Description: "VLAN назначения"},
}

// ValidateFields проверяет и нормализует список полей
func ValidateFields(requestedFields []string) ([]string, error) {
    if len(requestedFields) == 0 {
        return GetDefaultFields(), nil
    }
    
    var result []string
    seen := make(map[string]bool)
    
    // Добавляем обязательные поля first
    for _, field := range []string{"timestamp", "src_ip", "dst_ip"} {
        if AvailableFields[field].Required {
            result = append(result, field)
            seen[field] = true
        }
    }
    
    // Добавляем запрошенные поля
    for _, field := range requestedFields {
        if _, exists := AvailableFields[field]; !exists {
            return nil, fmt.Errorf("unknown field: %s", field)
        }
        if !seen[field] {
            result = append(result, field)
            seen[field] = true
        }
    }
    
    return result, nil
}

// GetDefaultFields возвращает поля, включенные по умолчанию
func GetDefaultFields() []string {
    var fields []string
    for name, def := range AvailableFields {
        if def.Default || def.Required {
            fields = append(fields, name)
        }
    }
    return fields
}

// GetFieldType возвращает ClickHouse тип для поля
func GetFieldType(fieldName string) string {
    if def, exists := AvailableFields[fieldName]; exists {
        return def.ClickHouseType
    }
    return "String"
}

// GetFieldDescription возвращает описание поля
func GetFieldDescription(fieldName string) string {
    if def, exists := AvailableFields[fieldName]; exists {
        return def.Description
    }
    return "Unknown field"
}

// ParseNetwork парсит CIDR строку в IPNet
func ParseNetwork(cidr string) (*net.IPNet, error) {
    _, ipnet, err := net.ParseCIDR(cidr)
    return ipnet, err
}

// MustParseNetwork парсит CIDR строку или паникует
func MustParseNetwork(cidr string) *net.IPNet {
    ipnet, err := ParseNetwork(cidr)
    if err != nil {
        panic(err)
    }
    return ipnet
}

// ProtocolNumber возвращает номер протокола по имени
func ProtocolNumber(name string) (uint8, bool) {
    switch name {
    case "icmp":
        return 1, true
    case "tcp":
        return 6, true
    case "udp":
        return 17, true
    case "gre":
        return 47, true
    case "esp":
        return 50, true
    case "ah":
        return 51, true
    default:
        return 0, false
    }
}