package netflow

import (
    "net"
    "strings"
    "sync"
)

// FilterConfig конфигурация фильтров
type FilterConfig struct {
    // Фильтрация по IP адресам
    AllowedNetworks    []*net.IPNet  `yaml:"allowed_networks"`
    DeniedNetworks     []*net.IPNet  `yaml:"denied_networks"`
    AllowedSrcNetworks []*net.IPNet  `yaml:"allowed_src_networks"`
    AllowedDstNetworks []*net.IPNet  `yaml:"allowed_dst_networks"`
    DeniedSrcNetworks  []*net.IPNet  `yaml:"denied_src_networks"`
    DeniedDstNetworks  []*net.IPNet  `yaml:"denied_dst_networks"`
    
    // Фильтрация по протоколам
    AllowedProtocols   []uint8       `yaml:"allowed_protocols"`
    DeniedProtocols    []uint8       `yaml:"denied_protocols"`
    
    // Фильтрация по портам
    AllowedSrcPorts    []uint16      `yaml:"allowed_src_ports"`
    AllowedDstPorts    []uint16      `yaml:"allowed_dst_ports"`
    DeniedSrcPorts     []uint16      `yaml:"denied_src_ports"`
    DeniedDstPorts     []uint16      `yaml:"denied_dst_ports"`
    
    // Дополнительные фильтры
    MinPackets         uint64        `yaml:"min_packets"`
    MinBytes           uint64        `yaml:"min_bytes"`
}

// FastFilterConfig оптимизированная конфигурация фильтров
type FastFilterConfig struct {
    // Быстрые битовые маски
    protocolMask [256]bool
    
    // Pre-compiled сети
    allowedNetworks    []*net.IPNet
    deniedNetworks     []*net.IPNet
    allowedSrcNetworks []*net.IPNet  
    allowedDstNetworks []*net.IPNet
    deniedSrcNetworks  []*net.IPNet
    deniedDstNetworks  []*net.IPNet
    
    // Битные карты портов
    allowedSrcPorts *PortBitmap
    allowedDstPorts *PortBitmap  
    deniedSrcPorts  *PortBitmap
    deniedDstPorts  *PortBitmap
    
    // Быстрые проверки
    minPackets      uint64
    minBytes        uint64
    hasIPFilters    bool
    hasPortFilters  bool
    hasProtoFilters bool
    
    // Кэши для IP проверок
    ipCache *IPCheckCache
}

// PortBitmap битовая карта для портов
type PortBitmap struct {
    bits [1024]uint64 // 65536 битов = 1024 * 64
}

// IPCheckCache кэш результатов проверки IP
type IPCheckCache struct {
    sync.RWMutex
    cache   map[string]bool
    maxSize int
}

// NewPortBitmap создает новую битовую карту портов
func NewPortBitmap() *PortBitmap {
    return &PortBitmap{}
}

// Set устанавливает бит для порта
func (p *PortBitmap) Set(port uint16) {
    idx := port / 64
    bit := port % 64
    p.bits[idx] |= (1 << bit)
}

// Contains проверяет наличие порта
func (p *PortBitmap) Contains(port uint16) bool {
    if p == nil {
        return false
    }
    idx := port / 64
    bit := port % 64
    return (p.bits[idx] & (1 << bit)) != 0
}

// IsEmpty проверяет пустая ли битовая карта
func (p *PortBitmap) IsEmpty() bool {
    if p == nil {
        return true
    }
    for i := range p.bits {
        if p.bits[i] != 0 {
            return false
        }
    }
    return true
}

// NewIPCheckCache создает новый кэш IP проверок
func NewIPCheckCache(maxSize int) *IPCheckCache {
    return &IPCheckCache{
        cache:   make(map[string]bool),
        maxSize: maxSize,
    }
}

// Check проверяет IP с кэшированием
func (c *IPCheckCache) Check(ip net.IP, networks []*net.IPNet) bool {
    if ip == nil || len(networks) == 0 {
        return false
    }
    
    ipStr := ip.String()
    
    // Читаем из кэша
    c.RLock()
    if result, exists := c.cache[ipStr]; exists {
        c.RUnlock()
        return result
    }
    c.RUnlock()
    
    // Вычисляем результат
    result := false
    for _, network := range networks {
        if network.Contains(ip) {
            result = true
            break
        }
    }
    
    // Пишем в кэш
    c.Lock()
    if len(c.cache) >= c.maxSize {
        // Простое удаление первого элемента
        for k := range c.cache {
            delete(c.cache, k)
            break
        }
    }
    c.cache[ipStr] = result
    c.Unlock()
    
    return result
}

// NewFastFilter создает оптимизированный фильтр
func NewFastFilter(cfg *FilterConfig) *FastFilterConfig {
    fast := &FastFilterConfig{
        minPackets:       cfg.MinPackets,
        minBytes:         cfg.MinBytes,
        allowedSrcPorts:  NewPortBitmap(),
        allowedDstPorts:  NewPortBitmap(),
        deniedSrcPorts:   NewPortBitmap(),
        deniedDstPorts:   NewPortBitmap(),
        ipCache:          NewIPCheckCache(10000), // Кэш на 10k IP
    }
    
    // Копируем сети
    fast.allowedNetworks = cfg.AllowedNetworks
    fast.deniedNetworks = cfg.DeniedNetworks
    fast.allowedSrcNetworks = cfg.AllowedSrcNetworks
    fast.allowedDstNetworks = cfg.AllowedDstNetworks  
    fast.deniedSrcNetworks = cfg.DeniedSrcNetworks
    fast.deniedDstNetworks = cfg.DeniedDstNetworks
    
    // Pre-compile протоколы в битовую маску
    for i := range fast.protocolMask {
        fast.protocolMask[i] = true // По умолчанию все разрешено
    }
    
    // Запрещенные протоколы
    for _, proto := range cfg.DeniedProtocols {
        fast.protocolMask[proto] = false
    }
    
    // Разрешенные протоколы (если specified)
    if len(cfg.AllowedProtocols) > 0 {
        // Сначала запрещаем все
        for i := range fast.protocolMask {
            fast.protocolMask[i] = false
        }
        // Затем разрешаем только указанные
        for _, proto := range cfg.AllowedProtocols {
            fast.protocolMask[proto] = true
        }
    }
    
    // Pre-compile порты в битовые карты
    for _, port := range cfg.AllowedSrcPorts {
        fast.allowedSrcPorts.Set(port)
    }
    for _, port := range cfg.AllowedDstPorts {
        fast.allowedDstPorts.Set(port)
    }
    for _, port := range cfg.DeniedSrcPorts {
        fast.deniedSrcPorts.Set(port)
    }
    for _, port := range cfg.DeniedDstPorts {
        fast.deniedDstPorts.Set(port)
    }
    
    // Флаги для быстрых проверок
    fast.hasIPFilters = len(fast.allowedNetworks) > 0 || len(fast.deniedNetworks) > 0 ||
                       len(fast.allowedSrcNetworks) > 0 || len(fast.allowedDstNetworks) > 0 ||
                       len(fast.deniedSrcNetworks) > 0 || len(fast.deniedDstNetworks) > 0
    
    fast.hasPortFilters = !fast.allowedSrcPorts.IsEmpty() || !fast.allowedDstPorts.IsEmpty() ||
                         !fast.deniedSrcPorts.IsEmpty() || !fast.deniedDstPorts.IsEmpty()
    
    fast.hasProtoFilters = len(cfg.AllowedProtocols) > 0 || len(cfg.DeniedProtocols) > 0
    
    return fast
}

// FastFilterRecord быстрая фильтрация записи
func (f *FastFilterConfig) FastFilterRecord(record *NetFlowRecord) bool {
    // Быстрые проверки в порядке возрастания стоимости
    if f.minPackets > 0 && record.InPackets < f.minPackets {
        return false
    }
    if f.minBytes > 0 && record.InBytes < f.minBytes {
        return false
    }
    
    // Быстрая проверка протокола (O(1))
    if f.hasProtoFilters && !f.protocolMask[record.Protocol] {
        return false
    }
    
    // Проверка портов (O(1))
    if f.hasPortFilters && !f.fastFilterPorts(record.SrcPort, record.DstPort) {
        return false
    }
    
    // Проверка IP (самая дорогая)
    if f.hasIPFilters && !f.fastFilterIP(record.SrcIP, record.DstIP) {
        return false
    }
    
    return true
}

// fastFilterPorts быстрая проверка портов
func (f *FastFilterConfig) fastFilterPorts(srcPort, dstPort uint16) bool {
    // Denied ports first
    if f.deniedSrcPorts.Contains(srcPort) || f.deniedDstPorts.Contains(dstPort) {
        return false
    }
    
    // Allowed ports (если specified)
    hasAllowedSrc := !f.allowedSrcPorts.IsEmpty()
    hasAllowedDst := !f.allowedDstPorts.IsEmpty()
    
    if hasAllowedSrc && hasAllowedDst {
        return f.allowedSrcPorts.Contains(srcPort) && f.allowedDstPorts.Contains(dstPort)
    }
    if hasAllowedSrc && !f.allowedSrcPorts.Contains(srcPort) {
        return false
    }
    if hasAllowedDst && !f.allowedDstPorts.Contains(dstPort) {
        return false
    }
    
    return true
}

// fastFilterIP быстрая проверка IP
func (f *FastFilterConfig) fastFilterIP(srcIP, dstIP net.IP) bool {
    // Denied networks first
    if len(f.deniedNetworks) > 0 {
        if f.ipCache.Check(srcIP, f.deniedNetworks) || f.ipCache.Check(dstIP, f.deniedNetworks) {
            return false
        }
    }
    if len(f.deniedSrcNetworks) > 0 && f.ipCache.Check(srcIP, f.deniedSrcNetworks) {
        return false
    }
    if len(f.deniedDstNetworks) > 0 && f.ipCache.Check(dstIP, f.deniedDstNetworks) {
        return false
    }
    
    // Allowed networks
    if len(f.allowedNetworks) > 0 {
        if !f.ipCache.Check(srcIP, f.allowedNetworks) && !f.ipCache.Check(dstIP, f.allowedNetworks) {
            return false
        }
    }
    if len(f.allowedSrcNetworks) > 0 && !f.ipCache.Check(srcIP, f.allowedSrcNetworks) {
        return false
    }
    if len(f.allowedDstNetworks) > 0 && !f.ipCache.Check(dstIP, f.allowedDstNetworks) {
        return false
    }
    
    return true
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

// ProtocolName возвращает имя протокола по номеру
func ProtocolName(protocol uint8) string {
    switch protocol {
    case 1:
        return "icmp"
    case 6:
        return "tcp"
    case 17:
        return "udp"
    case 47:
        return "gre"
    case 50:
        return "esp"
    case 51:
        return "ah"
    default:
        return "unknown"
    }
}

// ProtocolNumber возвращает номер протокола по имени
func ProtocolNumber(name string) (uint8, bool) {
    switch strings.ToLower(name) {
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