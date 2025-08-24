package netflow

import (
    "encoding/binary"
    "log"
    "net"
    "sync"
    "time"
)

type Parser struct {
    workerPool chan struct{}
    cfg        *Config
    // Пул для переиспользования slices записей
    recordPool *sync.Pool
}

type Config struct {
    Versions []int
    Fields   []string
}

func NewParser(workers int, cfg *Config) *Parser {
    return &Parser{
        workerPool: make(chan struct{}, workers),
        cfg:        cfg,
        recordPool: &sync.Pool{
            New: func() interface{} {
                // Pre-allocate slice с начальной емкостью
                return make([]NetFlowRecord, 0, 32) // Средний размер батча
            },
        },
    }
}

func (p *Parser) ParsePacket(data []byte) ([]NetFlowRecord, error) {
    if len(data) < 24 {
        return nil, nil
    }
    
    version := binary.BigEndian.Uint16(data[0:2])
    
    supported := false
    for _, v := range p.cfg.Versions {
        if int(version) == v {
            supported = true
            break
        }
    }
    
    if !supported {
        return nil, nil
    }
    
    switch version {
    case 5:
        return p.parseNetFlowV5(data)
    case 9:
        return p.parseNetFlowV9(data)
    default:
        return nil, nil
    }
}

func (p *Parser) parseNetFlowV5(data []byte) ([]NetFlowRecord, error) {
    if len(data) < 24 {
        return nil, nil
    }
    
    count := int(binary.BigEndian.Uint16(data[2:4]))
    if count <= 0 || len(data) < 24+count*48 {
        return nil, nil
    }
    
    // Берем slice из пула и pre-allocate нужную capacity
    records := p.recordPool.Get().([]NetFlowRecord)
    records = records[:0] // Очищаем slice, сохраняя capacity
    if cap(records) < count {
        // Если capacity недостаточно - увеличиваем
        records = make([]NetFlowRecord, 0, count)
    }
    
    baseTime := time.Now()
    
    // Pre-allocate IP buffers один раз
    ipBuffer := make([]byte, 4)
    
    for i := 0; i < count; i++ {
        offset := 24 + i*48
        if offset+48 > len(data) {
            break
        }
        
        // Используем pre-allocated buffer для IP
        copy(ipBuffer, data[offset:offset+4])
        srcIP := make([]byte, 4)
        copy(srcIP, ipBuffer)
        
        copy(ipBuffer, data[offset+4:offset+8])
        dstIP := make([]byte, 4)
        copy(dstIP, ipBuffer)
        
        copy(ipBuffer, data[offset+8:offset+12])
        nextHop := make([]byte, 4)
        copy(nextHop, ipBuffer)
        
        record := NetFlowRecord{
            Timestamp:  time.Now(),
            SrcIP:      net.IP(srcIP),
            DstIP:      net.IP(dstIP),
            NextHop:    net.IP(nextHop),
            InPackets:  uint64(binary.BigEndian.Uint32(data[offset+16 : offset+20])),
            InBytes:    uint64(binary.BigEndian.Uint32(data[offset+20 : offset+24])),
            FirstSeen:  baseTime.Add(-time.Duration(binary.BigEndian.Uint32(data[offset+24:offset+28])) * time.Second),
            LastSeen:   baseTime.Add(-time.Duration(binary.BigEndian.Uint32(data[offset+28:offset+32])) * time.Second),
            SrcPort:    binary.BigEndian.Uint16(data[offset+32 : offset+34]),
            DstPort:    binary.BigEndian.Uint16(data[offset+34 : offset+36]),
            Protocol:   data[offset+38],
            TCPFlags:   data[offset+39],
            ToS:        data[offset+40],
            SrcAS:      uint32(binary.BigEndian.Uint16(data[offset+42 : offset+44])),
            DstAS:      uint32(binary.BigEndian.Uint16(data[offset+44 : offset+46])),
            SrcMask:    data[offset+46],
            DstMask:    data[offset+47],
        }
        
        record = p.filterFields(record)
        records = append(records, record)
    }
    
    return records, nil
}

func (p *Parser) parseNetFlowV9(data []byte) ([]NetFlowRecord, error) {
    // Минимальная реализация с логированием для отладки
    if len(data) < 20 {
        return nil, nil
    }
    
    // Basic v9 header parsing
    version := binary.BigEndian.Uint16(data[0:2])
    count := int(binary.BigEndian.Uint16(data[2:4]))
    
    log.Printf("NetFlow v9 packet: version=%d, count=%d, length=%d", 
        version, count, len(data))
    
    // Возвращаем пустой результат, но логируем для отладки
    return nil, nil
}

func (p *Parser) filterFields(record NetFlowRecord) NetFlowRecord {
    // Создаем множество разрешенных полей
    allowedFields := make(map[string]bool)
    for _, field := range p.cfg.Fields {
        allowedFields[field] = true
    }
    
    // Очищаем поля, которые не разрешены
    if !allowedFields["timestamp"] { record.Timestamp = time.Time{} }
    if !allowedFields["src_ip"] { record.SrcIP = nil }
    if !allowedFields["dst_ip"] { record.DstIP = nil }
    if !allowedFields["next_hop"] { record.NextHop = nil }
    if !allowedFields["in_packets"] { record.InPackets = 0 }
    if !allowedFields["in_bytes"] { record.InBytes = 0 }
    if !allowedFields["out_packets"] { record.OutPackets = 0 }
    if !allowedFields["out_bytes"] { record.OutBytes = 0 }
    if !allowedFields["first_seen"] { record.FirstSeen = time.Time{} }
    if !allowedFields["last_seen"] { record.LastSeen = time.Time{} }
    if !allowedFields["src_port"] { record.SrcPort = 0 }
    if !allowedFields["dst_port"] { record.DstPort = 0 }
    if !allowedFields["protocol"] { record.Protocol = 0 }
    if !allowedFields["tcp_flags"] { record.TCPFlags = 0 }
    if !allowedFields["tos"] { record.ToS = 0 }
    if !allowedFields["src_as"] { record.SrcAS = 0 }
    if !allowedFields["dst_as"] { record.DstAS = 0 }
    if !allowedFields["src_mask"] { record.SrcMask = 0 }
    if !allowedFields["dst_mask"] { record.DstMask = 0 }
    if !allowedFields["src_vlan"] { record.SrcVlan = 0 }
    if !allowedFields["dst_vlan"] { record.DstVlan = 0 }
    
    return record
}

// ReleaseRecords возвращает records в пул для переиспользования
func (p *Parser) ReleaseRecords(records []NetFlowRecord) {
    // Очищаем sensitive data перед возвратом в пул
    for i := range records {
        records[i] = NetFlowRecord{} // Zero out the record
    }
    p.recordPool.Put(records[:0]) // Возвращаем с reset length
}