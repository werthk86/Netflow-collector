package netflow

import (
    "net"
    "sync"
    "time"
)

// NetFlowRecord представляет запись NetFlow
type NetFlowRecord struct {
    Timestamp  time.Time `json:"timestamp"`
    SrcIP      net.IP    `json:"src_ip"`
    DstIP      net.IP    `json:"dst_ip"`
    SrcPort    uint16    `json:"src_port"`
    DstPort    uint16    `json:"dst_port"`
    Protocol   uint8     `json:"protocol"`
    InBytes    uint64    `json:"in_bytes"`
    InPackets  uint64    `json:"in_packets"`
    OutBytes   uint64    `json:"out_bytes,omitempty"`
    OutPackets uint64    `json:"out_packets,omitempty"`
    FirstSeen  time.Time `json:"first_seen,omitempty"`
    LastSeen   time.Time `json:"last_seen,omitempty"`
    TCPFlags   uint8     `json:"tcp_flags,omitempty"`
    ToS        uint8     `json:"tos,omitempty"`
    SrcAS      uint32    `json:"src_as,omitempty"`
    DstAS      uint32    `json:"dst_as,omitempty"`
    SrcMask    uint8     `json:"src_mask,omitempty"`
    DstMask    uint8     `json:"dst_mask,omitempty"`
    NextHop    net.IP    `json:"next_hop,omitempty"`
    SrcVlan    uint16    `json:"src_vlan,omitempty"`
    DstVlan    uint16    `json:"dst_vlan,omitempty"`
}

// NetFlowPacket представляет сырой NetFlow пакет
type NetFlowPacket struct {
    Data   []byte // Данные из пула
    Addr   string
    Length int
}

// PacketPool для переиспользования пакетов
var PacketPool = sync.Pool{
    New: func() interface{} {
        return &NetFlowPacket{
            Data: make([]byte, 9000), // Заранее выделяем буфер
        }
    },
}

// Reset очищает record для безопасного переиспользования
func (r *NetFlowRecord) Reset() {
    // Явно очищаем все поля, особенно указатели
    r.Timestamp = time.Time{}
    r.SrcIP = nil
    r.DstIP = nil
    r.NextHop = nil
    r.SrcPort = 0
    r.DstPort = 0
    r.Protocol = 0
    r.InBytes = 0
    r.InPackets = 0
    r.OutBytes = 0
    r.OutPackets = 0
    r.FirstSeen = time.Time{}
    r.LastSeen = time.Time{}
    r.TCPFlags = 0
    r.ToS = 0
    r.SrcAS = 0
    r.DstAS = 0
    r.SrcMask = 0
    r.DstMask = 0
    r.SrcVlan = 0
    r.DstVlan = 0
}

// BatchPool пул для батчей записей
var BatchPool = sync.Pool{
    New: func() interface{} {
        // Pre-allocate с разумной начальной емкостью
        return make([]NetFlowRecord, 0, 64)
    },
}

// GetBatch получает батч из пула
func GetBatch() []NetFlowRecord {
    batch := BatchPool.Get().([]NetFlowRecord)
    return batch[:0] // Сохраняем capacity, сбрасываем length
}

// PutBatch возвращает батч в пул
func PutBatch(batch []NetFlowRecord) {
    // Очищаем все записи в батче перед возвратом в пул
    for i := range batch {
        batch[i].Reset()
    }
    BatchPool.Put(batch[:0]) // Возвращаем с reset length
}

// RecordPool пул для отдельных записей (для парсера)
var RecordPool = sync.Pool{
    New: func() interface{} {
        return make([]NetFlowRecord, 0, 32) // Средний размер потока
    },
}

// GetRecords получает records из пула
func GetRecords() []NetFlowRecord {
    records := RecordPool.Get().([]NetFlowRecord)
    return records[:0] // Сохраняем capacity, сбрасываем length
}

// PutRecords возвращает records в пул
func PutRecords(records []NetFlowRecord) {
    // Очищаем все записи перед возвратом в пул
    for i := range records {
        records[i].Reset()
    }
    RecordPool.Put(records[:0]) // Возвращаем с reset length
}

// MemoryPool центральный пул памяти для всех компонентов
type MemoryPool struct {
    packetPool  *sync.Pool
    recordPool  *sync.Pool
    batchPool   *sync.Pool
    ipBufferPool *sync.Pool // Пул для временных IP буферов
}

// GlobalMemoryPool глобальный пул памяти
var GlobalMemoryPool = &MemoryPool{
    packetPool: &PacketPool,
    recordPool: &RecordPool,
    batchPool:  &BatchPool,
    ipBufferPool: &sync.Pool{
        New: func() interface{} {
            return make([]byte, 4) // Буфер для IP адресов
        },
    },
}

// GetPacket получает пакет из пула
func (mp *MemoryPool) GetPacket() *NetFlowPacket {
    return mp.packetPool.Get().(*NetFlowPacket)
}

// PutPacket возвращает пакет в пул
func (mp *MemoryPool) PutPacket(packet *NetFlowPacket) {
    packet.Addr = ""
    packet.Length = 0
    // Данные не очищаем - они будут перезаписаны
    mp.packetPool.Put(packet)
}

// GetRecords получает slice записей из пула
func (mp *MemoryPool) GetRecords() []NetFlowRecord {
    return mp.recordPool.Get().([]NetFlowRecord)[:0]
}

// PutRecords возвращает records в пул
func (mp *MemoryPool) PutRecords(records []NetFlowRecord) {
    for i := range records {
        records[i].Reset()
    }
    mp.recordPool.Put(records[:0])
}

// GetBatch получает большой батч из пула
func (mp *MemoryPool) GetBatch() []NetFlowRecord {
    return mp.batchPool.Get().([]NetFlowRecord)[:0]
}

// PutBatch возвращает батч в пул
func (mp *MemoryPool) PutBatch(batch []NetFlowRecord) {
    for i := range batch {
        batch[i].Reset()
    }
    mp.batchPool.Put(batch[:0])
}

// GetIPBuffer получает буфер для IP адресов
func (mp *MemoryPool) GetIPBuffer() []byte {
    return mp.ipBufferPool.Get().([]byte)
}

// PutIPBuffer возвращает буфер для IP адресов
func (mp *MemoryPool) PutIPBuffer(buf []byte) {
    // Очищаем буфер
    for i := range buf {
        buf[i] = 0
    }
    mp.ipBufferPool.Put(buf)
}

// GetDefaultBatchSize возвращает размер батча по умолчанию
func GetDefaultBatchSize() int {
    return 64
}

// GetDefaultRecordCapacity возвращает емкость по умолчанию для записей
func GetDefaultRecordCapacity() int {
    return 32
}