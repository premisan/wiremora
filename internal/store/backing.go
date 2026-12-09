package store

import (
	"bufio"
	"os"
	"sync"
	"time"

	"github.com/premisan/wireremora/internal/pcapio"
)

// rawEntry indexes a single packet's raw wire bytes in the disk backing file (28 bytes/packet).
type rawEntry struct {
	Offset   int64
	CapLen   uint32
	OrigLen  uint32
	LinkType uint32
	TSNano   int64
}

// rawBacking stores raw packet payloads in an OS-cached temporary file so multi-GB
// captures never exhaust Go heap memory while preserving microsecond random reads.
type rawBacking struct {
	mu      sync.Mutex
	file    *os.File
	path    string
	bw      *bufio.Writer
	written int64
	dirty   bool
	entries []rawEntry
}

func newRawBacking() *rawBacking {
	return &rawBacking{}
}

func (b *rawBacking) ensureFile() error {
	if b.file != nil {
		return nil
	}
	f, err := os.CreateTemp("", "wireremora-raw-*.bin")
	if err != nil {
		return err
	}
	b.file = f
	b.path = f.Name()
	b.bw = bufio.NewWriterSize(f, 256*1024)
	b.written = 0
	b.dirty = false
	return nil
}

// Append writes a RawPacket's wire bytes sequentially to the backing file.
func (b *rawBacking) Append(raw *pcapio.RawPacket) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if err := b.ensureFile(); err != nil {
		return err
	}
	off := b.written
	if len(raw.Data) > 0 {
		n, err := b.bw.Write(raw.Data)
		if err != nil {
			return err
		}
		b.written += int64(n)
		b.dirty = true
	}
	b.entries = append(b.entries, rawEntry{
		Offset:   off,
		CapLen:   uint32(len(raw.Data)),
		OrigLen:  uint32(raw.OriginalLen),
		LinkType: raw.LinkType,
		TSNano:   raw.Timestamp.UnixNano(),
	})
	return nil
}

// ReadBytes returns the raw frame bytes for 1-based packet ID.
func (b *rawBacking) ReadBytes(id int) []byte {
	b.mu.Lock()
	if id < 1 || id > len(b.entries) || b.file == nil {
		b.mu.Unlock()
		return nil
	}
	e := b.entries[id-1]
	if b.dirty {
		_ = b.bw.Flush()
		b.dirty = false
	}
	f := b.file
	b.mu.Unlock()

	if e.CapLen == 0 {
		return nil
	}
	buf := make([]byte, e.CapLen)
	if _, err := f.ReadAt(buf, e.Offset); err != nil {
		return nil
	}
	return buf
}

// ReadRaw reconstructs a pcapio.RawPacket for 1-based packet ID.
func (b *rawBacking) ReadRaw(id int) *pcapio.RawPacket {
	b.mu.Lock()
	if id < 1 || id > len(b.entries) || b.file == nil {
		b.mu.Unlock()
		return nil
	}
	e := b.entries[id-1]
	if b.dirty {
		_ = b.bw.Flush()
		b.dirty = false
	}
	f := b.file
	b.mu.Unlock()

	var data []byte
	if e.CapLen > 0 {
		data = make([]byte, e.CapLen)
		if _, err := f.ReadAt(data, e.Offset); err != nil {
			return nil
		}
	}
	return &pcapio.RawPacket{
		Timestamp:   time.Unix(0, e.TSNano).UTC(),
		CaptureLen:  int(e.CapLen),
		OriginalLen: int(e.OrigLen),
		LinkType:    e.LinkType,
		Data:        data,
	}
}

// Reset removes the current backing file and clears all indexed entries.
func (b *rawBacking) Reset() {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.file != nil {
		_ = b.file.Close()
		b.file = nil
	}
	if b.path != "" {
		_ = os.Remove(b.path)
		b.path = ""
	}
	b.bw = nil
	b.written = 0
	b.dirty = false
	b.entries = nil
}

// Close cleans up the temporary backing file on process exit.
func (b *rawBacking) Close() {
	b.Reset()
}
