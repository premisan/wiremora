package pcapio

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"strings"
	"time"
)

// Common PCAP Link-Layer Header Types (DLT_*).
const (
	LinkTypeNull      uint32 = 0   // BSD loopback encapsulation
	LinkTypeEthernet  uint32 = 1   // IEEE 802.3 Ethernet
	LinkTypeRaw       uint32 = 101 // Raw IP (IPv4 or IPv6)
	LinkTypeLoop      uint32 = 108 // OpenBSD loopback encapsulation
	LinkTypeLinuxSLL  uint32 = 113 // Linux cooked capture v1
	LinkTypeLinuxSLL2 uint32 = 276 // Linux cooked capture v2
)

// RawPacket represents a single packet read from a PCAP/PCAPNG stream.
type RawPacket struct {
	Timestamp   time.Time
	CaptureLen  int
	OriginalLen int
	LinkType    uint32
	Data        []byte
	Comment     string // Optional PCAPNG EPB opt_comment (Wireshark compatible)
}

type formatKind int

const (
	formatPCAP formatKind = iota + 1
	formatPCAPNG
)

type ngInterface struct {
	linkType uint32
	tsResol  float64 // seconds per unit (default 1e-6)
}

// Reader reads packets sequentially from either classic PCAP or PCAPNG streams.
type Reader struct {
	br         *bufio.Reader
	format     formatKind
	byteOrder  binary.ByteOrder
	nanosecond bool
	linkType   uint32
	interfaces []ngInterface
}

// NewReader inspects the stream magic header and prepares a streaming Reader.
func NewReader(r io.Reader) (*Reader, error) {
	br := bufio.NewReaderSize(r, 64*1024)
	magicBytes, err := br.Peek(4)
	if err != nil {
		return nil, fmt.Errorf("read capture magic: %w", err)
	}

	magicBE := binary.BigEndian.Uint32(magicBytes)
	switch magicBE {
	case 0xa1b2c3d4: // Big-endian microsecond PCAP
		return initPCAP(br, binary.BigEndian, false)
	case 0xd4c3b2a1: // Little-endian microsecond PCAP
		return initPCAP(br, binary.LittleEndian, false)
	case 0xa1b23c4d: // Big-endian nanosecond PCAP
		return initPCAP(br, binary.BigEndian, true)
	case 0x4d3cb2a1: // Little-endian nanosecond PCAP
		return initPCAP(br, binary.LittleEndian, true)
	case 0x0a0d0d0a: // PCAPNG Section Header Block
		return &Reader{
			br:        br,
			format:    formatPCAPNG,
			byteOrder: binary.LittleEndian,
		}, nil
	default:
		return nil, fmt.Errorf("unsupported capture format magic: 0x%08x", magicBE)
	}
}

func initPCAP(br *bufio.Reader, bo binary.ByteOrder, ns bool) (*Reader, error) {
	var hdr [24]byte
	if _, err := io.ReadFull(br, hdr[:]); err != nil {
		return nil, fmt.Errorf("read pcap global header: %w", err)
	}
	linkType := bo.Uint32(hdr[20:24])
	return &Reader{
		br:         br,
		format:     formatPCAP,
		byteOrder:  bo,
		nanosecond: ns,
		linkType:   linkType,
	}, nil
}

// LinkType returns the default link type (for classic PCAP or first PCAPNG interface).
func (r *Reader) LinkType() uint32 {
	if r.format == formatPCAPNG && len(r.interfaces) > 0 {
		return r.interfaces[0].linkType
	}
	return r.linkType
}

// NextPacket returns the next packet from the stream, or io.EOF when finished.
func (r *Reader) NextPacket() (*RawPacket, error) {
	if r.format == formatPCAP {
		return r.nextPCAPPacket()
	}
	return r.nextPCAPNGPacket()
}

func (r *Reader) nextPCAPPacket() (*RawPacket, error) {
	var hdr [16]byte
	if _, err := io.ReadFull(r.br, hdr[:]); err != nil {
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			return nil, io.EOF
		}
		return nil, err
	}
	tsSec := r.byteOrder.Uint32(hdr[0:4])
	tsSub := r.byteOrder.Uint32(hdr[4:8])
	inclLen := r.byteOrder.Uint32(hdr[8:12])
	origLen := r.byteOrder.Uint32(hdr[12:16])

	if inclLen > 16*1024*1024 {
		return nil, fmt.Errorf("pcap packet length too large: %d", inclLen)
	}

	data := make([]byte, inclLen)
	if _, err := io.ReadFull(r.br, data); err != nil {
		return nil, fmt.Errorf("read pcap packet data: %w", err)
	}

	var nsec int64
	if r.nanosecond {
		nsec = int64(tsSub)
	} else {
		nsec = int64(tsSub) * 1000
	}

	return &RawPacket{
		Timestamp:   time.Unix(int64(tsSec), nsec).UTC(),
		CaptureLen:  int(inclLen),
		OriginalLen: int(origLen),
		LinkType:    r.linkType,
		Data:        data,
	}, nil
}

const (
	ngBlockSHB uint32 = 0x0a0d0d0a
	ngBlockIDB uint32 = 0x00000001
	ngBlockOPB uint32 = 0x00000002
	ngBlockSPB uint32 = 0x00000003
	ngBlockEPB uint32 = 0x00000006
)

func (r *Reader) nextPCAPNGPacket() (*RawPacket, error) {
	for {
		var head [8]byte
		if _, err := io.ReadFull(r.br, head[:]); err != nil {
			if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
				return nil, io.EOF
			}
			return nil, err
		}

		// SHB is symmetric 0x0a0d0d0a regardless of endianness.
		if binary.BigEndian.Uint32(head[0:4]) == ngBlockSHB {
			if err := r.parseSHB(head); err != nil {
				return nil, err
			}
			continue
		}

		blockType := r.byteOrder.Uint32(head[0:4])
		blockLen := r.byteOrder.Uint32(head[4:8])
		if blockLen < 12 || blockLen > 32*1024*1024 {
			return nil, fmt.Errorf("invalid pcapng block length %d for type 0x%08x", blockLen, blockType)
		}

		bodyAndTrailer := make([]byte, blockLen-8)
		if _, err := io.ReadFull(r.br, bodyAndTrailer); err != nil {
			return nil, fmt.Errorf("read pcapng block body: %w", err)
		}
		body := bodyAndTrailer[:len(bodyAndTrailer)-4]

		switch blockType {
		case ngBlockIDB:
			r.parseIDB(body)
		case ngBlockEPB:
			if pkt := r.parseEPB(body); pkt != nil {
				return pkt, nil
			}
		case ngBlockSPB:
			if pkt := r.parseSPB(body); pkt != nil {
				return pkt, nil
			}
		case ngBlockOPB:
			if pkt := r.parseOPB(body); pkt != nil {
				return pkt, nil
			}
		default:
			// Ignore interface statistics, name resolution, decryption blocks, etc.
		}
	}
}

func (r *Reader) parseSHB(head [8]byte) error {
	var bom [4]byte
	if _, err := io.ReadFull(r.br, bom[:]); err != nil {
		return fmt.Errorf("read shb byte order magic: %w", err)
	}
	if binary.LittleEndian.Uint32(bom[:]) == 0x1a2b3c4d {
		r.byteOrder = binary.LittleEndian
	} else if binary.BigEndian.Uint32(bom[:]) == 0x1a2b3c4d {
		r.byteOrder = binary.BigEndian
	} else {
		return fmt.Errorf("invalid pcapng SHB byte order magic: %x", bom)
	}

	blockLen := r.byteOrder.Uint32(head[4:8])
	if blockLen < 28 || blockLen > 16*1024*1024 {
		return fmt.Errorf("invalid SHB block length: %d", blockLen)
	}
	// Already consumed 8 (type+len) + 4 (bom) = 12 bytes.
	rem := int(blockLen) - 12
	if _, err := io.CopyN(io.Discard, r.br, int64(rem)); err != nil {
		return fmt.Errorf("skip SHB remainder: %w", err)
	}
	r.interfaces = r.interfaces[:0]
	return nil
}

func (r *Reader) parseIDB(body []byte) {
	if len(body) < 8 {
		return
	}
	lt := uint32(r.byteOrder.Uint16(body[0:2]))
	iface := ngInterface{
		linkType: lt,
		tsResol:  1e-6,
	}
	// Parse options starting at offset 8 for if_tsresol (code 9).
	opts := body[8:]
	for len(opts) >= 4 {
		code := r.byteOrder.Uint16(opts[0:2])
		optLen := int(r.byteOrder.Uint16(opts[2:4]))
		opts = opts[4:]
		if code == 0 { // opt_endofopt
			break
		}
		if optLen > len(opts) {
			break
		}
		if code == 9 && optLen >= 1 {
			v := opts[0]
			if v&0x80 != 0 {
				iface.tsResol = math.Pow(2, -float64(v&0x7f))
			} else {
				iface.tsResol = math.Pow10(-int(v))
			}
		}
		padded := (optLen + 3) &^ 3
		if padded > len(opts) {
			break
		}
		opts = opts[padded:]
	}
	r.interfaces = append(r.interfaces, iface)
}

func (r *Reader) parseEPB(body []byte) *RawPacket {
	if len(body) < 20 {
		return nil
	}
	ifaceID := int(r.byteOrder.Uint32(body[0:4]))
	tsHigh := uint64(r.byteOrder.Uint32(body[4:8]))
	tsLow := uint64(r.byteOrder.Uint32(body[8:12]))
	capLen := int(r.byteOrder.Uint32(body[12:16]))
	origLen := int(r.byteOrder.Uint32(body[16:20]))
	if 20+capLen > len(body) {
		return nil
	}
	lt := LinkTypeEthernet
	tsResol := 1e-6
	if ifaceID >= 0 && ifaceID < len(r.interfaces) {
		lt = r.interfaces[ifaceID].linkType
		tsResol = r.interfaces[ifaceID].tsResol
	}
	tsRaw := (tsHigh << 32) | tsLow
	ts := ngTimestamp(tsRaw, tsResol)

	data := make([]byte, capLen)
	copy(data, body[20:20+capLen])

	// Parse optional EPB options (e.g., opt_comment = code 1) after 32-bit padded packet data.
	var comments []string
	paddedCap := (capLen + 3) &^ 3
	if 20+paddedCap < len(body) {
		opts := body[20+paddedCap:]
		for len(opts) >= 4 {
			code := r.byteOrder.Uint16(opts[0:2])
			optLen := int(r.byteOrder.Uint16(opts[2:4]))
			opts = opts[4:]
			if code == 0 { // opt_endofopt
				break
			}
			if optLen > len(opts) {
				break
			}
			if code == 1 && optLen > 0 {
				comments = append(comments, string(opts[:optLen]))
			}
			padded := (optLen + 3) &^ 3
			if padded > len(opts) {
				break
			}
			opts = opts[padded:]
		}
	}

	return &RawPacket{
		Timestamp:   ts,
		CaptureLen:  capLen,
		OriginalLen: origLen,
		LinkType:    lt,
		Data:        data,
		Comment:     strings.Join(comments, "\n"),
	}
}

func (r *Reader) parseSPB(body []byte) *RawPacket {
	if len(body) < 4 {
		return nil
	}
	origLen := int(r.byteOrder.Uint32(body[0:4]))
	capLen := len(body) - 4
	if origLen < capLen {
		capLen = origLen
	}
	lt := LinkTypeEthernet
	if len(r.interfaces) > 0 {
		lt = r.interfaces[0].linkType
	}
	data := make([]byte, capLen)
	copy(data, body[4:4+capLen])
	return &RawPacket{
		Timestamp:   time.Now().UTC(),
		CaptureLen:  capLen,
		OriginalLen: origLen,
		LinkType:    lt,
		Data:        data,
	}
}

func (r *Reader) parseOPB(body []byte) *RawPacket {
	if len(body) < 20 {
		return nil
	}
	ifaceID := int(r.byteOrder.Uint16(body[0:2]))
	tsHigh := uint64(r.byteOrder.Uint32(body[4:8]))
	tsLow := uint64(r.byteOrder.Uint32(body[8:12]))
	capLen := int(r.byteOrder.Uint32(body[12:16]))
	origLen := int(r.byteOrder.Uint32(body[16:20]))
	if 20+capLen > len(body) {
		return nil
	}
	lt := LinkTypeEthernet
	tsResol := 1e-6
	if ifaceID >= 0 && ifaceID < len(r.interfaces) {
		lt = r.interfaces[ifaceID].linkType
		tsResol = r.interfaces[ifaceID].tsResol
	}
	tsRaw := (tsHigh << 32) | tsLow
	data := make([]byte, capLen)
	copy(data, body[20:20+capLen])
	return &RawPacket{
		Timestamp:   ngTimestamp(tsRaw, tsResol),
		CaptureLen:  capLen,
		OriginalLen: origLen,
		LinkType:    lt,
		Data:        data,
	}
}

func ngTimestamp(raw uint64, resol float64) time.Time {
	if resol == 1e-6 {
		sec := int64(raw / 1_000_000)
		nsec := int64(raw%1_000_000) * 1000
		return time.Unix(sec, nsec).UTC()
	}
	if resol == 1e-9 {
		sec := int64(raw / 1_000_000_000)
		nsec := int64(raw % 1_000_000_000)
		return time.Unix(sec, nsec).UTC()
	}
	totalSec := float64(raw) * resol
	sec := int64(totalSec)
	nsec := int64((totalSec - float64(sec)) * 1e9)
	return time.Unix(sec, nsec).UTC()
}

// WritePCAP encodes RawPackets into classic little-endian microsecond PCAP format.
func WritePCAP(w io.Writer, linkType uint32, packets []*RawPacket) error {
	return WritePCAPStream(w, linkType, len(packets), func(i int) *RawPacket { return packets[i] })
}

// WritePCAPStream streams count packets lazily via get(i) into classic PCAP format.
func WritePCAPStream(w io.Writer, linkType uint32, count int, get func(int) *RawPacket) error {
	bw := bufio.NewWriterSize(w, 64*1024)
	var ghdr [24]byte
	binary.LittleEndian.PutUint32(ghdr[0:4], 0xa1b2c3d4)
	binary.LittleEndian.PutUint16(ghdr[4:6], 2)
	binary.LittleEndian.PutUint16(ghdr[6:8], 4)
	binary.LittleEndian.PutUint32(ghdr[8:12], 0)
	binary.LittleEndian.PutUint32(ghdr[12:16], 0)
	binary.LittleEndian.PutUint32(ghdr[16:20], 65535)
	binary.LittleEndian.PutUint32(ghdr[20:24], linkType)
	if _, err := bw.Write(ghdr[:]); err != nil {
		return err
	}

	var phdr [16]byte
	for i := 0; i < count; i++ {
		p := get(i)
		if p == nil {
			continue
		}
		sec := uint32(p.Timestamp.Unix())
		usec := uint32(p.Timestamp.Nanosecond() / 1000)
		capLen := uint32(len(p.Data))
		origLen := uint32(p.OriginalLen)
		if origLen < capLen {
			origLen = capLen
		}
		binary.LittleEndian.PutUint32(phdr[0:4], sec)
		binary.LittleEndian.PutUint32(phdr[4:8], usec)
		binary.LittleEndian.PutUint32(phdr[8:12], capLen)
		binary.LittleEndian.PutUint32(phdr[12:16], origLen)
		if _, err := bw.Write(phdr[:]); err != nil {
			return err
		}
		if _, err := bw.Write(p.Data); err != nil {
			return err
		}
	}
	return bw.Flush()
}

// WritePCAPNG encodes RawPackets into PCAPNG format, preserving per-packet Comments
// via standard EPB opt_comment (code 1) blocks compatible with Wireshark.
func WritePCAPNG(w io.Writer, defaultLinkType uint32, packets []*RawPacket) error {
	return WritePCAPNGStream(w, defaultLinkType, len(packets), func(i int) *RawPacket { return packets[i] })
}

// WritePCAPNGStream streams count packets lazily via get(i) into PCAPNG format without buffering all packets in RAM.
func WritePCAPNGStream(w io.Writer, defaultLinkType uint32, count int, get func(int) *RawPacket) error {
	bw := bufio.NewWriterSize(w, 64*1024)
	writeBlock := func(blockType uint32, body []byte) error {
		pad := (4 - (len(body) % 4)) % 4
		total := uint32(12 + len(body) + pad)
		var head [8]byte
		binary.LittleEndian.PutUint32(head[0:4], blockType)
		binary.LittleEndian.PutUint32(head[4:8], total)
		if _, err := bw.Write(head[:]); err != nil {
			return err
		}
		if _, err := bw.Write(body); err != nil {
			return err
		}
		if pad > 0 {
			var zeros [4]byte
			if _, err := bw.Write(zeros[:pad]); err != nil {
				return err
			}
		}
		var tail [4]byte
		binary.LittleEndian.PutUint32(tail[:], total)
		_, err := bw.Write(tail[:])
		return err
	}

	appendOpt := func(buf *bytes.Buffer, code uint16, val []byte) {
		var hdr [4]byte
		binary.LittleEndian.PutUint16(hdr[0:2], code)
		binary.LittleEndian.PutUint16(hdr[2:4], uint16(len(val)))
		buf.Write(hdr[:])
		buf.Write(val)
		if pad := (4 - (len(val) % 4)) % 4; pad > 0 {
			var zeros [4]byte
			buf.Write(zeros[:pad])
		}
	}

	// 1. Section Header Block (SHB)
	var shb bytes.Buffer
	var shbFixed [16]byte
	binary.LittleEndian.PutUint32(shbFixed[0:4], 0x1a2b3c4d)
	binary.LittleEndian.PutUint16(shbFixed[4:6], 1)
	binary.LittleEndian.PutUint16(shbFixed[6:8], 0)
	binary.LittleEndian.PutUint64(shbFixed[8:16], ^uint64(0))
	shb.Write(shbFixed[:])
	appendOpt(&shb, 4, []byte("WireRemora"))
	appendOpt(&shb, 0, nil)
	if err := writeBlock(ngBlockSHB, shb.Bytes()); err != nil {
		return err
	}

	// 2. Emit default IDB (and dynamically emit additional IDBs if a packet has a different LinkType)
	ifaceByLT := make(map[uint32]uint32)
	emitIDB := func(lt uint32) (uint32, error) {
		id := uint32(len(ifaceByLT))
		ifaceByLT[lt] = id
		var idb bytes.Buffer
		var idbFixed [8]byte
		binary.LittleEndian.PutUint16(idbFixed[0:2], uint16(lt))
		binary.LittleEndian.PutUint16(idbFixed[2:4], 0)
		binary.LittleEndian.PutUint32(idbFixed[4:8], 65535)
		idb.Write(idbFixed[:])
		appendOpt(&idb, 9, []byte{6}) // if_tsresol = 10^-6 (microseconds)
		appendOpt(&idb, 0, nil)
		return id, writeBlock(ngBlockIDB, idb.Bytes())
	}

	if _, err := emitIDB(defaultLinkType); err != nil {
		return err
	}

	// 3. Stream Enhanced Packet Blocks (EPB)
	var epb bytes.Buffer
	for i := 0; i < count; i++ {
		p := get(i)
		if p == nil {
			continue
		}
		ifaceID, ok := ifaceByLT[p.LinkType]
		if !ok {
			var err error
			ifaceID, err = emitIDB(p.LinkType)
			if err != nil {
				return err
			}
		}
		capLen := uint32(len(p.Data))
		origLen := uint32(p.OriginalLen)
		if origLen < capLen {
			origLen = capLen
		}
		tsUs := uint64(p.Timestamp.UnixMicro())
		tsHigh := uint32(tsUs >> 32)
		tsLow := uint32(tsUs & 0xffffffff)

		epb.Reset()
		var epbFixed [20]byte
		binary.LittleEndian.PutUint32(epbFixed[0:4], ifaceID)
		binary.LittleEndian.PutUint32(epbFixed[4:8], tsHigh)
		binary.LittleEndian.PutUint32(epbFixed[8:12], tsLow)
		binary.LittleEndian.PutUint32(epbFixed[12:16], capLen)
		binary.LittleEndian.PutUint32(epbFixed[16:20], origLen)
		epb.Write(epbFixed[:])
		epb.Write(p.Data)
		if pad := (4 - (len(p.Data) % 4)) % 4; pad > 0 {
			var zeros [4]byte
			epb.Write(zeros[:pad])
		}
		if p.Comment != "" {
			appendOpt(&epb, 1, []byte(p.Comment))
			appendOpt(&epb, 0, nil)
		}
		if err := writeBlock(ngBlockEPB, epb.Bytes()); err != nil {
			return err
		}
	}
	return bw.Flush()
}
