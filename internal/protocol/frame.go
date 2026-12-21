package protocol

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

const (
	Version        uint8 = 1
	HeaderSize           = 12
	MaxPayloadSize       = 65535 + 256 + udpRouteSize
)

// FrameType defines the multiplexed tunnel frame type.
type FrameType uint8

const (
	FramePing     FrameType = 1
	FramePong     FrameType = 2
	FrameTCPOpen  FrameType = 3
	FrameTCPData  FrameType = 4
	FrameTCPClose FrameType = 5
	FrameTCPReset FrameType = 6
	FrameUDPData  FrameType = 7
	FrameGoAway   FrameType = 8
)

func (t FrameType) String() string {
	switch t {
	case FramePing:
		return "PING"
	case FramePong:
		return "PONG"
	case FrameTCPOpen:
		return "TCP_OPEN"
	case FrameTCPData:
		return "TCP_DATA"
	case FrameTCPClose:
		return "TCP_CLOSE"
	case FrameTCPReset:
		return "TCP_RESET"
	case FrameUDPData:
		return "UDP_DATA"
	case FrameGoAway:
		return "GOAWAY"
	default:
		return fmt.Sprintf("UNKNOWN(%d)", t)
	}
}

// Frame represents a single protocol frame over the TLS tunnel.
// Wire format (big-endian):
//
//	[0]     Version (1 byte)
//	[1]     Type (1 byte)
//	[2]     Flags (1 byte)
//	[3]     Reserved (1 byte)
//	[4..7]  StreamID (uint32)
//	[8..11] Length (uint32)
//	[12..]  Payload (Length bytes)
type Frame struct {
	Type     FrameType
	Flags    uint8
	StreamID uint32
	Payload  []byte
}

var (
	ErrInvalidVersion  = errors.New("protocol: unsupported frame version")
	ErrPayloadTooLarge = errors.New("protocol: payload exceeds maximum size")
)

// FrameWriter reuses its scratch space across sequential writes.
type FrameWriter struct {
	buf []byte
}

// WriteFrame serializes and writes a frame in a single write call to avoid
// splitting the header and payload across separate TLS records.
func WriteFrame(w io.Writer, f Frame) error {
	var fw FrameWriter
	return fw.WriteFrame(w, f)
}

func (fw *FrameWriter) WriteFrame(w io.Writer, f Frame) error {
	if len(f.Payload) > MaxPayloadSize {
		return ErrPayloadTooLarge
	}
	size := HeaderSize + len(f.Payload)
	if cap(fw.buf) < size {
		fw.buf = make([]byte, size)
	}
	buf := fw.buf[:size]
	buf[0] = Version
	buf[1] = uint8(f.Type)
	buf[2] = f.Flags
	buf[3] = 0
	binary.BigEndian.PutUint32(buf[4:8], f.StreamID)
	binary.BigEndian.PutUint32(buf[8:12], uint32(len(f.Payload)))
	copy(buf[HeaderSize:], f.Payload)

	n, err := w.Write(buf)
	if err == nil && n != len(buf) {
		return io.ErrShortWrite
	}
	return err
}

// FrameReader reuses only the header across sequential reads. Payloads remain
// owned by the caller and may outlive subsequent reads.
type FrameReader struct {
	hdr [HeaderSize]byte
}

// ReadFrame reads a single frame from r.
func ReadFrame(r io.Reader) (Frame, error) {
	var fr FrameReader
	return fr.ReadFrame(r)
}

func (fr *FrameReader) ReadFrame(r io.Reader) (Frame, error) {
	hdr := fr.hdr[:]
	if _, err := io.ReadFull(r, hdr); err != nil {
		return Frame{}, err
	}
	if hdr[0] != Version {
		return Frame{}, fmt.Errorf("%w: %d", ErrInvalidVersion, hdr[0])
	}
	length := binary.BigEndian.Uint32(hdr[8:12])
	if length > MaxPayloadSize {
		return Frame{}, fmt.Errorf("%w: %d", ErrPayloadTooLarge, length)
	}

	var payload []byte
	if length > 0 {
		payload = make([]byte, length)
		if _, err := io.ReadFull(r, payload); err != nil {
			return Frame{}, err
		}
	}

	return Frame{
		Type:     FrameType(hdr[1]),
		Flags:    hdr[2],
		StreamID: binary.BigEndian.Uint32(hdr[4:8]),
		Payload:  payload,
	}, nil
}

// EncodeTimestamp encodes a UnixNano timestamp into an 8-byte payload for PING/PONG.
func EncodeTimestamp(ts int64) []byte {
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], uint64(ts))
	return b[:]
}

// DecodeTimestamp decodes an 8-byte UnixNano timestamp from a PING/PONG payload.
func DecodeTimestamp(b []byte) (int64, error) {
	if len(b) != 8 {
		return 0, fmt.Errorf("protocol: invalid timestamp length %d", len(b))
	}
	return int64(binary.BigEndian.Uint64(b)), nil
}

// UDPRoute is stable across paths except for Generation, which increases on rebind.
type UDPRoute struct {
	ClientID   [16]byte
	Generation uint32
}

// A zero service length distinguishes routed requests from the old format.
const udpRouteSize = 1 + 16 + 4

func EncodeUDPPayload(route UDPRoute, service string, data []byte) ([]byte, error) {
	if len(service) == 0 || len(service) > 255 {
		return nil, fmt.Errorf("protocol: invalid UDP service name length %d", len(service))
	}
	total := udpRouteSize + 1 + len(service) + len(data)
	if total > MaxPayloadSize {
		return nil, ErrPayloadTooLarge
	}
	out := make([]byte, total)
	copy(out[1:17], route.ClientID[:])
	binary.BigEndian.PutUint32(out[17:], route.Generation)
	out[udpRouteSize] = byte(len(service))
	copy(out[udpRouteSize+1:], service)
	copy(out[udpRouteSize+1+len(service):], data)
	return out, nil
}

func DecodeUDPPayload(payload []byte) (UDPRoute, string, []byte, error) {
	var route UDPRoute
	if len(payload) <= udpRouteSize || payload[0] != 0 {
		return route, "", nil, errors.New("protocol: invalid UDP route header")
	}
	copy(route.ClientID[:], payload[1:17])
	route.Generation = binary.BigEndian.Uint32(payload[17:])
	payload = payload[udpRouteSize:]
	nameLen := int(payload[0])
	if nameLen == 0 || 1+nameLen > len(payload) {
		return route, "", nil, fmt.Errorf("protocol: invalid UDP service name length %d", nameLen)
	}
	return route, string(payload[1 : 1+nameLen]), payload[1+nameLen:], nil
}
