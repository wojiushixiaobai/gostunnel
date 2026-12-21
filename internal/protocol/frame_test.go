package protocol

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"testing"
)

func TestFrameRoundTrip(t *testing.T) {
	cases := []Frame{
		{Type: FramePing, StreamID: 0, Payload: EncodeTimestamp(1234567890)},
		{Type: FramePong, StreamID: 0, Payload: EncodeTimestamp(9876543210)},
		{Type: FrameTCPOpen, StreamID: 42},
		{Type: FrameTCPData, StreamID: 42, Payload: []byte("hello world")},
		{Type: FrameTCPClose, StreamID: 42},
		{Type: FrameTCPReset, StreamID: 42},
		{Type: FrameUDPData, StreamID: 7, Payload: bytes.Repeat([]byte("u"), 1400)},
		{Type: FrameGoAway},
	}

	var buf bytes.Buffer
	var writer FrameWriter
	for _, want := range cases {
		if err := writer.WriteFrame(&buf, want); err != nil {
			t.Fatalf("WriteFrame(%s): %v", want.Type, err)
		}
	}

	var reader FrameReader
	for _, want := range cases {
		got, err := reader.ReadFrame(&buf)
		if err != nil {
			t.Fatalf("ReadFrame(%s): %v", want.Type, err)
		}
		if got.Type != want.Type || got.StreamID != want.StreamID || !bytes.Equal(got.Payload, want.Payload) {
			t.Fatalf("frame mismatch: got %+v, want %+v", got, want)
		}
	}
}

func TestFrameErrors(t *testing.T) {
	var buf bytes.Buffer
	oversized := Frame{Type: FrameTCPData, Payload: make([]byte, MaxPayloadSize+1)}
	if err := WriteFrame(&buf, oversized); !errors.Is(err, ErrPayloadTooLarge) {
		t.Fatalf("expected ErrPayloadTooLarge, got %v", err)
	}

	badVer := []byte{99, byte(FramePing), 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}
	if _, err := ReadFrame(bytes.NewReader(badVer)); !errors.Is(err, ErrInvalidVersion) {
		t.Fatalf("expected ErrInvalidVersion, got %v", err)
	}

	ts, err := DecodeTimestamp(EncodeTimestamp(424242))
	if err != nil || ts != 424242 {
		t.Fatalf("timestamp roundtrip failed: ts=%d err=%v", ts, err)
	}

	route := UDPRoute{ClientID: [16]byte{1, 2, 3}, Generation: 123456}
	enc, err := EncodeUDPPayload(route, "dns", []byte("query-bytes"))
	if err != nil {
		t.Fatalf("EncodeUDPPayload: %v", err)
	}
	got, svc, data, err := DecodeUDPPayload(enc)
	if err != nil || got != route || svc != "dns" || !bytes.Equal(data, []byte("query-bytes")) {
		t.Fatalf("DecodeUDPPayload mismatch: svc=%q data=%q err=%v", svc, data, err)
	}
}

func BenchmarkDecode(b *testing.B) {
	for _, size := range []int{64, 1400, 32768} {
		b.Run(fmt.Sprint(size), func(b *testing.B) {
			var buf bytes.Buffer
			for range 16 {
				if err := WriteFrame(&buf, Frame{Type: FrameTCPData, Payload: make([]byte, size)}); err != nil {
					b.Fatal(err)
				}
			}
			raw := bytes.NewReader(buf.Bytes())
			br := bufio.NewReaderSize(raw, 65536)
			b.ReportAllocs()
			var fr FrameReader
			i := 0
			for b.Loop() {
				if i == 16 {
					raw.Reset(buf.Bytes())
					br.Reset(raw)
					i = 0
				}
				f, err := fr.ReadFrame(br)
				if err != nil || len(f.Payload) != size {
					b.Fatal(err)
				}
				i++
			}
		})
	}
}

func TestUDPRouteBounds(t *testing.T) {
	for _, bad := range [][]byte{nil, make([]byte, udpRouteSize), make([]byte, udpRouteSize+1), append([]byte{1, 'a'}, make([]byte, 64)...)} {
		if _, _, _, err := DecodeUDPPayload(bad); err == nil {
			t.Fatalf("accepted invalid UDP request of length %d", len(bad))
		}
	}
	name := string(bytes.Repeat([]byte("a"), 255))
	data := make([]byte, 65535)
	enc, err := EncodeUDPPayload(UDPRoute{}, name, data)
	if err != nil || len(enc) != MaxPayloadSize {
		t.Fatalf("max UDP frame: len=%d err=%v", len(enc), err)
	}
}
