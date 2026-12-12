package termholder

import (
	"encoding/binary"
	"errors"
	"io"
)

// Frame types. Client -> holder: Hello, Data, Resize, Close.
// Holder -> client: Welcome, Out, Exit.
const (
	FHello   byte = 'H' // from out-seq (u64)
	FData    byte = 'D' // in-seq (u64) + bytes
	FResize  byte = 'R' // cols (u16) + rows (u16)
	FClose   byte = 'Q' // end the terminal (the tab was closed)
	FWelcome byte = 'W' // start out-seq (u64) + last applied in-seq (u64) + flags (1 = output lost)
	FOut     byte = 'O' // out-seq of the first byte (u64) + bytes
	FExit    byte = 'X' // exit code (i32, -1 = signal/unknown)
)

// MaxFrame bounds one frame's payload.
const MaxFrame = 1 << 20

var ErrFrame = errors.New("termholder: bad frame")

func WriteFrame(w io.Writer, t byte, payload []byte) error {
	if len(payload) > MaxFrame {
		return ErrFrame
	}
	h := make([]byte, 5, 5+len(payload))
	h[0] = t
	binary.BigEndian.PutUint32(h[1:], uint32(len(payload)))
	_, err := w.Write(append(h, payload...))
	return err
}

func ReadFrame(r io.Reader) (byte, []byte, error) {
	var h [5]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		return 0, nil, err
	}
	n := binary.BigEndian.Uint32(h[1:])
	if n > MaxFrame {
		return 0, nil, ErrFrame
	}
	p := make([]byte, n)
	if _, err := io.ReadFull(r, p); err != nil {
		return 0, nil, err
	}
	return h[0], p, nil
}

func U64(v uint64) []byte {
	b := make([]byte, 8)
	binary.BigEndian.PutUint64(b, v)
	return b
}

func Hello(from uint64) []byte { return U64(from) }

func Data(seq uint64, p []byte) []byte { return append(U64(seq), p...) }

func Resize(cols, rows uint16) []byte {
	b := make([]byte, 4)
	binary.BigEndian.PutUint16(b, cols)
	binary.BigEndian.PutUint16(b[2:], rows)
	return b
}

// Welcome payload: start, applied, flags.
func ParseWelcome(p []byte) (start, applied uint64, gap bool, err error) {
	if len(p) != 17 {
		return 0, 0, false, ErrFrame
	}
	return binary.BigEndian.Uint64(p), binary.BigEndian.Uint64(p[8:]), p[16]&1 == 1, nil
}
