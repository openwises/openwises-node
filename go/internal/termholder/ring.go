// Package termholder keeps a terminal (claude, codex or a shell) alive on the
// node beyond one SSH channel, so a client can re-attach over a new route or
// after a drop without losing the session (speed plan, batch 3).
//
// One holder process per terminal tab runs as the seat user. It owns the PTY
// and a bounded output buffer numbered by byte offset; clients attach through
// `ow-term attach`, which only splices the SSH channel to the holder's
// owner-only Unix socket. Input frames carry a sequence number and are applied
// at most once, so a re-attach never replays typed input.
package termholder

// Ring keeps the last len(buf) bytes of a stream whose bytes are numbered
// from 0 (the sequence of a byte is its offset in the whole stream).
type Ring struct {
	buf   []byte
	total uint64 // bytes ever written = sequence of the next byte
}

func NewRing(size int) *Ring {
	if size < 1 {
		size = 1
	}
	return &Ring{buf: make([]byte, size)}
}

// Write appends p (always succeeds; old bytes fall out).
func (r *Ring) Write(p []byte) {
	n := uint64(len(r.buf))
	if uint64(len(p)) > n {
		r.total += uint64(len(p)) - n
		p = p[uint64(len(p))-n:]
	}
	for len(p) > 0 {
		pos := r.total % n
		c := copy(r.buf[pos:], p)
		p = p[c:]
		r.total += uint64(c)
	}
}

// Total is the sequence of the next byte.
func (r *Ring) Total() uint64 { return r.total }

// Oldest is the sequence of the oldest byte still held.
func (r *Ring) Oldest() uint64 {
	if r.total <= uint64(len(r.buf)) {
		return 0
	}
	return r.total - uint64(len(r.buf))
}

// From returns the bytes from sequence `from` to the end, the sequence of the
// first returned byte, and whether bytes between `from` and that were lost.
func (r *Ring) From(from uint64) (data []byte, start uint64, gap bool) {
	start = from
	if old := r.Oldest(); start < old {
		start, gap = old, true
	}
	if start >= r.total {
		return nil, r.total, gap
	}
	n := uint64(len(r.buf))
	out := make([]byte, 0, r.total-start)
	for s := start; s < r.total; s++ {
		out = append(out, r.buf[s%n])
	}
	return out, start, gap
}
