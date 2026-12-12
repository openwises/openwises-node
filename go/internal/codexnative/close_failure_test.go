package codexnative

import (
	"errors"
	"testing"
)

type ownedCloseFault struct{ countingStream }

func (s *ownedCloseFault) Close() error {
	s.closes.Add(1)
	return errors.New("synthetic-private-close-detail")
}
func TestOwnedCloseFailureIsRetainedAndSanitized(t *testing.T) {
	s := &ownedCloseFault{}
	c, e := New(s, &Options{Workspace: "/synthetic/workspace"})
	if e != nil {
		t.Fatal(e)
	}
	if e = c.Close(); e != ErrTransport {
		t.Fatal("close failure lost")
	}
	if e = c.Close(); e != ErrTransport || s.closes.Load() != 1 {
		t.Fatal("close result changed or operation repeated")
	}
}
