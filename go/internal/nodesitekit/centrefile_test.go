package sitekit

import (
	"os"
	"testing"
)

// centreFile reads a file that lives in the centre part of the private
// repository (website/, shared/). Trees without it (the public node
// export) skip the comparison instead of failing.
func centreFile(t *testing.T, path string) []byte {
	t.Helper()
	raw, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		t.Skipf("%s is not in this tree", path)
	}
	if err != nil {
		t.Fatal(err)
	}
	return raw
}
