//go:build !ow_teststub

package modproxy

import "net/http"

// testStub is the test-build fake upstream (stub_teststub.go, build tag
// ow_teststub). Release builds never set the tag: no stub code is in them.
var testStub func(w http.ResponseWriter, r *http.Request, path string, body []byte) bool
