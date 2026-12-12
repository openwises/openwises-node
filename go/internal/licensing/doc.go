// Package licensing is the Go port of platform/app/openwises_licensing
// (865 Python lines), the shared instance-license policy package. The
// Python __init__ notes runtime integration is disabled until rollout
// approval; the same holds here — this package is a library, nothing wires
// it into a running service yet.
//
// Port status by source file:
//
//	policy.py        (182) -> policy.go        ported, fully tested
//	receipt.py       (106) -> receipt.go       ported, fully tested
//	journal.py       (128) -> journal.go       ported, fully tested
//	authority.py     ( 55) -> authority.go     ported, fully tested
//	heartbeat.py     ( 94) -> heartbeat.go     ported, fully tested
//	proxy_runtime.py ( 72) -> proxy_runtime.go ported, tested
//	enrollment.py    (227) -> enrollment.go    ported, fully tested
//	                                           (InstanceService included,
//	                                           on the internal/identity
//	                                           port of openwises_identity)
//
// Behavior equivalence is enforced two ways: unit tests translated from the
// Python test suite (platform/tests/test_trial_policy.py and
// tests/integration/test_instance_enrollment.py — minus the mock-HTTP
// round-trip covered by the heartbeat/journal tests, the Authority-backed
// cases covered by authority_test.go, and the website consent UI, which
// belongs to the deferred web layer), and golden differential fixtures
// exported from the Python implementation (go/fixtures/licensing, see
// golden_test.go; go/fixtures/identity, see enrollment_golden_test.go).
package licensing
