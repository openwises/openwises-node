// Package identity is the Go port of platform/app/openwises_identity
// (1,140 Python lines), the shared identity core: the strict DPoP proof
// verifier and nonce issuer (desktop_dpop), the desktop/instance protocol
// profiles and PKCE primitives (desktop_protocol), the digest-only grant
// store (desktop_store), the strict HTTPS-origin parser (origins) and the
// login-method invariants (login_methods). It is a library: no routes, no
// global settings, no runtime wiring, exactly like the Python package.
//
// Port status by source file:
//
//	desktop_dpop.py     (142) -> dpop.go          ported, fully tested
//	desktop_protocol.py ( 99) -> protocol.go      ported, fully tested
//	desktop_store.py    (394) -> store.go         ported, fully tested
//	origins.py          ( 21) -> origins.go       ported, fully tested
//	login_methods.py    (  8) -> login_methods.go ported, fully tested
//
// Deferred, with reasons (do not mistake these for omissions):
//
//   - desktop_http.py (125) is the FastAPI pairing router. It is an HTTP
//     adapter, not a primitive: nothing in this package or in
//     licensing.InstanceService depends on it. It lands with the web-shell
//     slice (net/http + chi per the migration plan), against the already
//     ported Store/DPoP core. Its wire constants are PATHS
//     /desktop/v1/{token,status,revoke} plus metadata, with no-store
//     response headers.
//   - recovery.py (253) is the account-recovery core consumed by the
//     user/admin recovery adapters. It belongs to the auth/admin cluster
//     of the migration plan, not to the DPoP/grant/enrollment stack, and
//     no enrollment path touches it.
//   - database.py (97) is the opt-in #35 storage candidate (SQLite /
//     PostgreSQL dialect adapter). No module in the tree imports it; the
//     grant store takes an injected connection factory instead. It is
//     evaluated with the center-side storage line (internal/storage),
//     where the plan puts dialect handling.
//   - Passkeys / WebAuthn: the Python identity package contains no
//     WebAuthn code at all (that lives in platform/app/passkeys.py), so
//     there is nothing to port here. The boundary is deliberate: this
//     package authenticates devices with DPoP proofs and accounts via the
//     injected LoadAccount/LoadSession adapters; the passkey verifier
//     lands in the auth slice under the plan's §5 rule (stored-credential
//     assertion replay must pass 100% before cutover), and
//     login_methods.go already carries the recent-auth invariant those
//     flows share.
//
// The strict base64url / strict-JSON helpers of desktop_dpop live here
// (B64, Unb64, ParseStrictJSON); internal/licensing keeps thin re-exports
// of them per the scaffold convention.
package identity
