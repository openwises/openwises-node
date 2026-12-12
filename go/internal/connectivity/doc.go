// Package connectivity holds the Go port of platform/app/openwises_connectivity
// (18 files, 1,812 lines at baseline 99926a0): agent transport and
// credentials, connector delivery/service, instance network reporting and
// DDNS addressing.
//
// Status: migration slice 3 (connectivity + agent). Ported here:
// addressing, agent_credentials, agent_transport, authorization_handoff,
// connector_delivery + connector_service, instance_proof + visitor_health
// (middleware cores), network_reporter, node_hostname, onboarding
// (Registry), public_origin_service. The agent loop, CLI and telemetry
// live in internal/agent; the heartbeat client seam is
// licensing.HeartbeatSender (concrete type replaced by an interface so
// the transport can serve it; typed-nil senders are normalized).
//
// Deliberately NOT ported in this slice:
//   - installer.py + install_cli.py (release-install ops tooling: tar
//     validation, versioned install, catalog CLI). Deferred with this
//     note; the future cmd/install binary ports them against the same
//     permission and digest gates.
//   - register_instance_proof / register_visitor_health (Starlette route
//     registration glue). The middleware cores are ported; the framework
//     wiring lands with the web-shell slice.
//   - operator_grant_client.py (Codex's operator-commerce line; the Go
//     side carries only its contract surface: the proof-path allowlist
//     extension, see below).
//
// Frozen-surface notes (F1): the authorization envelope is one shared
// protocol package (handoff.go), not two copies: the platform client
// (AuthorizationDelivery.PollOnce) and the website server's save/poll
// contract are validated against the same 180-second window and the
// same field set. AgentCredentials.Proof enforces the exact 8-path
// allowlist (freeze-touch:F1 extension: enroll, token, heartbeat,
// network-report, connector, authorization-result,
// operator-grants/poll, operator-grants/ack); unknown and near-miss
// paths are pinned by proof_whitelist fixtures.
//
// Go-specific guards, all pinned by tests:
//   - The shared HTTP client rebuilds when the RoundTripper generation
//     changes (generation counter, not interface comparison: func
//     RoundTrippers are uncomparable). This is the Go equivalent of the
//     integration-batch transport-pinning regression fix.
//   - RE2 rejects repeat counts above 1000, so the 8192-byte token cap
//     is an explicit length check beside a {16,} pattern.
//   - The IPv4/IPv6 classifier is hand-rolled to match CPython's
//     ipaddress tables exactly (including the 192.0.0.0/24-minus-.9/.10
//     rule, the 2001::/23 exception set, the IPv6 reserved ranges, and
//     dotted-quad rendering of IPv4-mapped addresses). The tables were
//     verified against the fixture interpreter, not copied from docs.
package connectivity
