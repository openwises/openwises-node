// Package agent holds the Go port of the customer-side agent surface.
// In the Python tree the agent lives inside openwises_connectivity
// (agent.py, agent_cli.py, agent_transport.py, agent_credentials.py,
// agent_telemetry.py, connector_delivery.py, connector_service.py;
// 901 lines at baseline 99926a0). The transport, credentials and
// connector pieces live in internal/connectivity; this package holds
// the loop (agent.go), the CLI (cli.go: init/begin/recover/complete/
// tick/run/status plus plan mode) and telemetry (telemetry.go).
//
// Status: migration slice 3. The agent is the piece that becomes a
// single static Go binary for customer machines (today's pilot installs
// carry a ~75 MB Python venv).
//
// Deliberately synchronous: Python's agent loop is asyncio; the Go port
// is synchronous throughout (ctx cancellation replaces CancelledError,
// a WaitFunc replaces wait_for_stop, ConnectorDelivery has no
// apply_async because there is no event loop to keep off). Signal
// wiring (SIGINT/SIGTERM to the stop channel) lives in the cmd/agent
// binary (landed in slice 5, together with the --observe shadow mode
// and the dual-run differential bench in dualrun_test.go).
//
// Telemetry discipline, pinned by tests: only counts, states, error
// categories and durations are ever persisted; exception text,
// payloads, addresses and credentials never land in agent-telemetry.sqlite.
package agent
