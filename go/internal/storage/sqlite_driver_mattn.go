//go:build mattn

package storage

import _ "github.com/mattn/go-sqlite3" // CGO driver, registers "sqlite3"

// -tags mattn build: the admission repository runs on the CGO
// mattn/go-sqlite3 driver (closes the admission write-throughput gate;
// see go/fixtures/perf/gate_results_mattn.json).
const (
	admissionDriver      = "sqlite3"
	AdmissionDriverLabel = "github.com/mattn/go-sqlite3 (cgo)"
)

func admissionDSN(path string) string {
	return "file:" + path + "?_foreign_keys=1&_busy_timeout=5000&_journal_mode=WAL&_synchronous=FULL"
}
