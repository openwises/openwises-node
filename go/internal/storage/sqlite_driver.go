//go:build !mattn

package storage

// Default build: pure-Go modernc.org/sqlite (no CGO) for the admission
// repository. Build with -tags mattn (CGO_ENABLED=1) to use the
// mattn/go-sqlite3 driver instead: same interface and file format,
// only the driver changes (P3 perf-gate decision, GO-CUTOVER-GAP).
const (
	admissionDriver      = "sqlite"
	AdmissionDriverLabel = "modernc.org/sqlite"
)

func admissionDSN(path string) string {
	return "file:" + path + "?_pragma=foreign_keys(1)&_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)&_pragma=synchronous(FULL)"
}
