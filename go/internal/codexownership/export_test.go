package codexownership

// VerifiedMarkerForTest is TEST-ONLY synthetic authority: it stands in for
// the service-side AES-GCM unseal equality (codex_runtime.py:440-444) so the
// source decision can be replayed. It is never compiled into production.
func VerifiedMarkerForTest() MarkerVerdict { return MarkerVerdict{verified: true} }
