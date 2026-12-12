// Package paymentoffers is a default-OFF read-only canonical software catalog
// projection. It borrows actual already-open customer Accounts, recognizes the
// reviewed main SQLite table and preserves source offer bytes/revisions. It
// never calls DisabledService as an availability oracle, creates schema, reads
// payment credentials, contacts a provider or grants admin, checkout or C rights.
// Disabled stored rows are readable non-authorizing metadata. NotFound means
// an actually supported canonical table lacks that ID; every unsupported or
// malformed source returns Unavailable. Snapshot provenance is descriptive,
// generated internally, and is never an accepted authority flag from callers.
package paymentoffers
