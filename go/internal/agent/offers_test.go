package agent

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

type fakeOffersSender struct {
	calls [][]any
	err   error
}

func (f *fakeOffersSender) ReportOffers(_ context.Context, offers []any) error {
	f.calls = append(f.calls, offers)
	return f.err
}

const entranceDoc = `{"schema_version":1,"visibility":"entrance","offers":[` +
	`{"id":2,"plan_id":2,"name":"1 Seat","name_zh":"1席位","name_en":"1 Seat","ai_category":"Claude · Codex","seats":1,"price_minor":2250,"currency":"USD","period":"month","enabled":true},` +
	`{"id":3,"plan_id":3,"name":"2 Seats","name_zh":"2席位","name_en":"2 Seats","ai_category":"Claude · Codex","seats":2,"price_minor":4500,"currency":"USD","period":"month","enabled":true}]}`

func writeDoc(t *testing.T, path, doc string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestLoadPublicOffersPrivacy(t *testing.T) {
	path := filepath.Join(t.TempDir(), "public-offers.json")
	if _, err := LoadPublicOffers(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing file: %v", err)
	}
	writeDoc(t, path, entranceDoc)
	offers, err := LoadPublicOffers(path)
	if err != nil || len(offers) != 2 {
		t.Fatalf("%v %v", offers, err)
	}
	// Signed-in-only plans are never sent, even if the file lists them.
	writeDoc(t, path, `{"schema_version":1,"visibility":"after_login","offers":[{"id":2,"plan_id":2,"name":"1 Seat","name_zh":"","name_en":"","ai_category":"","seats":1,"price_minor":2250,"currency":"USD","period":"month","enabled":true}]}`)
	if offers, err := LoadPublicOffers(path); err != nil || len(offers) != 0 {
		t.Fatalf("after_login: %v %v", offers, err)
	}
	for name, doc := range map[string]string{
		"user field":   `{"schema_version":1,"visibility":"entrance","offers":[{"id":2,"plan_id":2,"name":"1 Seat","name_zh":"","name_en":"","ai_category":"","seats":1,"price_minor":2250,"currency":"USD","period":"month","enabled":true,"email":"a@b.c"}]}`,
		"top field":    `{"schema_version":1,"visibility":"entrance","offers":[],"users":[]}`,
		"unknown mode": `{"schema_version":1,"visibility":"public","offers":[]}`,
		"null offers":  `{"schema_version":1,"visibility":"entrance","offers":null}`,
		"bad period":   `{"schema_version":1,"visibility":"entrance","offers":[{"id":2,"plan_id":2,"name":"1 Seat","name_zh":"","name_en":"","ai_category":"","seats":1,"price_minor":2250,"currency":"USD","period":"week","enabled":true}]}`,
		"zero seats":   `{"schema_version":1,"visibility":"entrance","offers":[{"id":2,"plan_id":2,"name":"1 Seat","name_zh":"","name_en":"","ai_category":"","seats":0,"price_minor":2250,"currency":"USD","period":"month","enabled":true}]}`,
		"not json":     `{`,
	} {
		writeDoc(t, path, doc)
		if _, err := LoadPublicOffers(path); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestOffersReporterSendsOnChangeHourlyAndBacksOff(t *testing.T) {
	path := filepath.Join(t.TempDir(), "public-offers.json")
	now := 1000.0
	sender := &fakeOffersSender{}
	r := &OffersReporter{Path: path, Sender: sender, Clock: func() float64 { return now }}
	ctx := context.Background()
	if err := r.Report(ctx); err != nil || r.CurrentState() != "no_source" || len(sender.calls) != 0 {
		t.Fatalf("no file: %v %s %d", err, r.CurrentState(), len(sender.calls))
	}
	writeDoc(t, path, entranceDoc)
	_ = r.Report(ctx)
	if r.CurrentState() != "reported" || len(sender.calls) != 1 || len(sender.calls[0]) != 2 {
		t.Fatalf("first: %s %v", r.CurrentState(), sender.calls)
	}
	now += 60
	_ = r.Report(ctx)
	if r.CurrentState() != "unchanged" || len(sender.calls) != 1 {
		t.Fatalf("unchanged resent: %d", len(sender.calls))
	}
	// Admin switched to signed-in only: an empty set goes out at once.
	writeDoc(t, path, `{"schema_version":1,"visibility":"after_login","offers":[]}`)
	_ = r.Report(ctx)
	if len(sender.calls) != 2 || len(sender.calls[1]) != 0 {
		t.Fatalf("clear not sent: %v", sender.calls)
	}
	// Unchanged for an hour: refreshed once.
	now += OffersResendSeconds
	_ = r.Report(ctx)
	if len(sender.calls) != 3 {
		t.Fatalf("hourly refresh: %d", len(sender.calls))
	}
	// Failure backs off 60 s, then 120 s.
	writeDoc(t, path, entranceDoc)
	sender.err = errors.New("centre down")
	if err := r.Report(ctx); err == nil || r.CurrentState() != "failed" || len(sender.calls) != 4 {
		t.Fatalf("failure: %v %s", err, r.CurrentState())
	}
	now += 30
	_ = r.Report(ctx)
	if r.CurrentState() != "backoff" || len(sender.calls) != 4 {
		t.Fatalf("backoff ignored: %s %d", r.CurrentState(), len(sender.calls))
	}
	now += 31
	_ = r.Report(ctx)
	if len(sender.calls) != 5 {
		t.Fatalf("retry after 60 s: %d", len(sender.calls))
	}
	now += 61
	_ = r.Report(ctx)
	if r.CurrentState() != "backoff" {
		t.Fatalf("second backoff should be 120 s: %s", r.CurrentState())
	}
	sender.err = nil
	now += 60
	if err := r.Report(ctx); err != nil || r.CurrentState() != "reported" || len(sender.calls) != 6 {
		t.Fatalf("recovered: %v %s %d", err, r.CurrentState(), len(sender.calls))
	}
	// Invalid document: nothing sent.
	writeDoc(t, path, `{"schema_version":1,"visibility":"entrance","offers":[],"x":1}`)
	if err := r.Report(ctx); err == nil || r.CurrentState() != "invalid" || len(sender.calls) != 6 {
		t.Fatalf("invalid: %v %s", err, r.CurrentState())
	}
}

// #39 follow-up: a 6-month plan is reported; unknown periods still
// refuse the document.
func TestLoadPublicOffersHalfYear(t *testing.T) {
	path := filepath.Join(t.TempDir(), "public-offers.json")
	writeDoc(t, path, `{"schema_version":1,"visibility":"entrance","offers":[{"id":5,"plan_id":5,"name":"6 Months","name_zh":"","name_en":"","ai_category":"","seats":1,"price_minor":9900,"currency":"USD","period":"half_year","enabled":true}]}`)
	offers, err := LoadPublicOffers(path)
	if err != nil || len(offers) != 1 || offers[0].(map[string]any)["period"] != "half_year" {
		t.Fatalf("%v %v", offers, err)
	}
	writeDoc(t, path, `{"schema_version":1,"visibility":"entrance","offers":[{"id":5,"plan_id":5,"name":"6 Months","name_zh":"","name_en":"","ai_category":"","seats":1,"price_minor":9900,"currency":"USD","period":"quarter","enabled":true}]}`)
	if _, err := LoadPublicOffers(path); err == nil {
		t.Fatal("quarter accepted")
	}
}

type fakeSeatsSender struct {
	fakeOffersSender
	seats []map[string]any
}

func (f *fakeSeatsSender) ReportOffersSeats(_ context.Context, offers []any, seats map[string]any) error {
	f.calls = append(f.calls, offers)
	f.seats = append(f.seats, seats)
	return f.err
}

func TestOffersSeatReportForwarded(t *testing.T) {
	path := filepath.Join(t.TempDir(), "public-offers.json")
	seatsDoc := entranceDoc[:len(entranceDoc)-1] + `,"seats":{"used":3,"cap":6,"verified":true,"plans":{"5":1}}}`
	writeDoc(t, path, seatsDoc)
	sender := &fakeSeatsSender{}
	r := &OffersReporter{Path: path, Sender: sender, Clock: func() float64 { return 1000 }}
	if err := r.Report(context.Background()); err != nil || len(sender.seats) != 1 {
		t.Fatalf("report: %v %v", err, sender.seats)
	}
	got := sender.seats[0]
	if got["used"] != int64(3) || got["cap"] != int64(6) || got["verified"] != true || got["plans"].(map[string]any)["5"] != int64(1) {
		t.Fatalf("seats: %v", got)
	}
	// A changed count is sent again at once.
	writeDoc(t, path, entranceDoc[:len(entranceDoc)-1]+`,"seats":{"used":4,"cap":6,"verified":true,"plans":{"5":1}}}`)
	if err := r.Report(context.Background()); err != nil || len(sender.seats) != 2 {
		t.Fatalf("changed seats not resent: %v %d", err, len(sender.seats))
	}
	// A sender without the seat surface still gets the offers.
	plain := &fakeOffersSender{}
	r2 := &OffersReporter{Path: path, Sender: plain, Clock: func() float64 { return 1000 }}
	if err := r2.Report(context.Background()); err != nil || len(plain.calls) != 1 {
		t.Fatalf("plain sender: %v", err)
	}
	// Bad or unknown seat fields refuse the whole document.
	for _, bad := range []string{`{"used":-1,"cap":6,"verified":true,"plans":{}}`, `{"used":1,"cap":6,"verified":true,"plans":{"x":1}}`,
		`{"used":1,"cap":6,"verified":true,"plans":{},"email":"a@b"}`, `{"used":1,"cap":6,"plans":{}}`} {
		writeDoc(t, path, entranceDoc[:len(entranceDoc)-1]+`,"seats":`+bad+`}`)
		if _, _, err := LoadPublicOffersSeats(path); err == nil {
			t.Fatalf("accepted %s", bad)
		}
	}
	// after_login: nothing public, no seat report either.
	writeDoc(t, path, `{"schema_version":1,"visibility":"after_login","offers":[],"seats":{"used":1,"cap":6,"verified":true,"plans":{}}}`)
	if offers, seats, err := LoadPublicOffersSeats(path); err != nil || len(offers) != 0 || seats != nil {
		t.Fatalf("after_login: %v %v %v", offers, seats, err)
	}
}

func TestOffersSeatReportClaudeMax(t *testing.T) {
	path := filepath.Join(t.TempDir(), "public-offers.json")
	writeDoc(t, path, entranceDoc[:len(entranceDoc)-1]+`,"seats":{"used":3,"cap":8,"verified":false,"plans":{},"claude_max":1}}`)
	_, seats, err := LoadPublicOffersSeats(path)
	if err != nil || seats["claude_max"] != int64(1) {
		t.Fatalf("%v %v", seats, err)
	}
	writeDoc(t, path, entranceDoc[:len(entranceDoc)-1]+`,"seats":{"used":3,"cap":8,"verified":false,"plans":{},"claude_max":-1}}`)
	if _, _, err := LoadPublicOffersSeats(path); err == nil {
		t.Fatal("negative accepted")
	}
}
