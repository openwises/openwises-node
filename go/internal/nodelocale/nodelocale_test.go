package nodelocale

import (
	"database/sql"
	"path/filepath"
	"testing"

	_ "modernc.org/sqlite"
)

func TestPlaceForTimezone(t *testing.T) {
	for tz, want := range map[string]Place{
		"Asia/Shanghai":                  {"CN", "上海", "Shanghai"},
		"Asia/Ho_Chi_Minh":               {"VN", "胡志明市", "Ho Chi Minh City"},
		"Asia/Saigon":                    {"VN", "胡志明市", "Ho Chi Minh City"},
		"Asia/Tokyo":                     {"JP", "东京", "Tokyo"},
		"Europe/London":                  {"GB", "伦敦", "London"},
		"America/New_York":               {"US", "纽约", "New York"},
		"America/Argentina/Buenos_Aires": {"AR", "布宜诺斯艾利斯", "Buenos Aires"},
		"Australia/Sydney":               {"AU", "悉尼", "Sydney"},
	} {
		if got, ok := PlaceForTimezone(tz); !ok || got != want {
			t.Errorf("%s: %+v %v", tz, got, ok)
		}
	}
	for _, bad := range []string{"", "UTC", "Etc/GMT+8", "Mars/Olympus", "Asia/Shanghai/../x", "Asia Shanghai", "a/b/c/d"} {
		if _, ok := PlaceForTimezone(bad); ok {
			t.Errorf("%q mapped", bad)
		}
	}
}

func TestCleanTimezoneAndLocale(t *testing.T) {
	if CleanTimezone("Asia/Shanghai") != "Asia/Shanghai" || CleanTimezone("America/Argentina/Buenos_Aires") == "" || CleanTimezone("Etc/GMT+8") == "" {
		t.Fatal("valid zone refused")
	}
	for _, bad := range []any{nil, 7, "", "../etc/passwd", "Asia/Shang hai", "a/b/c/d", "Asia/<script>"} {
		if CleanTimezone(bad) != "" {
			t.Fatalf("%v accepted", bad)
		}
	}
	if CleanLocale("zh-CN") != "zh-CN" || CleanLocale("en_US") != "en_US" || CleanLocale("x") != "" || CleanLocale(`zh"><`) != "" {
		t.Fatal("locale")
	}
}

// An enrolment (not yet owner-confirmed) only fills an empty slot; an
// authenticated report replaces it.
func TestRecordLocaleHintSources(t *testing.T) {
	db, err := sql.Open("sqlite", "file:"+filepath.Join(t.TempDir(), "a.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ex := SQLHintExec(db)
	if err := RecordLocaleHint(ex, "i1", "Asia/Tokyo", "", SourceReport, 1); err != nil {
		t.Fatal("missing table must be ignored:", err)
	}
	if _, err := db.Exec(Schema[0]); err != nil {
		t.Fatal(err)
	}
	tz := func() string {
		var s string
		db.QueryRow(`SELECT tz FROM node_locale_hints WHERE instance_id='i1'`).Scan(&s)
		return s
	}
	_ = RecordLocaleHint(ex, "i1", "Asia/Tokyo", "ja-JP", SourceReport, 1)
	_ = RecordLocaleHint(ex, "i1", "Europe/Paris", "", SourceEnroll, 2)
	if tz() != "Asia/Tokyo" {
		t.Fatal("enrolment replaced an authenticated hint")
	}
	_ = RecordLocaleHint(ex, "i1", "bad zone", "", SourceReport, 3)
	if tz() != "Asia/Tokyo" {
		t.Fatal("invalid zone stored")
	}
	_ = RecordLocaleHint(ex, "i1", "Asia/Shanghai", "", SourceInstall, 4)
	if tz() != "Asia/Shanghai" {
		t.Fatal("install did not replace")
	}
}
