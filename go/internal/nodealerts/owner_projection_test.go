package nodealerts

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

func TestOwnerProjectionUsesBoundCustomerProfile(t *testing.T) {
	db := fixture(t)
	for _, uid := range []string{"first", "second", "missing-account"} {
		node(t, db, "node-"+uid, uid, now-MailAfter-1)
		exec(t, db, `INSERT INTO profiles VALUES(?,?)`, uid, "Same customer label")
		exec(t, db, `INSERT INTO node_chain_health VALUES(?,?,?,?,?)`, "node-"+uid, now, EncodeLinks(map[string]bool{}), "", 0)
	}
	exec(t, db, `INSERT INTO profiles VALUES('administrator','Not the node owner')`)
	exec(t, db, `DELETE FROM accounts WHERE id='missing-account'`)
	alerts, err := Scan(db, now, "")
	if err != nil || len(alerts) != 3 {
		t.Fatalf("alerts count/error: %d %v", len(alerts), err)
	}
	for _, a := range alerts {
		if a.OwnerID == "missing-account" {
			if a.OwnerDisplayName != "" || a.OwnerEmail != "" {
				t.Fatal("orphan profile was attributed to a missing account")
			}
		} else if a.OwnerDisplayName != "Same customer label" || a.OwnerEmail != a.OwnerID+"@example.com" {
			t.Fatal("profile or email was not resolved by bound customer UID")
		}
	}
	rows, err := ChainRows(db, now)
	if err != nil || len(rows) != 3 {
		t.Fatalf("chain count/error: %d %v", len(rows), err)
	}
	for _, r := range rows {
		if r.InstanceID == "node-missing-account" {
			if r.OwnerDisplayName != "" || r.OwnerEmail != "" {
				t.Fatal("chain orphan profile was attributed")
			}
		} else if r.OwnerDisplayName != "Same customer label" || r.OwnerEmail != strings.TrimPrefix(r.InstanceID, "node-")+"@example.com" {
			t.Fatal("chain profile or email crossed customer UID")
		}
	}
	// Profiles are presentation only: owner filtering and mail recipients
	// continue to use the canonical binding UID and exact account email.
	if mine, err := Scan(db, now, "first"); err != nil || len(mine) != 1 || mine[0].OwnerID != "first" {
		t.Fatal("display name affected owner filter")
	}
	var recipients []string
	sent, err := MailPass(db, now, "https://example.invalid", true, func(to, _, _ string) error {
		recipients = append(recipients, to)
		return nil
	})
	if err != nil || sent != 2 || len(recipients) != 2 {
		t.Fatalf("mail result %d %v", sent, err)
	}
	for _, to := range recipients {
		if to != "first@example.com" && to != "second@example.com" {
			t.Fatal("display label became a mail recipient")
		}
	}
}

func TestOwnerProjectionBoundsStoredNames(t *testing.T) {
	db := fixture(t)
	node(t, db, "n", "owner", now-StaleAfter-1)
	exec(t, db, `INSERT INTO profiles VALUES('owner','')`)
	for _, item := range []struct{ value, want string }{
		{"", ""}, {"  Customer 中文  ", "Customer 中文"}, {strings.Repeat("界", 40), strings.Repeat("界", 40)},
		{strings.Repeat("界", 41), ""}, {"label\x00suffix", ""}, {"label\u2028suffix", ""}, {string([]byte{255}), ""},
	} {
		exec(t, db, `UPDATE profiles SET display_name=? WHERE uid='owner'`, item.value)
		rows, err := Scan(db, now, "")
		if err != nil || len(rows) != 1 || rows[0].OwnerDisplayName != item.want || rows[0].OwnerEmail != "owner@example.com" {
			t.Fatal("stored name was not bounded without changing email")
		}
	}
}

func TestOwnerProjectionExactLegacyAndNewWire(t *testing.T) {
	for _, chain := range []bool{false, true} {
		makeMap := func() map[string]any {
			if chain {
				return ChainRowToMap(ChainRow{InstanceID: "n", OwnerEmail: "owner@example.invalid", OwnerDisplayName: "名字", Links: map[string]bool{}})
			}
			return ToMap(Alert{InstanceID: "n", OwnerEmail: "owner@example.invalid", OwnerDisplayName: "名字", Kind: KindStale})
		}
		decode := func(m map[string]any) (string, bool) {
			if chain {
				r, ok := ChainRowFromMap(m)
				return r.OwnerDisplayName, ok
			}
			a, ok := FromMap(m)
			return a.OwnerDisplayName, ok
		}
		if name, ok := decode(makeMap()); !ok || name != "名字" {
			t.Fatal("new wire did not round-trip")
		}
		old := makeMap()
		delete(old, "owner_display_name")
		if name, ok := decode(old); !ok || name != "" {
			t.Fatal("exact old wire was rejected")
		}
		for _, mutate := range []func(map[string]any){
			func(m map[string]any) { m["unknown"] = "x" },
			func(m map[string]any) { delete(m, "owner_email") },
			func(m map[string]any) { m["owner_display_name"] = 1 },
			func(m map[string]any) { m["owner_display_name"] = strings.Repeat("界", 41) },
			func(m map[string]any) { m["owner_display_name"] = "name\nextra" },
			func(m map[string]any) { delete(m, "owner_display_name"); m["unknown"] = "x" },
		} {
			m := makeMap()
			mutate(m)
			if _, ok := decode(m); ok {
				t.Fatal("wire accepted unknown, missing, mistyped or unbounded field")
			}
		}
	}
}

func TestOwnerProjectionResponseFrameBudget(t *testing.T) {
	for _, chain := range []bool{false, true} {
		rows := make([]any, ListLimit)
		key := "alerts"
		for i := range rows {
			name := strings.Repeat("<", 40) // JSON's escaped spelling is six bytes per rune.
			host := strings.Repeat("h", 253)
			email := strings.Repeat("e", 240) + "@example.invalid"
			if chain {
				key = "nodes"
				rows[i] = ChainRowToMap(ChainRow{InstanceID: fmt.Sprintf("node-%03d", i), Hostname: host, OwnerEmail: email, OwnerDisplayName: name, Links: map[string]bool{}})
			} else {
				rows[i] = ToMap(Alert{InstanceID: fmt.Sprintf("node-%03d", i), Hostname: host, OwnerEmail: email, OwnerDisplayName: name, Kind: KindStale})
			}
		}
		response, err := listResponse(key, rows, ListLimit)
		if err != nil || response["total"] != int64(ListLimit) || len(response[key].([]any)) == 0 || len(response[key].([]any)) >= ListLimit {
			t.Fatal("large response was not a bounded nonempty prefix with original total")
		}
		raw, err := json.Marshal(map[string]any{"ok": true, "result": response})
		if err != nil || len(raw) > 65536 {
			t.Fatal("response exceeded existing configuration channel frame")
		}
	}
}
