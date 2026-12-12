package connectivity

import "testing"

func TestUpstreamSpendPayload(t *testing.T) {
	v := int64(1500000)
	r := UpstreamRow{Ref: "aaaaaaaaaaaa", Family: "claude", Tier: "max_5x", Status: "ok", SpendH5: &v}
	if m := r.payload(false); len(m) != 9 {
		t.Fatalf("no spend without the cap: %v", m)
	}
	m := r.payload(true)
	if len(m) != 11 || m["spend_h5"] != v || m["spend_week"] != nil {
		t.Fatalf("spend payload %v", m)
	}
	if !ValidUpstream([]UpstreamRow{r}) {
		t.Fatal("valid")
	}
	bad := int64(-1)
	r.SpendWeek = &bad
	if ValidUpstream([]UpstreamRow{r}) {
		t.Fatal("negative spend accepted")
	}
}
