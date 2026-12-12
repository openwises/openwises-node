package owui

import "testing"

func TestFormatters(t *testing.T) {
	for _, c := range []struct{ got, want string }{
		{Latency(230, "zh"), "230 毫秒"}, {Latency(1004, "zh"), "1.0 秒"}, {Latency(230, "en"), "230 ms"}, {Latency(2500, "en"), "2.5 s"},
		{LatencyBand(299), "good"}, {LatencyBand(300), "fair"}, {LatencyBand(1500), "slow"},
		{Ago(1000, 1030, "zh"), "刚刚"}, {Ago(0, 600, "zh"), "10 分钟前"}, {Ago(0, 7200, "en"), "2 hours ago"}, {Ago(0, 3*86400, "zh"), "3 天前"}, {Ago(0, 86400, "en"), "1 day ago"},
		{SeatsLeft(1, "en"), "1 seat left"}, {SeatsLeft(3, "zh"), "剩 3 席"}, {SeatsTotal(4, "zh"), "共 4 席"},
		{Date(1795000000), "2026-11-18"}, {Chip("vn"), `<span class="ow-chip" aria-hidden="true">VN</span>`}, {Chip("ZZ"), ""},
		{Status("on", "在线", ""), `<span class="ow-status" data-state="on">在线</span>`}, {Badge("good", "剩 1 席"), `<span class="ow-badge ow-badge--good">剩 1 席</span>`},
	} {
		if c.got != c.want {
			t.Errorf("got %q want %q", c.got, c.want)
		}
	}
}
