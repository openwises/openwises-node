package nodeplace

import (
	"context"
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"math"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func TestCityCoordsComplete(t *testing.T) {
	for _, c := range cityTable {
		if _, _, ok := Coord(c.ID); !ok {
			t.Errorf("%s has no position", c.ID)
		}
	}
	if len(cityCoords) != len(cityTable) {
		t.Errorf("%d positions for %d cities", len(cityCoords), len(cityTable))
	}
	for _, p := range probeTable {
		if _, _, ok := Coord(p.CityID); !ok || !probeIDRe.MatchString(p.ID) {
			t.Errorf("probe %+v", p)
		}
	}
	if d, _ := DistanceKm("de-frankfurt", "vn-hanoi"); d < 8500 || d > 9200 {
		t.Errorf("Frankfurt-Hanoi %f km", d)
	}
}

func wire(t *testing.T, s string) any {
	t.Helper()
	var v any
	if err := json.Unmarshal([]byte(s), &v); err != nil {
		t.Fatal(err)
	}
	return v
}

// Strict validation: a malformed or out-of-range report is dropped as a
// whole; an unknown but well-formed probe id is skipped.
func TestParseLatencyStrict(t *testing.T) {
	got, ok := ParseLatency(wire(t, `[{"probe":"c-de-1","median_ms":38,"samples":5},{"probe":"r-de-1","median_ms":0,"samples":20},{"probe":"r-xx-9","median_ms":3,"samples":1}]`))
	if !ok || len(got) != 2 || got[0] != (RTT{"c-de-1", 38, 5, false}) || got[1] != (RTT{"r-de-1", 0, 20, false}) {
		t.Fatalf("good report: %+v %v", got, ok)
	}
	many := "["
	for i := 0; i <= MaxLatencyProbes; i++ {
		if i > 0 {
			many += ","
		}
		many += `{"probe":"r-p-` + strconv.Itoa(i) + `","median_ms":1,"samples":1}`
	}
	many += "]"
	for _, bad := range []string{
		`{"probe":"c-de-1","median_ms":38,"samples":5}`,
		`"c-de-1:38"`,
		`[{"probe":"c-de-1","median_ms":38}]`,
		`[{"probe":"c-de-1","median_ms":38,"samples":5,"ip":"x"}]`,
		`[{"probe":"c-de-1","median_ms":-1,"samples":5}]`,
		`[{"probe":"c-de-1","median_ms":3001,"samples":5}]`,
		`[{"probe":"c-de-1","median_ms":1e9,"samples":5}]`,
		`[{"probe":"c-de-1","median_ms":38.5,"samples":5}]`,
		`[{"probe":"c-de-1","median_ms":"38","samples":5}]`,
		`[{"probe":"c-de-1","median_ms":38,"samples":0}]`,
		`[{"probe":"c-de-1","median_ms":38,"samples":21}]`,
		`[{"probe":"C-DE-1","median_ms":38,"samples":5}]`,
		`[{"probe":"` + strings.Repeat("a", 40) + `","median_ms":38,"samples":5}]`,
		`[{"probe":"c-de-1","median_ms":38,"samples":5},{"probe":"c-de-1","median_ms":39,"samples":5}]`,
		`[null]`,
		many,
	} {
		if got, ok := ParseLatency(wire(t, bad)); ok || got != nil {
			t.Errorf("accepted %s: %+v", bad, got)
		}
	}
}

func withProbes(t *testing.T, ps []Probe) {
	saved := probeTable
	probeTable = ps
	t.Cleanup(func() { probeTable = saved })
}

// modelRTTs are the rounded model round trips from every probe point to
// city (synthetic data).
func modelRTTs(t *testing.T, city string, extra float64) []RTT {
	var out []RTT
	for _, p := range probeTable {
		d, ok := DistanceKm(p.CityID, city)
		if !ok {
			t.Fatal(city)
		}
		out = append(out, RTT{ProbeID: p.ID, MedianMs: int64(math.Round(ExpectedRTTms(d) + extra)), Samples: 5})
	}
	return out
}

// With probe points in several regions the model picks the city the
// synthetic round trips were made for, out of the whole list.
func TestRankPicksExpectedCity(t *testing.T) {
	withProbes(t, []Probe{
		{ID: "c-de-1", Host: "a.example", Port: 443, CityID: "de-frankfurt"},
		{ID: "r-sg-1", Host: "b.example", Port: 443, CityID: "sg-singapore"},
		{ID: "r-us-1", Host: "c.example", Port: 443, CityID: "us-ashburn"},
		{ID: "r-au-1", Host: "d.example", Port: 443, CityID: "au-sydney"},
	})
	for _, want := range []string{"vn-ho-chi-minh-city", "br-sao-paulo", "jp-sapporo", "za-cape-town", "in-mumbai", "us-seattle"} {
		r := Rank(Cities(), modelRTTs(t, want, 0))
		if len(r) == 0 || r[0].City.ID != want {
			t.Errorf("%s: ranked %+v", want, r[:min(3, len(r))])
		}
		if s, ok := Suggest(Cities(), modelRTTs(t, want, 0)); ok && s.CityID != want {
			t.Errorf("%s: suggested %+v", want, s)
		}
	}
	// Faster than light rules a city out entirely.
	for _, r := range Rank(Cities(), []RTT{{ProbeID: "c-de-1", MedianMs: 2, Samples: 5}}) {
		if d, _ := DistanceKm("de-frankfurt", r.City.ID); d > 500 {
			t.Fatalf("%s %f km away is feasible at 2 ms", r.City.ID, d)
		}
	}
}

// The real probe points: a clear case is suggested, near twins (Hanoi /
// Gia Lam, 8 km apart) are not, and no data means no suggestion.
func TestSuggestConfidence(t *testing.T) {
	cands := append(append(CitiesOf("GB"), CitiesOf("IE")...), append(CitiesOf("PT"), CitiesOf("ES")...)...)
	s, ok := Suggest(cands, modelRTTs(t, "es-las-palmas", 0))
	if !ok || s.CityID != "es-las-palmas" || s.Confidence != ConfidenceHigh {
		t.Fatalf("Las Palmas: %+v %v", s, ok)
	}
	if s, ok := Suggest(CitiesOf("VN"), modelRTTs(t, "vn-hanoi", 0)); ok {
		t.Fatalf("near twins suggested %+v", s)
	}
	if _, ok := Suggest(cands, nil); ok {
		t.Fatal("no data, still a suggestion")
	}
	if _, ok := Suggest(cands, []RTT{{ProbeID: "r-unknown-1", MedianMs: 50, Samples: 5}}); ok {
		t.Fatal("unknown probe point used")
	}
}

// -18 rule 4 wired: the stored probe reports raise the admin hint when
// the city contradicts them, and never change a location.
func TestHintFiresOnProbeContradiction(t *testing.T) {
	db, ctx := openDB(t), context.Background()
	saved := LatencySource
	LatencySource = StoredLatency
	t.Cleanup(func() { LatencySource = saved })
	for _, q := range []string{
		`INSERT INTO partner_sites(id,domain,country,city,city_en) VALUES('s1','a.example','ZZ','',''),('s2','b.example','ZZ','',''),('s3','c.example','ZZ','','')`,
		`INSERT INTO instance_directory_links VALUES('i1','s1'),('i2','s2'),('i3','s3')`,
		// i1 says Hanoi but answers Frankfurt in 6 ms; i2 says Frankfurt;
		// i3 has no city (nothing to contradict, nothing set).
		`INSERT INTO node_latency VALUES('i1','c-de-1',6,5,100),('i1','r-de-1',7,5,100),('i2','c-de-1',6,5,100),('i3','c-de-1',6,5,100)`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	SetCity(ctx, db, "i1", "vn-hanoi", "owner", 1)
	SetCity(ctx, db, "i2", "de-frankfurt", "owner", 1)
	n, err := HintPass(ctx, db, nil, 200)
	if err != nil || n != 1 {
		t.Fatalf("raised %d %v", n, err)
	}
	h := Hints(ctx, db)
	if !strings.HasPrefix(h["i1"].Detail, "probe:c-de-1:6:") || len(h) != 1 {
		t.Fatalf("hints %+v", h)
	}
	if c, _ := CityOf(ctx, db, "i1"); c.ID != "vn-hanoi" {
		t.Fatal("the hint changed the location")
	}
	if Located(ctx, db, "i3") {
		t.Fatal("a location was set from latency")
	}
	// Too few samples, or stale rows: no hint.
	if _, bad := Contradicts(cityFor("vn-hanoi"), []LatencySample{{ProbeID: "c-de-1", ProbeCity: "de-frankfurt", RTTms: 6, Samples: 2}}); bad {
		t.Fatal("2 samples contradicted")
	}
	if n, _ := HintPass(ctx, db, nil, 200+LatencyFresh+1); n != 0 || len(Hints(ctx, db)) != 0 {
		t.Fatal("stale rows still hint")
	}
}

// -18: never IP geolocation. The hint and suggestion code paths read no
// client address and no IP-derived header (CF-IPCountry & co.), and the
// pure model files import no network package.
func TestNoIPOnHintPaths(t *testing.T) {
	files, _ := filepath.Glob("*.go")
	pure := map[string]bool{}
	var scan []string
	for _, f := range files {
		if !strings.HasSuffix(f, "_test.go") {
			scan = append(scan, f)
			pure[f] = true
		}
	}
	for _, f := range []string{"../directory/latency_suggest.go", "../nodeconfig/latency.go"} {
		scan = append(scan, f)
		pure[f] = true
	}
	scan = append(scan, "../directory/tzplace.go", "../portal/node_location.go", "../nodealerts/locationhint_admin.go", "../websiteapp/location_hint.go")
	for _, f := range scan {
		if bad := ipUses(t, f, pure[f], nil); len(bad) > 0 {
			t.Errorf("%s: %v", f, bad)
		}
	}
	// The guard itself catches what it must.
	src := []byte("package x\nimport \"net/http\"\nfunc f(r *http.Request) string { return r.Header.Get(\"CF-IPCountry\") + r.RemoteAddr + r.Header.Get(\"X-Forwarded-For\") }\n")
	if bad := ipUses(t, "x.go", true, src); len(bad) != 4 {
		t.Fatalf("guard missed: %v", bad)
	}
}

func ipUses(t *testing.T, path string, pure bool, src []byte) []string {
	t.Helper()
	fs := token.NewFileSet()
	var f *ast.File
	var err error
	if src != nil {
		f, err = parser.ParseFile(fs, path, src, 0)
	} else {
		f, err = parser.ParseFile(fs, path, nil, 0)
	}
	if err != nil {
		t.Fatal(err)
	}
	var bad []string
	for _, im := range f.Imports {
		p, _ := strconv.Unquote(im.Path.Value)
		if pure && (p == "net" || p == "net/http" || p == "net/netip" || strings.Contains(p, "geoip")) {
			bad = append(bad, "import "+p)
		}
	}
	ast.Inspect(f, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.BasicLit:
			if x.Kind == token.STRING {
				l := strings.ToLower(x.Value)
				for _, w := range []string{"cf-ipcountry", "cf-connecting-ip", "x-forwarded-for", "x-real-ip", "true-client-ip", "desktop_perf", "geoip", "remote_addr"} {
					if strings.Contains(l, w) {
						bad = append(bad, w)
					}
				}
			}
		case *ast.SelectorExpr:
			if x.Sel.Name == "RemoteAddr" {
				bad = append(bad, "RemoteAddr")
			}
		}
		return true
	})
	return bad
}
