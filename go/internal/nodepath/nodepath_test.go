package nodepath

import "testing"

func TestSlug(t *testing.T) {
	for _, c := range []struct{ en, city, cc, want string }{
		{"Hanoi", "河内", "VN", "hanoi"},
		{"", "Hà Nội", "VN", "ha-noi"},
		{"Ho Chi Minh City", "", "VN", "ho-chi-minh-city"},
		{"  São Paulo ", "", "BR", "sao-paulo"},
		{"Đà Nẵng", "", "VN", "da-nang"},
		{"Zürich", "", "CH", "zurich"},
		{"", "东京", "JP", "jp"},
		{"", "", "ZZ", ""},
		{"", "", "", ""},
		{"St. John's", "", "CA", "st-john-s"},
		{"Kraków", "", "PL", "krakow"},
		{"Łódź", "", "PL", "lodz"},
	} {
		if got := Slug(c.en, c.city, c.cc); got != c.want {
			t.Errorf("Slug(%q,%q,%q) = %q, want %q", c.en, c.city, c.cc, got, c.want)
		}
	}
	long := Slug("a very long city name that keeps going and going on", "", "")
	if len(long) > maxSlug || long[len(long)-1] == '-' {
		t.Errorf("long slug %q", long)
	}
}

func TestPathAndParse(t *testing.T) {
	if Path(3, "hanoi") != "/n/3-hanoi" || Path(3, "") != "/n/3" || Path(0, "x") != "" {
		t.Fatal("Path")
	}
	if BuyPath(3, "hanoi", 8) != "/n/3-hanoi/buy/8" || ProbePath(3) != "/n/3/probe" || Short(12) != "/n/12" {
		t.Fatal("sub paths")
	}
	for in, want := range map[string]Parsed{
		"/n/3":              {No: 3},
		"/n/3/":             {No: 3},
		"/n/3-hanoi":        {No: 3, Slug: "hanoi"},
		"/n/3-ha-noi/buy/8": {No: 3, Slug: "ha-noi", Rest: "/buy/8"},
		"/n/42/manage":      {No: 42, Rest: "/manage"},
	} {
		got, ok := Parse(in)
		if !ok || got != want {
			t.Errorf("Parse(%q) = %+v %v, want %+v", in, got, ok, want)
		}
	}
	for _, bad := range []string{"/n/", "/n/0", "/n/03", "/n/-x", "/n/x3", "/network/3", "/n/1234567890", "/n/3x"} {
		if _, ok := Parse(bad); ok {
			t.Errorf("Parse(%q) accepted", bad)
		}
	}
}
