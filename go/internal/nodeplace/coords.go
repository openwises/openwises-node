package nodeplace

// coords.go — the approximate position of every listed city (degrees,
// WGS84, about 0.1° = 10 km), used only by the latency model (rank.go):
// great-circle distances from our own fixed probe points. A test keeps it
// complete (every city of cityTable has a position).

import "math"

// cityCoords: id -> {latitude, longitude}.
var cityCoords = map[string][2]float64{
	"cn-shanghai": {31.23, 121.47}, "cn-chongqing": {29.56, 106.55}, "cn-harbin": {45.80, 126.53}, "cn-urumqi": {43.83, 87.62},
	"cn-kashgar": {39.47, 75.99}, "cn-beijing": {39.90, 116.40}, "cn-shenzhen": {22.54, 114.06}, "cn-guangzhou": {23.13, 113.26},
	"cn-hangzhou": {30.27, 120.16}, "cn-chengdu": {30.57, 104.07}, "cn-nanjing": {32.06, 118.80}, "cn-wuhan": {30.59, 114.31},
	"cn-xi-an": {34.34, 108.94}, "cn-tianjin": {39.34, 117.36}, "cn-suzhou": {31.30, 120.59}, "cn-xiamen": {24.48, 118.09},
	"cn-qingdao": {36.07, 120.38}, "cn-changsha": {28.23, 112.94}, "cn-zhengzhou": {34.75, 113.63}, "cn-shenyang": {41.81, 123.43},
	"cn-dalian": {38.91, 121.61}, "cn-jinan": {36.65, 117.12}, "cn-hefei": {31.82, 117.23}, "cn-fuzhou": {26.07, 119.30},
	"cn-kunming": {25.04, 102.71}, "hk-hong-kong": {22.32, 114.17}, "tw-taipei": {25.03, 121.57}, "tw-taichung": {24.15, 120.67},
	"tw-kaohsiung": {22.63, 120.30}, "mo-macao": {22.20, 113.54}, "jp-tokyo": {35.68, 139.69}, "jp-osaka": {34.69, 135.50},
	"jp-nagoya": {35.18, 136.91}, "jp-fukuoka": {33.59, 130.40}, "jp-sapporo": {43.06, 141.35}, "kr-seoul": {37.57, 126.98},
	"kr-busan": {35.18, 129.08}, "sg-singapore": {1.35, 103.82}, "my-kuala-lumpur": {3.14, 101.69}, "my-kuching": {1.55, 110.36},
	"my-penang": {5.41, 100.33}, "th-bangkok": {13.76, 100.50}, "th-chiang-mai": {18.79, 98.99}, "vn-ho-chi-minh-city": {10.82, 106.63},
	"vn-hanoi": {21.03, 105.85}, "vn-gia-lam": {21.02, 105.93}, "vn-da-nang": {16.05, 108.22}, "vn-haiphong": {20.84, 106.69},
	"id-jakarta": {-6.21, 106.85}, "id-makassar": {-5.15, 119.43}, "id-jayapura": {-2.53, 140.72}, "id-pontianak": {-0.03, 109.33},
	"id-surabaya": {-7.26, 112.75}, "id-denpasar": {-8.65, 115.22}, "ph-manila": {14.60, 120.98}, "ph-cebu": {10.32, 123.89},
	"in-kolkata": {22.57, 88.36}, "in-mumbai": {19.08, 72.88}, "in-new-delhi": {28.61, 77.21}, "in-bengaluru": {12.97, 77.59},
	"in-chennai": {13.08, 80.27}, "in-hyderabad": {17.39, 78.49}, "pk-karachi": {24.86, 67.01}, "pk-lahore": {31.55, 74.34},
	"pk-islamabad": {33.68, 73.05}, "bd-dhaka": {23.81, 90.41}, "lk-colombo": {6.93, 79.86}, "kh-phnom-penh": {11.56, 104.93},
	"mm-yangon": {16.87, 96.20}, "la-vientiane": {17.98, 102.63}, "bn-bandar-seri-begawan": {4.90, 114.94}, "mn-ulaanbaatar": {47.89, 106.91},
	"np-kathmandu": {27.72, 85.32}, "kz-almaty": {43.24, 76.89}, "kz-kostanay": {53.21, 63.62}, "kz-aktobe": {50.28, 57.17},
	"kz-astana": {51.17, 71.45}, "uz-tashkent": {41.30, 69.24}, "uz-samarkand": {39.65, 66.96}, "ae-dubai": {25.20, 55.27},
	"ae-abu-dhabi": {24.45, 54.38}, "sa-riyadh": {24.71, 46.68}, "sa-jeddah": {21.49, 39.19}, "qa-doha": {25.29, 51.53},
	"kw-kuwait-city": {29.38, 47.99}, "il-jerusalem": {31.77, 35.21}, "il-tel-aviv": {32.09, 34.78}, "tr-istanbul": {41.01, 28.98},
	"tr-ankara": {39.93, 32.86}, "gb-london": {51.51, -0.13}, "gb-manchester": {53.48, -2.24}, "ie-dublin": {53.35, -6.26},
	"fr-paris": {48.86, 2.35}, "fr-marseille": {43.30, 5.37}, "fr-lyon": {45.76, 4.84}, "de-berlin": {52.52, 13.40},
	"de-busingen": {47.70, 8.69}, "de-frankfurt": {50.11, 8.68}, "de-munich": {48.14, 11.58}, "de-hamburg": {53.55, 9.99},
	"nl-amsterdam": {52.37, 4.90}, "nl-rotterdam": {51.92, 4.48}, "be-brussels": {50.85, 4.35}, "lu-luxembourg": {49.61, 6.13},
	"ch-zurich": {47.38, 8.54}, "ch-geneva": {46.20, 6.14}, "at-vienna": {48.21, 16.37}, "it-rome": {41.90, 12.50},
	"it-milan": {45.46, 9.19}, "es-madrid": {40.42, -3.70}, "es-las-palmas": {28.12, -15.44}, "es-barcelona": {41.39, 2.17},
	"pt-lisbon": {38.72, -9.14}, "pt-porto": {41.16, -8.63}, "gr-athens": {37.98, 23.73}, "se-stockholm": {59.33, 18.07},
	"no-oslo": {59.91, 10.75}, "dk-copenhagen": {55.68, 12.57}, "fi-helsinki": {60.17, 24.94}, "is-reykjavik": {64.15, -21.94},
	"pl-warsaw": {52.23, 21.01}, "pl-krakow": {50.06, 19.94}, "cz-prague": {50.08, 14.44}, "sk-bratislava": {48.15, 17.11},
	"hu-budapest": {47.50, 19.04}, "ro-bucharest": {44.43, 26.10}, "bg-sofia": {42.70, 23.32}, "hr-zagreb": {45.81, 15.98},
	"ee-tallinn": {59.44, 24.75}, "lv-riga": {56.95, 24.11}, "lt-vilnius": {54.69, 25.28}, "ua-kyiv": {50.45, 30.52},
	"ru-moscow": {55.76, 37.62}, "ru-yekaterinburg": {56.84, 60.61}, "ru-novosibirsk": {55.01, 82.93}, "ru-vladivostok": {43.12, 131.89},
	"ru-samara": {53.20, 50.15}, "ru-saint-petersburg": {59.93, 30.36}, "us-new-york": {40.71, -74.01}, "us-detroit": {42.33, -83.05},
	"us-chicago": {41.88, -87.63}, "us-denver": {39.74, -104.99}, "us-phoenix": {33.45, -112.07}, "us-los-angeles": {34.05, -118.24},
	"us-anchorage": {61.22, -149.90}, "us-honolulu": {21.31, -157.86}, "us-san-francisco": {37.77, -122.42}, "us-san-jose": {37.34, -121.89},
	"us-seattle": {47.61, -122.33}, "us-dallas": {32.78, -96.80}, "us-houston": {29.76, -95.37}, "us-miami": {25.76, -80.19},
	"us-atlanta": {33.75, -84.39}, "us-washington": {38.91, -77.04}, "us-boston": {42.36, -71.06}, "us-las-vegas": {36.17, -115.14},
	"us-ashburn": {39.04, -77.49}, "ca-toronto": {43.65, -79.38}, "ca-vancouver": {49.28, -123.12}, "ca-montreal": {45.50, -73.57},
	"ca-edmonton": {53.55, -113.49}, "ca-winnipeg": {49.90, -97.14}, "ca-halifax": {44.65, -63.58}, "ca-regina": {50.45, -104.62},
	"ca-calgary": {51.05, -114.07}, "ca-ottawa": {45.42, -75.70}, "mx-mexico-city": {19.43, -99.13}, "mx-monterrey": {25.69, -100.32},
	"mx-cancun": {21.16, -86.85}, "mx-tijuana": {32.51, -117.04}, "mx-guadalajara": {20.66, -103.35}, "cr-san-jose": {9.93, -84.08},
	"pa-panama-city": {8.98, -79.52}, "gt-guatemala-city": {14.63, -90.51}, "do-santo-domingo": {18.49, -69.93}, "pr-san-juan": {18.47, -66.11},
	"bs-nassau": {25.05, -77.36}, "jm-kingston": {17.97, -76.79}, "br-sao-paulo": {-23.55, -46.63}, "br-manaus": {-3.12, -60.02},
	"br-fortaleza": {-3.73, -38.53}, "br-recife": {-8.05, -34.88}, "br-rio-de-janeiro": {-22.91, -43.17}, "br-brasilia": {-15.79, -47.88},
	"ar-buenos-aires": {-34.60, -58.38}, "ar-cordoba": {-31.42, -64.18}, "cl-santiago": {-33.45, -70.67}, "co-bogota": {4.71, -74.07},
	"co-medellin": {6.24, -75.58}, "pe-lima": {-12.05, -77.04}, "ve-caracas": {10.48, -66.90}, "ec-guayaquil": {-2.17, -79.92},
	"ec-quito": {-0.18, -78.47}, "uy-montevideo": {-34.90, -56.16}, "py-asuncion": {-25.26, -57.58}, "bo-la-paz": {-16.49, -68.12},
	"au-sydney": {-33.87, 151.21}, "au-melbourne": {-37.81, 144.96}, "au-brisbane": {-27.47, 153.03}, "au-perth": {-31.95, 115.86},
	"au-adelaide": {-34.93, 138.60}, "au-hobart": {-42.88, 147.33}, "au-darwin": {-12.46, 130.84}, "au-canberra": {-35.28, 149.13},
	"nz-auckland": {-36.85, 174.76}, "nz-wellington": {-41.29, 174.78}, "fj-suva": {-18.14, 178.44}, "pg-port-moresby": {-9.44, 147.18},
	"gu-hagatna": {13.48, 144.75}, "za-johannesburg": {-26.20, 28.05}, "za-cape-town": {-33.92, 18.42}, "eg-cairo": {30.04, 31.24},
	"ng-lagos": {6.52, 3.38}, "ng-abuja": {9.08, 7.40}, "ke-nairobi": {-1.29, 36.82}, "ma-casablanca": {33.57, -7.59},
	"ma-rabat": {34.02, -6.84}, "gh-accra": {5.60, -0.19}, "tz-dar-es-salaam": {-6.79, 39.21}, "mu-port-louis": {-20.16, 57.50},
}

// Coord is the position of a listed city (ok false: unknown id).
func Coord(id string) (lat, lon float64, ok bool) {
	c, ok := cityCoords[id]
	return c[0], c[1], ok
}

// DistanceKm is the great-circle distance between two listed cities
// (haversine, mean Earth radius); ok false when either is unknown.
func DistanceKm(a, b string) (float64, bool) {
	la1, lo1, ok1 := Coord(a)
	la2, lo2, ok2 := Coord(b)
	if !ok1 || !ok2 {
		return 0, false
	}
	return haversineKm(la1, lo1, la2, lo2), true
}

func haversineKm(la1, lo1, la2, lo2 float64) float64 {
	const r = 6371.0
	rad := math.Pi / 180
	dla, dlo := (la2-la1)*rad, (lo2-lo1)*rad
	h := math.Sin(dla/2)*math.Sin(dla/2) + math.Cos(la1*rad)*math.Cos(la2*rad)*math.Sin(dlo/2)*math.Sin(dlo/2)
	return 2 * r * math.Asin(math.Min(1, math.Sqrt(h)))
}
