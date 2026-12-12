package directory

// city_picker.go — the -18 city picker (nodeplace list): one <select> of
// city ids grouped by country, for the owner's location form and the admin
// set_location. No free text anywhere.

import (
	"strings"

	"openwises/platform/internal/nodeplace"
)

// CityOptions are the <option>s of the city picker, grouped by country
// (country names in the page language), selected marked; a leading
// 「请选择」 option when nothing is selected.
func CityOptions(selected string, en bool) string {
	var b strings.Builder
	if _, ok := nodeplace.Lookup(selected); !ok {
		b.WriteString(`<option value="" selected disabled>` + map[bool]string{true: "Choose a city", false: "请选择城市"}[en] + `</option>`)
	}
	name := func(cc string) string {
		info := CountryInfoOf(cc)
		if en {
			return info.En
		}
		return info.Zh
	}
	for _, group := range nodeplace.Grouped(name) {
		if len(group) == 0 {
			continue
		}
		b.WriteString(`<optgroup label="` + esc(group[0].Country+" "+name(group[0].Country)) + `">`)
		for _, c := range group {
			label := c.Zh
			if en {
				label = c.En
			}
			// City names are place names in their English spelling on every
			// non-Chinese page (translate="no" keeps the translator off them).
			b.WriteString(`<option translate="no" value="` + esc(c.ID) + `"`)
			if c.ID == selected {
				b.WriteString(" selected")
			}
			b.WriteString(`>` + esc(label) + `</option>`)
		}
		b.WriteString(`</optgroup>`)
	}
	return b.String()
}
