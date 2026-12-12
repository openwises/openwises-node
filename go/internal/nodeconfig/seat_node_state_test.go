package nodeconfig

import "testing"

func TestSeatDocEnded(t *testing.T) {
	for doc, want := range map[string][2]bool{
		`{"missing":["account_inactive","account_expired"]}`: {true, true},
		`{"missing":["ssh_public_key_missing"]}`:             {false, true},
		`{"missing":[]}`:                                     {false, true},
		`{"missing":["account_inactive"]}`:                   {false, true}, // paused, not ended
		`not json`:                                           {false, false},
	} {
		if ended, ok := SeatDocEnded(doc); ended != want[0] || ok != want[1] {
			t.Errorf("%s: %v %v", doc, ended, ok)
		}
	}
}
