package configchannel_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// The fixture's exporter UID is metadata, never a substitute for the live
// socket peer identity. Replay all original positive and negative wire cases
// with a deliberately foreign exporter UID, without changing OS credentials.
func TestGoldenExporterUIDPortability(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "fixtures", "configchannel", "golden.json"))
	if err != nil {
		t.Fatal(err)
	}
	var copy map[string]json.RawMessage
	if err = json.Unmarshal(raw, &copy); err != nil {
		t.Fatal(err)
	}
	copy["uid"], err = json.Marshal(os.Getuid() + 999)
	if err != nil {
		t.Fatal(err)
	}
	foreign, err := json.Marshal(copy)
	if err != nil {
		t.Fatal(err)
	}
	replayGoldenConfigchannel(t, foreign)
}
