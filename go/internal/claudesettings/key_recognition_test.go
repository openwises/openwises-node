package claudesettings

import (
	"encoding/json"
	"errors"
	"testing"
)

func TestRecognizeExistingOwnKey(t *testing.T) {
	b, err := RecognizeKey([]byte(`{"customApiKeyResponses":{"approved":["keep","keep"],"rejected":["different"],"other":true},"theme":"dark"}`), "prefix-01234567890123456789")
	if err != nil {
		t.Fatal(err)
	}
	var v map[string]any
	json.Unmarshal(b, &v)
	r := v["customApiKeyResponses"].(map[string]any)
	if len(r["approved"].([]any)) != 2 || r["other"] != true || v["theme"] != "dark" {
		t.Fatal("recognition merge lost fields")
	}
	if _, err = RecognizeKey([]byte(`{"customApiKeyResponses":{"rejected":["01234567890123456789"]}}`), "prefix-01234567890123456789"); !errors.Is(err, ErrKeyRejected) {
		t.Fatal("rejected suffix accepted")
	}
	if err = ValidateKeyRecognition([]byte(`{"customApiKeyResponses":{"approved":null}}`)); !errors.Is(err, ErrKeyRecognition) {
		t.Fatal("invalid recognition list accepted")
	}
	if err = ValidateKeyRecognition([]byte(`{"customApiKeyResponses":{"rejected":["__any_value__"]}}`)); err != nil {
		t.Fatal("read-only structure check invented a suffix")
	}
}
