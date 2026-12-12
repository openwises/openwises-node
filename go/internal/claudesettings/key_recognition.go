package claudesettings

import (
	"encoding/json"
	"errors"
	"strings"
	"unicode/utf8"
)

var (
	ErrKeyRecognition = errors.New("claudesettings: invalid key recognition record")
	ErrKeyRejected    = errors.New("claudesettings: key was explicitly rejected; user approval required")
	ErrOwnKey         = errors.New("claudesettings: an existing caller-supplied key is required")
)

// RecognizeKey ports only ide._write_file's customApiKeyResponses merge.
// It recognizes the last twenty code points of the caller's existing key;
// this data operation neither creates a key nor proves account eligibility.
// No key/suffix is included in an error. Existing rejected entries win.
func RecognizeKey(existing []byte, ownKey string) ([]byte, error) {
	return recognizeKey(existing, ownKey, true)
}

// ValidateKeyRecognition checks only the existing record shape before a
// caller decrypts any key. It invents no suffix and changes no bytes.
func ValidateKeyRecognition(existing []byte) error {
	_, err := recognizeKey(existing, "", false)
	return err
}

func recognizeKey(existing []byte, ownKey string, apply bool) ([]byte, error) {
	if apply && (ownKey == "" || len(ownKey) > 1<<20 || !utf8.ValidString(ownKey) || strings.ContainsAny(ownKey, "\x00\r\n")) {
		return nil, ErrOwnKey
	}
	if !strict(existing) {
		return nil, ErrMalformedSettings
	}
	if firstByte(existing) != '{' {
		return nil, ErrNotObjects
	}
	top := objectMembers(existing)
	var record []member
	if i := find(top, "customApiKeyResponses"); i >= 0 {
		if firstByte(top[i].val) != '{' {
			return nil, ErrKeyRecognition
		}
		record = objectMembers(top[i].val)
	}
	read := func(name string) ([]string, error) {
		i := find(record, name)
		if i < 0 {
			return nil, nil
		}
		if firstByte(record[i].val) != '[' {
			return nil, ErrKeyRecognition
		}
		var values []string
		for _, raw := range arrayItems(record[i].val) {
			var value string
			if firstByte(raw) != '"' || json.Unmarshal(raw, &value) != nil {
				return nil, ErrKeyRecognition
			}
			values = append(values, value)
		}
		return values, nil
	}
	approved, err := read("approved")
	if err != nil {
		return nil, err
	}
	rejected, err := read("rejected")
	if err != nil {
		return nil, err
	}
	if !apply {
		return existing, nil
	}
	runes := []rune(ownKey)
	if len(runes) > 20 {
		runes = runes[len(runes)-20:]
	}
	suffix := string(runes)
	for _, value := range rejected {
		if value == suffix {
			return nil, ErrKeyRejected
		}
	}
	seen := map[string]bool{}
	ordered := make([]string, 0, len(approved)+1)
	for _, value := range append(approved, suffix) {
		if !seen[value] {
			seen[value] = true
			ordered = append(ordered, value)
		}
	}
	var array []byte
	array = append(array, '[')
	for i, value := range ordered {
		if i > 0 {
			array = append(array, ',')
		}
		array = append(array, pyString(value)...)
	}
	array = append(array, ']')
	record = set(record, "approved", array)
	return encodeObject(set(top, "customApiKeyResponses", encodeObject(record))), nil
}
