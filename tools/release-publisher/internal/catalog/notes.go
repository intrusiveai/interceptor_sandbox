package catalog

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"unicode/utf8"
)

// ReleaseNotes identifies public, immutable text stored separately from the catalog.
type ReleaseNotes struct {
	URL    string `json:"url"`
	SHA256 string `json:"sha256"`
}

func ReleaseNotesURL(product, version, digest string) string {
	return "/docs/release-notes/" + product + "/" + version + "/" + digest + ".txt"
}

// PrepareEntry binds the submitted notes bytes to the entry before AWS access.
// A nil notes slice means no file was submitted; candidates may omit it.
func PrepareEntry(product string, raw, notes []byte) ([]byte, error) {
	var entry Entry
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&entry); err != nil {
		return nil, err
	}
	if err := RequireJSONEOF(decoder); err != nil {
		return nil, err
	}
	if notes != nil {
		if !utf8.Valid(notes) || len(bytes.TrimSpace(notes)) == 0 || bytes.IndexByte(notes, 0) >= 0 {
			return nil, errors.New("release notes must be nonempty UTF-8 text without NUL bytes")
		}
		digest := fmt.Sprintf("%x", sha256.Sum256(notes))
		entry.ReleaseNotes = &ReleaseNotes{URL: ReleaseNotesURL(product, entry.Version, digest), SHA256: digest}
	} else if entry.ReleaseNotes != nil {
		return nil, errors.New("submit the notes file to verify release_notes bytes")
	}
	prepared, err := json.MarshalIndent(entry, "", "  ")
	if err != nil {
		return nil, err
	}
	if _, err := MergeCatalogEntry(product, nil, prepared); err != nil {
		return nil, err
	}
	return append(prepared, '\n'), nil
}
