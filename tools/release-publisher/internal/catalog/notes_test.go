package catalog

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func TestReleaseNotesLifecycle(t *testing.T) {
	for _, product := range Products {
		t.Run(product.ID, func(t *testing.T) {
			e := Entry{Version: "v8.0.0", Tags: []string{"rc"}}
			if product.UsesHarnessContract() {
				e.ContractPackageVersion = "1.3.0"
			}
			if product.UsesInterceptorContract() {
				e.InterceptorContractVersion = "2.0.0"
			}
			if product.Kind == "oci_image" {
				e.Image = "ghcr.io/intrusiveai/" + product.ID + ":" + e.Version
				e.Digest = "sha256:" + strings.Repeat("a", 64)
			} else {
				e.Artifacts = []Artifact{{Platform: "linux/amd64", Filename: "product.tar.gz", URL: "https://github.com/intrusiveai/" + product.ID + "/releases/download/" + e.Version + "/product.tar.gz", SHA256: strings.Repeat("a", 64)}}
			}
			encode := func(e Entry) []byte {
				raw, err := json.Marshal(e)
				if err != nil {
					t.Fatal(err)
				}
				return raw
			}
			candidate, err := PrepareEntry(product.ID, encode(e), nil)
			if err != nil {
				t.Fatal(err)
			}
			current, err := MergeCatalogEntry(product.ID, nil, candidate)
			if err != nil {
				t.Fatal(err)
			}
			e.Tags = []string{"release"}
			if _, err := PrepareEntry(product.ID, encode(e), nil); err == nil {
				t.Fatal("release without notes accepted")
			}
			if _, err := MergeCatalogEntry(product.ID, current, encode(e)); err == nil {
				t.Fatal("merge bypassed notes requirement")
			}
			for _, bad := range [][]byte{[]byte{}, []byte(" \n\t"), {0xff}, []byte("text\x00")} {
				if _, err := PrepareEntry(product.ID, encode(e), bad); err == nil {
					t.Fatal("accepted invalid notes", bad)
				}
			}
			prepared, err := PrepareEntry(product.ID, encode(e), []byte("# Changes\n\nA verified release.\n"))
			if err != nil {
				t.Fatal(err)
			}
			final, err := MergeCatalogEntry(product.ID, current, prepared)
			if err != nil {
				t.Fatal(err)
			}
			again, err := MergeCatalogEntry(product.ID, final, prepared)
			if err != nil || !bytes.Equal(final, again) {
				t.Fatal("retry differs", err)
			}
			changed, err := PrepareEntry(product.ID, encode(e), []byte("Different notes"))
			if err != nil {
				t.Fatal(err)
			}
			if _, err := MergeCatalogEntry(product.ID, final, changed); err == nil {
				t.Fatal("replaced final notes")
			}
			if _, err := MergeCatalogEntry(product.ID, final, candidate); err == nil {
				t.Fatal("demoted release")
			}
			var withNotes Entry
			json.Unmarshal(prepared, &withNotes)
			if _, err := PrepareEntry(product.ID, prepared, nil); err == nil {
				t.Fatal("accepted notes URL without bytes")
			}
			for _, url := range []string{"https://evil.example/notes", "javascript:alert(1)", "//evil.example/notes", "/docs/release-notes/../other.txt", strings.Replace(withNotes.ReleaseNotes.URL, "v8.0.0", "v7.0.0", 1), withNotes.ReleaseNotes.URL + "?x=1"} {
				bad := withNotes
				notes := *withNotes.ReleaseNotes
				notes.URL = url
				bad.ReleaseNotes = &notes
				if _, err := MergeCatalogEntry(product.ID, nil, encode(bad)); err == nil {
					t.Fatal("accepted unsafe notes URL", url)
				}
			}
			// Historical final entries remain readable and unchanged during new publication.
			old := e
			old.Latest = true
			history, _ := json.Marshal(Index{SchemaVersion: 1, Product: product.ID, Kind: product.Kind, Releases: []Entry{old}})
			next := bytes.ReplaceAll(candidate, []byte("v8.0.0"), []byte("v9.0.0"))
			merged, err := MergeCatalogEntry(product.ID, history, next)
			if err != nil {
				t.Fatal(err)
			}
			var result Index
			json.Unmarshal(merged, &result)
			if len(result.Releases) != 2 || result.Releases[1].ReleaseNotes != nil {
				t.Fatal("rewrote historical notes")
			}
			// Candidate notes may be refined before promotion, with artifacts unchanged.
			e.Tags = []string{"rc"}
			first, _ := PrepareEntry(product.ID, encode(e), []byte("Draft"))
			second, _ := PrepareEntry(product.ID, encode(e), []byte("Reviewed"))
			draft, err := MergeCatalogEntry(product.ID, nil, first)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := MergeCatalogEntry(product.ID, draft, second); err != nil {
				t.Fatal(err)
			}
		})
	}
}
