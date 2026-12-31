package console

import (
	"archive/tar"
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/klauspost/compress/zstd"
)

const content = "text"

func file(name string) tar.Header { return tar.Header{Typeflag: tar.TypeReg, Name: name, Mode: 0o600} }
func folder(name string) tar.Header {
	return tar.Header{Typeflag: tar.TypeDir, Name: name, Mode: 0o700}
}
func link(name, to string) tar.Header {
	return tar.Header{Typeflag: tar.TypeSymlink, Name: name, Linkname: to, Mode: 0o777}
}

func packed(t *testing.T, headers ...tar.Header) []byte {
	t.Helper()
	var raw bytes.Buffer
	writer := tar.NewWriter(&raw)
	for _, header := range headers {
		if header.Typeflag == tar.TypeReg {
			header.Size = int64(len(content))
		}
		if err := writer.WriteHeader(&header); err != nil {
			t.Fatal(err)
		}
		if header.Typeflag == tar.TypeReg {
			if _, err := writer.Write([]byte(content)); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	return compressed(t, raw.Bytes())
}

func compressed(t *testing.T, raw []byte) []byte {
	t.Helper()
	encoder, err := zstd.NewWriter(nil)
	if err != nil {
		t.Fatal(err)
	}
	defer encoder.Close()
	return encoder.EncodeAll(raw, nil)
}

// sparse is an archive of a few hundred bytes that says it holds a file of size
// bytes, all of them zero.
func sparse(t *testing.T, size string) []byte {
	t.Helper()
	records := ""
	for _, pair := range [][2]string{{"GNU.sparse.major", "0"}, {"GNU.sparse.minor", "1"}, {"GNU.sparse.name", "large"}, {"GNU.sparse.size", size}, {"GNU.sparse.numblocks", "1"}, {"GNU.sparse.map", size + ",0"}} {
		// A record begins with its own length, which has two digits here.
		line := " " + pair[0] + "=" + pair[1] + "\n"
		records += string(rune('0'+(len(line)+2)/10)) + string(rune('0'+(len(line)+2)%10)) + line
	}
	var raw bytes.Buffer
	for _, one := range []struct {
		kind byte
		data string
	}{{'x', records}, {'0', ""}} {
		block := make([]byte, 512)
		copy(block, "large")
		copy(block[100:], "0000600\x000000000\x000000000\x00")
		copy(block[124:], []byte{'0', '0', '0', '0', '0', '0', '0', byte('0' + len(one.data)>>9&7), byte('0' + len(one.data)>>6&7), byte('0' + len(one.data)>>3&7), byte('0' + len(one.data)&7), 0})
		copy(block[136:], "00000000000\x00        ")
		block[156] = one.kind
		copy(block[257:], "ustar\x0000")
		sum := 0
		for _, b := range block {
			sum += int(b)
		}
		copy(block[148:], []byte{byte('0' + sum>>15&7), byte('0' + sum>>12&7), byte('0' + sum>>9&7), byte('0' + sum>>6&7), byte('0' + sum>>3&7), byte('0' + sum&7), 0, ' '})
		raw.Write(block)
		raw.WriteString(one.data)
		raw.Write(make([]byte, (512-len(one.data)%512)%512))
	}
	raw.Write(make([]byte, 1024))
	return compressed(t, raw.Bytes())
}

func TestUnsafeArchivesAreRefused(t *testing.T) {
	for name, one := range map[string]struct {
		archive []byte
		reason  string
	}{
		"absolute path":            {packed(t, file("/etc/x")), "not a path inside"},
		"path above":               {packed(t, file("../x")), "not a path inside"},
		"path above through":       {packed(t, folder("a"), file("a/../../x")), "not a path inside"},
		"no name":                  {packed(t, file(".")), "twice"},
		"twice":                    {packed(t, file("a"), file("a")), "twice"},
		"twice, spelled otherwise": {packed(t, file("a"), file("./a")), "twice"},
		"link above":               {packed(t, link("a", "../x")), "leads out"},
		"absolute link":            {packed(t, link("a", "/etc")), "leads out"},
		"link through a link":      {packed(t, folder("p"), folder("p/q"), link("p/q/up", "../.."), link("out", "p/q/up/..")), "cannot be followed"},
		"file through a link":      {packed(t, folder("real"), link("a", "real"), file("a/x")), "without the folder"},
		"file in a file":           {packed(t, file("a"), file("a/x")), "without the folder"},
		"folder left out":          {packed(t, file("a/x")), "without the folder"},
		"folder after its file":    {packed(t, file("a/x"), folder("a")), "without the folder"},
		"device":                   {packed(t, tar.Header{Typeflag: tar.TypeChar, Name: "a"}), "neither a file"},
		"pipe":                     {packed(t, tar.Header{Typeflag: tar.TypeFifo, Name: "a"}), "neither a file"},
		"hard link":                {packed(t, file("a"), tar.Header{Typeflag: tar.TypeLink, Name: "b", Linkname: "a"}), "neither a file"},
		"set-user-ID":              {packed(t, tar.Header{Typeflag: tar.TypeReg, Name: "a", Mode: 0o4755}), "special permissions"},
		"too many files":           {packed(t, file("a"), file("b"), file("c"), file("d"), file("e")), "more than 4 files"},
		"too large":                {packed(t, tar.Header{Typeflag: tar.TypeReg, Name: strings.Repeat("a", 1<<14)}), "more than 16384 bytes"},
		"too large when written":   {sparse(t, "20000"), "more than 16384 bytes"},
		"not zstd":                 {[]byte("PK\x03\x04 something else"), "magic"},
		"cut short":                {packed(t, file("a"), file("b"))[:60], "EOF"},
	} {
		t.Run(name, func(t *testing.T) {
			parent := t.TempDir()
			to := filepath.Join(parent, "to")
			if err := os.Mkdir(to, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := unpack(context.Background(), one.archive, to, 1<<14, 4); err == nil || !strings.Contains(err.Error(), one.reason) {
				t.Errorf("got %v, not %q", err, one.reason)
			}
			if entries, _ := os.ReadDir(parent); len(entries) != 1 {
				t.Errorf("wrote outside its folder: %v", entries)
			}
		})
	}
}

func TestSafeArchivesAreUnpacked(t *testing.T) {
	to := t.TempDir()
	archive := packed(t, folder("./"), folder("a/"), file("./a/x"), link("b", "a/x"), link("a/up", "../b"))
	if err := unpack(context.Background(), archive, to, 1<<14, 4); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"a/x", "b", "a/up"} {
		if got, err := os.ReadFile(filepath.Join(to, name)); err != nil || string(got) != content {
			t.Errorf("%s: %q, %v", name, got, err)
		}
	}
	// A link may lead to a file that is not there, as Blueprint validation allows.
	if err := unpack(context.Background(), packed(t, link("later", "missing")), t.TempDir(), 1<<14, 4); err != nil {
		t.Error(err)
	}
	if err := unpack(context.Background(), sparse(t, "10000"), t.TempDir(), 1<<14, 4); err != nil {
		t.Errorf("a small sparse file: %v", err)
	}
}

func TestRemoveAllRemovesReadOnlyFolders(t *testing.T) {
	to := filepath.Join(t.TempDir(), "to")
	if err := os.MkdirAll(filepath.Join(to, "locked", "inner"), 0o700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"locked/inner", "locked"} {
		if err := os.Chmod(filepath.Join(to, name), 0o500); err != nil {
			t.Fatal(err)
		}
	}
	if err := removeAll(to); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(to); !os.IsNotExist(err) {
		t.Fatal(err)
	}
	if err := removeAll(to); err != nil { // as after a folder was moved into place
		t.Fatal(err)
	}
}
