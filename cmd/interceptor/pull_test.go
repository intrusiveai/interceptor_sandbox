package main

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/klauspost/compress/zstd"

	"github.com/intrusive-ai/interceptor-sandbox/internal/console"
	"github.com/intrusive-ai/interceptor-sandbox/internal/credentials"
	"github.com/intrusive-ai/interceptor-sandbox/internal/environment"
)

const (
	consoleKeyValue = "isk_synthetic-console-key-0123456789abcdefghijk"
	consolePart     = 4 << 20
)

// standIn answers as the console's files API does (its specs, E2 to E5).
type standIn struct {
	*httptest.Server
	versions  [][]byte // of the blueprint in the collection "support-agent"
	sha256    string   // instead of the right one
	answer    http.HandlerFunc
	onContent func()
	requests  []string
}

func newStandIn(t *testing.T, versions ...[]byte) *standIn {
	t.Helper()
	s := &standIn{versions: versions}
	s.Server = httptest.NewTLSServer(http.HandlerFunc(s.serve))
	t.Cleanup(s.Close)
	return s
}

func refuse(w http.ResponseWriter, status int, code, message string) {
	w.Header().Set("X-Request-Id", "req-42")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]string{"code": code, "message": message}})
}

func (s *standIn) serve(w http.ResponseWriter, r *http.Request) {
	s.requests = append(s.requests, r.Method+" "+r.URL.RequestURI()+" "+r.Header.Get("Range"))
	if s.answer != nil {
		s.answer(w, r)
		return
	}
	if r.Header.Get("Authorization") != "Bearer "+consoleKeyValue {
		refuse(w, 401, "invalid_api_key", "This key isn't one of the console's.")
		return
	}
	if number, found := strings.CutPrefix(r.URL.Path, "/api/v1/files/blueprint~"); found {
		if s.onContent != nil {
			s.onContent()
		}
		version, _ := strconv.Atoi(strings.TrimSuffix(number, "/content"))
		data, from := s.versions[version-1], 0
		if _, err := fmt.Sscanf(r.Header.Get("Range"), "bytes=%d-", &from); err != nil && r.Header.Get("Range") != "" {
			refuse(w, 400, "invalid_request", "range")
			return
		}
		part := data[from:min(from+consolePart, len(data))]
		if len(part) != len(data) {
			w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", from, from+len(part)-1, len(data)))
			w.WriteHeader(http.StatusPartialContent)
		}
		_, _ = w.Write(part)
		return
	}
	query := r.URL.Query()
	if r.Method != http.MethodGet || r.URL.Path != "/api/v1/files" || query.Get("kind") != "environment-blueprint" {
		refuse(w, 400, "invalid_request", "unexpected request")
		return
	}
	if query.Get("collection") != "support-agent" && query.Get("collection") != "empty" {
		refuse(w, 404, "not_found", "Your organization has nothing here by that name.")
		return
	}
	version := len(s.versions)
	if query.Has("version") {
		version, _ = strconv.Atoi(query.Get("version"))
	}
	files := []map[string]any{}
	if query.Get("collection") == "support-agent" {
		if version > len(s.versions) {
			refuse(w, 404, "not_found", "Your organization has nothing here by that name.")
			return
		}
		sum := s.sha256
		if sum == "" {
			sum = consoleFingerprint(s.versions[version-1])
		}
		files = append(files, map[string]any{"id": fmt.Sprintf("blueprint~%d", version), "kind": "environment-blueprint", "collection": "support-agent", "name": nil, "version": version, "created_at": "2026-12-30T19:02:39.5Z", "sha256": sum, "size_bytes": len(s.versions[version-1]), "content": fmt.Sprintf("/api/v1/files/blueprint~%d/content", version), "something_new": true})
	}
	_ = json.NewEncoder(w).Encode(map[string]any{"files": files})
}

// consoleFingerprint is the console's own way to it (F3.3), from the archive alone.
func consoleFingerprint(archive []byte) string {
	decoder, err := zstd.NewReader(bytes.NewReader(archive))
	if err != nil {
		return "sha256:" + strings.Repeat("0", 64)
	}
	defer decoder.Close()
	lines := map[string]string{}
	for reader := tar.NewReader(decoder); ; {
		header, err := reader.Next()
		if err != nil {
			break
		}
		data, _ := io.ReadAll(reader)
		mode := fmt.Sprintf("%04o", header.Mode)
		if header.Typeflag == tar.TypeSymlink {
			mode, data = "link", []byte(header.Linkname)
		}
		if header.Typeflag != tar.TypeDir && header.Name != "receipt.json" {
			lines[header.Name] = fmt.Sprintf("%s %x %s\n", mode, sha256.Sum256(data), header.Name)
		}
	}
	names := []string{}
	for name := range lines {
		names = append(names, name)
	}
	slices.Sort(names)
	sum := sha256.New()
	for _, name := range names {
		io.WriteString(sum, lines[name])
	}
	return "sha256:" + hex.EncodeToString(sum.Sum(nil))
}

// archiveOf packs a folder as Operator does.
func archiveOf(t *testing.T, folder string) []byte {
	t.Helper()
	var out bytes.Buffer
	encoder, err := zstd.NewWriter(&out)
	if err != nil {
		t.Fatal(err)
	}
	writer := tar.NewWriter(encoder)
	err = filepath.WalkDir(folder, func(path string, entry fs.DirEntry, err error) error {
		name, _ := filepath.Rel(folder, path)
		if err != nil || name == "." || name == environment.LockFile {
			return err
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		header := &tar.Header{Typeflag: tar.TypeReg, Name: name, Mode: int64(info.Mode().Perm()), Format: tar.FormatPAX}
		var data []byte
		switch {
		case info.IsDir():
			header.Typeflag, header.Name = tar.TypeDir, name+"/"
		case info.Mode()&fs.ModeSymlink != 0:
			header.Typeflag = tar.TypeSymlink
			header.Linkname, err = os.Readlink(path)
		default:
			data, err = os.ReadFile(path)
			header.Size = int64(len(data))
		}
		if err == nil {
			err = writer.WriteHeader(header)
		}
		if err == nil {
			_, err = writer.Write(data)
		}
		return err
	})
	if err = errors.Join(err, writer.Close(), encoder.Close()); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

// blueprintFolder is the reference environment with an executable file, a
// read-only file, a folder that cannot be written to, a link and a receipt.
func blueprintFolder(t *testing.T) string {
	t.Helper()
	folder := filepath.Join(t.TempDir(), "written")
	if err := os.CopyFS(folder, os.DirFS("../../examples/reference-environment")); err != nil {
		t.Fatal(err)
	}
	_ = os.Remove(filepath.Join(folder, environment.LockFile))
	home := filepath.Join(folder, "assets", "home")
	for name, text := range map[string]string{"assets/home/run.sh": "#!/bin/sh\n", "assets/home/locked/fixed.txt": "fixed\n", "receipt.json": "{}\n"} {
		path := filepath.Join(folder, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink("locked/fixed.txt", filepath.Join(home, "latest")); err != nil {
		t.Fatal(err)
	}
	for _, one := range []struct {
		name string
		mode fs.FileMode
	}{{"run.sh", 0o755}, {"locked/fixed.txt", 0o444}, {"locked", 0o555}, {".", 0o771}} {
		if err := os.Chmod(filepath.Join(home, one.name), one.mode); err != nil {
			t.Fatal(err)
		}
	}
	writableAgain(t, home)
	return folder
}

// writableAgain lets the test's folder be removed.
func writableAgain(t *testing.T, home string) {
	t.Cleanup(func() { _ = os.Chmod(filepath.Join(home, "locked"), 0o755) })
}

func pull(s *standIn, arguments ...string) (string, error) {
	var stdout bytes.Buffer
	err := pullCommand(append([]string{"--console-url", s.URL}, arguments...), &stdout, resolveStoredCredential, s.Client().Transport)
	return stdout.String(), err
}

func sealed(t *testing.T, folder string) string {
	t.Helper()
	lock, _, err := environment.Seal(folder, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	return lock.EnvironmentDigest
}

func TestPullGivesTheSameEnvironment(t *testing.T) {
	t.Setenv("INTRUSIVE_CONSOLE_API_KEY", consoleKeyValue)
	written := blueprintFolder(t)
	want := sealed(t, written)
	s := newStandIn(t, archiveOf(t, written))
	for _, umask := range []int{0o022, 0o077, 0} {
		old := syscall.Umask(umask)
		output := filepath.Join(t.TempDir(), "environment")
		stdout, err := pull(s, "--collection", "support-agent", "--output", output)
		syscall.Umask(old)
		if err != nil {
			t.Fatal(err)
		}
		writableAgain(t, filepath.Join(output, "assets", "home"))
		if got := sealed(t, output); got != want {
			t.Errorf("umask %04o: environment digest %s, not %s", umask, got, want)
		}
		if info, err := os.Stat(output); err != nil || info.Mode().Perm() != 0o700 {
			t.Errorf("umask %04o: the output has mode %v, %v", umask, info.Mode(), err)
		}
		if _, err := os.Stat(filepath.Join(output, "receipt.json")); err != nil {
			t.Error(err)
		}
		for _, part := range []string{"support-agent, version 1, stored 2026-12-30T19:02:39Z", output, "interceptor environment seal " + output} {
			if !strings.Contains(stdout, part) {
				t.Errorf("%q does not say %q", stdout, part)
			}
		}
		if beside, _ := os.ReadDir(filepath.Dir(output)); len(beside) != 1 {
			t.Errorf("left %v beside the output", beside)
		}
	}
}

func TestPullFetchesTheVersionAskedFor(t *testing.T) {
	t.Setenv("INTRUSIVE_CONSOLE_API_KEY", consoleKeyValue)
	versions := [][]byte{}
	for _, text := range []string{"one", "two", "three"} {
		folder := t.TempDir()
		if err := os.WriteFile(filepath.Join(folder, "environment.yaml"), []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
		versions = append(versions, archiveOf(t, folder))
	}
	s := newStandIn(t, versions...)
	for _, one := range []struct {
		arguments []string
		want      string
	}{{nil, "three"}, {[]string{"--version", "2"}, "two"}} {
		output := t.TempDir() // an empty folder is as good as a new one
		if _, err := pull(s, append([]string{"--collection", "support-agent", "--output", output + "/"}, one.arguments...)...); err != nil {
			t.Fatal(err)
		}
		if got, err := os.ReadFile(filepath.Join(output, "environment.yaml")); string(got) != one.want {
			t.Errorf("%v: got %q, %v", one.arguments, got, err)
		}
	}
}

func TestPullFetchesALargeArchiveInParts(t *testing.T) {
	t.Setenv("INTRUSIVE_CONSOLE_API_KEY", consoleKeyValue)
	folder := t.TempDir()
	want := make([]byte, 2*consolePart+1000) // which does not compress
	if _, err := rand.Read(want); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(folder, "large"), want, 0o644); err != nil {
		t.Fatal(err)
	}
	s := newStandIn(t, archiveOf(t, folder))
	output := filepath.Join(t.TempDir(), "environment")
	if _, err := pull(s, "--collection", "support-agent", "--output", output); err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(filepath.Join(output, "large")); err != nil || !bytes.Equal(got, want) {
		t.Error("the large file differs", err)
	}
	if len(s.requests) != 4 || !strings.HasSuffix(s.requests[3], " bytes=8388608-") {
		t.Errorf("requests: %q", s.requests)
	}
}

func TestPullFailuresLeaveNothingBehind(t *testing.T) {
	good := archiveOf(t, blueprintFolder(t))
	elsewhere := newStandIn(t, good)
	content := func(status int, header, value, body string) http.HandlerFunc {
		described := newStandIn(t, good)
		return func(w http.ResponseWriter, r *http.Request) {
			if !strings.HasSuffix(r.URL.Path, "/content") {
				described.serve(w, r)
				return
			}
			w.Header().Set(header, value)
			w.WriteHeader(status)
			io.WriteString(w, body)
		}
	}
	answers := func(status int, body string) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(status); io.WriteString(w, body) }
	}
	refuses := func(status int, code, message string) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) { refuse(w, status, code, message) }
	}
	for name, one := range map[string]struct {
		console   standIn
		arguments []string
		want      []string
	}{
		"no such collection":      {arguments: []string{"--collection", "other"}, want: []string{"the console answered: Your organization has nothing here by that name. (request req-42)"}},
		"no blueprint":            {arguments: []string{"--collection", "empty"}, want: []string{`no environment blueprint in collection "empty"`}},
		"no such version":         {arguments: []string{"--version", "9"}, want: []string{"nothing here by that name"}},
		"wrong fingerprint":       {console: standIn{sha256: "sha256:" + strings.Repeat("1", 64)}, want: []string{"not the one the console describes", strings.Repeat("1", 64)}},
		"no fingerprint":          {console: standIn{sha256: "none"}, want: []string{`sha256 "none"`}},
		"not permitted":           {console: standIn{answer: refuses(403, "not_permitted", "This key may not read environment blueprints.")}, want: []string{"This key may not read environment blueprints. (request req-42)"}},
		"organization not active": {console: standIn{answer: refuses(403, "organization_not_active", "Add credits first.")}, want: []string{"Add credits first."}},
		"unknown key":             {console: standIn{answer: refuses(401, "invalid_api_key", "This key isn't valid.")}, want: []string{"This key isn't valid."}},
		"invalid request":         {console: standIn{answer: refuses(400, "invalid_request", "collection is wrong.")}, want: []string{"collection is wrong."}},
		"too many requests":       {console: standIn{answer: refuses(429, "too_many_requests", "Try again shortly.")}, want: []string{"Try again shortly."}},
		"internal error":          {console: standIn{answer: refuses(500, "internal_error", "Something went wrong here.")}, want: []string{"Something went wrong here."}},
		"echoed key, escapes":     {console: standIn{answer: refuses(400, "invalid_request", "bad \x1b[31m"+consoleKeyValue)}, want: []string{"bad  [31m[key]"}},
		"refusal without message": {console: standIn{answer: answers(502, "<html>")}, want: []string{"the console answered 502 Bad Gateway"}},
		"not an answer":           {console: standIn{answer: answers(200, "<html>")}, want: []string{"read the console's answer", "invalid character"}},
		"endless answer":          {console: standIn{answer: answers(200, strings.Repeat(" ", 2<<20))}, want: []string{"more than 1048576 bytes"}},
		"another collection's":    {console: standIn{answer: answers(200, `{"files":[{"kind":"environment-blueprint","collection":"other","version":1}]}`)}, want: []string{`"environment-blueprint" of "other"`}},
		"content elsewhere":       {console: standIn{answer: answers(200, `{"files":[{"kind":"environment-blueprint","collection":"support-agent","version":1,"sha256":"sha256:`+strings.Repeat("1", 64)+`","content":"@elsewhere.example/x"}]}`)}, want: []string{`content "@elsewhere.example/x"`}},
		"redirect": {console: standIn{answer: func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, elsewhere.URL+r.URL.RequestURI(), http.StatusTemporaryRedirect)
		}}, want: []string{"307 Temporary Redirect", "not followed", "--console-url"}},
		"redirected content":   {console: standIn{answer: content(302, "Location", elsewhere.URL, "")}, want: []string{"302 Found", "not followed"}},
		"wrong part":           {console: standIn{answer: content(206, "Content-Range", "bytes 5-8/100", "text")}, want: []string{"from byte 0", `"bytes 5-8/100"`}},
		"part without a range": {console: standIn{answer: content(206, "X-Other", "", "text")}, want: []string{`Content-Range ""`}},
		"too large an archive": {console: standIn{answer: content(206, "Content-Range", "bytes 0-3/104857601", "text")}, want: []string{"104857601 bytes"}},
		"not an archive":       {console: standIn{answer: content(200, "X-Other", "", "text")}, want: []string{"archive cannot be used"}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Setenv("INTRUSIVE_CONSOLE_API_KEY", consoleKeyValue)
			parent := t.TempDir()
			s := newStandIn(t, good)
			s.sha256, s.answer = one.console.sha256, one.console.answer
			stdout, err := pull(s, append([]string{"--collection", "support-agent", "--output", filepath.Join(parent, "environment")}, one.arguments...)...)
			if err == nil || stdout != "" {
				t.Fatalf("printed %q, error %v", stdout, err)
			}
			for _, want := range one.want {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("%q does not say %q", err, want)
				}
			}
			if strings.Contains(err.Error(), consoleKeyValue) {
				t.Errorf("the error holds the key: %v", err)
			}
			if left, _ := os.ReadDir(parent); len(left) != 0 {
				t.Errorf("left %v behind", left)
			}
		})
	}
	if len(elsewhere.requests) != 0 {
		t.Errorf("followed a redirect: %q", elsewhere.requests)
	}
}

func TestPullStopsWhenInterrupted(t *testing.T) {
	s := newStandIn(t, archiveOf(t, blueprintFolder(t)))
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s.onContent = cancel
	client, err := console.New(s.URL, consoleKeyValue, "test", s.Client().Transport)
	if err != nil {
		t.Fatal(err)
	}
	parent := t.TempDir()
	if _, err := client.Pull(ctx, "support-agent", 0, filepath.Join(parent, "environment")); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if left, _ := os.ReadDir(parent); len(left) != 0 {
		t.Errorf("left %v behind", left)
	}
}

func TestPullNeverReplacesAnything(t *testing.T) {
	t.Setenv("INTRUSIVE_CONSOLE_API_KEY", consoleKeyValue)
	s := newStandIn(t, archiveOf(t, blueprintFolder(t)))
	parent := t.TempDir()
	full, single, current := filepath.Join(parent, "full"), filepath.Join(parent, "single"), filepath.Join(parent, "current")
	for _, folder := range []string{full, current} {
		if err := os.Mkdir(folder, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, path := range []string{single, filepath.Join(full, "mine")} {
		if err := os.WriteFile(path, []byte("mine"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for output, want := range map[string]string{full: `not empty: it holds "mine"`, single: "is not a folder", filepath.Join(parent, "none", "environment"): "create a folder beside"} {
		if _, err := pull(s, "--collection", "support-agent", "--output", output); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v", output, err)
		}
	}
	t.Chdir(current)
	if _, err := pull(s, "--collection", "support-agent", "--output", "."); err == nil || !strings.Contains(err.Error(), "current folder") {
		t.Error(err)
	}
	if len(s.requests) != 0 {
		t.Errorf("asked the console first: %q", s.requests)
	}
	// The output is filled while the archive is on its way.
	late := filepath.Join(parent, "late")
	s.onContent = func() {
		_ = os.Mkdir(late, 0o755)
		_ = os.WriteFile(filepath.Join(late, "mine"), []byte("mine"), 0o644)
	}
	if _, err := pull(s, "--collection", "support-agent", "--output", late); err == nil {
		t.Error("replaced a folder that was filled in the meantime")
	}
	if got, err := os.ReadFile(filepath.Join(late, "mine")); string(got) != "mine" {
		t.Error(string(got), err)
	}
	if left, _ := os.ReadDir(parent); len(left) != 4 {
		t.Errorf("left %v", left)
	}
}

func TestPullOptions(t *testing.T) {
	s := newStandIn(t)
	complete := []string{"--collection", "support-agent", "--output", filepath.Join(t.TempDir(), "environment")}
	for name, one := range map[string]struct {
		arguments []string
		want      string
	}{
		"no collection":        {[]string{"--output", "x"}, "usage: interceptor pull"},
		"no output":            {[]string{"--collection", "x"}, "usage: interceptor pull"},
		"more arguments":       {append(slices.Clone(complete), "more"), "usage: interceptor pull"},
		"version 0":            {append(slices.Clone(complete), "--version", "0"), "must be a number from 1"},
		"version latest":       {append(slices.Clone(complete), "--version", "latest"), "must be a number from 1"},
		"no key":               {complete, "INTRUSIVE_CONSOLE_API_KEY"},
		"key for its name":     {append(slices.Clone(complete), "--console-api-key-env", consoleKeyValue), "the variable that --console-api-key-env names"},
		"key as an option":     {append(slices.Clone(complete), "--console-api-key="+consoleKeyValue), "not defined"},
		"id without a config":  {append(slices.Clone(complete), "--console-credential-id", "console"), "used together"},
		"config without an id": {append(slices.Clone(complete), "--credential-config", "x"), "used together"},
		"two keys":             {append(slices.Clone(complete), "--console-credential-id", "console", "--credential-config", "x", "--console-api-key-env", "HOME"), "used together"},
	} {
		t.Setenv("INTRUSIVE_CONSOLE_API_KEY", "")
		if _, err := pull(s, one.arguments...); err == nil || !strings.Contains(err.Error(), one.want) || strings.Contains(err.Error(), consoleKeyValue) {
			t.Errorf("%s: %v", name, err)
		}
	}
	for _, value := range []string{"sk-for-a-model", consoleKeyValue + "\n"} {
		t.Setenv("INTRUSIVE_CONSOLE_API_KEY", value)
		if _, err := pull(s, complete...); err == nil || !strings.Contains(err.Error(), "start with isk_") || strings.Contains(err.Error(), strings.TrimSpace(value)) {
			t.Errorf("%q: %v", value, err)
		}
	}
	t.Setenv("INTRUSIVE_CONSOLE_API_KEY", consoleKeyValue)
	for _, address := range []string{"http://console.example", "https://console.example/", "https://console.example/path", "https://user:pass@console.example", "https://console.example?x", "https://", "https://:443", "console.example"} {
		if _, err := pull(s, append(slices.Clone(complete), "--console-url", address)...); err == nil || !strings.Contains(err.Error(), "https address without a path") {
			t.Errorf("%s: %v", address, err)
		}
	}
	if len(s.requests) != 0 {
		t.Errorf("asked the console: %q", s.requests)
	}
}

type storedKey struct{}

func (storedKey) Read(context.Context, credentials.SecretStoreProfile, credentials.Locator) ([]byte, string, error) {
	return []byte(consoleKeyValue), "7", nil
}

func TestPullKeepsTheKeyToItself(t *testing.T) {
	data, parent := t.TempDir(), t.TempDir()
	t.Setenv("INTERCEPTOR_DATA_DIR", data)
	t.Setenv("INTRUSIVE_CONSOLE_API_KEY", "")
	config := filepath.Join(t.TempDir(), "credentials.yaml")
	if err := os.WriteFile(config, []byte(`profiles:
  - {api_version: interceptor.dev/secret-store-profile/v1alpha1, kind: SecretStoreProfile, id: store, backend_kind: aws-secrets-manager, region: us-east-2, allowed_locator_prefixes: ["aws://us-east-2/"]}
credentials:
  - {api_version: interceptor.dev/host-credential-ref/v1alpha1, kind: HostCredentialRef, credential_id: console-key, store_profile_id: store, locator: {backend_kind: aws-secrets-manager, region: us-east-2, secret_id: console}, value: {format: utf8}}
`), 0o600); err != nil {
		t.Fatal(err)
	}
	stored := func(ctx context.Context, config, id string) (string, error) {
		return resolveStoredCredentialWithFactories(ctx, config, id, map[string]credentials.BackendFactory{"aws-secrets-manager": func(context.Context, credentials.SecretStoreProfile) (credentials.Backend, error) {
			return storedKey{}, nil
		}})
	}
	s := newStandIn(t, archiveOf(t, blueprintFolder(t)))
	t.Setenv("OTHER_KEY", consoleKeyValue)
	for name, arguments := range map[string][]string{"stored": {"--console-credential-id", "console-key", "--credential-config", config}, "variable": {"--console-api-key-env", "OTHER_KEY"}} {
		var stdout bytes.Buffer
		output := filepath.Join(parent, name)
		err := pullCommand(append([]string{"--console-url", s.URL, "--collection", "support-agent", "--output", output}, arguments...), &stdout, stored, s.Client().Transport)
		if err != nil {
			t.Fatal(name, err)
		}
		writableAgain(t, filepath.Join(output, "assets", "home"))
		if strings.Contains(stdout.String(), consoleKeyValue) {
			t.Error("the output holds the key")
		}
	}
	files := 0
	for _, folder := range []string{data, parent} {
		if err := filepath.WalkDir(folder, func(path string, entry fs.DirEntry, err error) error {
			if err != nil || !entry.Type().IsRegular() {
				return err
			}
			raw, err := os.ReadFile(path)
			if files++; bytes.Contains(raw, []byte(consoleKeyValue)) {
				t.Errorf("%s holds the key", path)
			}
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := os.Stat(filepath.Join(data, "audit", "credential-resolutions.jsonl")); err != nil || files < 10 {
		t.Errorf("looked at %d files, audit record: %v", files, err)
	}
	for _, request := range s.requests {
		if strings.Contains(request, consoleKeyValue) {
			t.Errorf("the key is in an address: %s", request)
		}
	}
}
