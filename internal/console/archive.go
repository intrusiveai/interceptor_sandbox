package console

import (
	"archive/tar"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/klauspost/compress/zstd"

	"github.com/intrusive-ai/interceptor-sandbox/internal/digest"
	"github.com/intrusive-ai/interceptor-sandbox/internal/environment"
)

// The console's own limits on what it stores.
const (
	archiveLimit  = 100 << 20 // compressed
	unpackedLimit = 1 << 30
	entryLimit    = 20_000
	windowLimit   = 32 << 20
)

// receiptFile is Operator's record of how it made the blueprint. It is kept, but
// is not part of the environment or of its fingerprint.
const receiptFile = "receipt.json"

// Pull fetches a collection's environment blueprint, the latest or the version
// given, into output, which must be new or an empty folder. Everything is
// checked in a private folder beside it first, so a failure leaves nothing behind.
func (c *Client) Pull(ctx context.Context, collection string, version int, output string) (blueprint Blueprint, err error) {
	if output, err = filepath.Abs(output); err != nil {
		return blueprint, err
	}
	if err = vacant(output); err != nil {
		return blueprint, err
	}
	folder, err := os.MkdirTemp(filepath.Dir(output), ".interceptor-pull-")
	if err != nil {
		return blueprint, fmt.Errorf("create a folder beside %s: %w", output, err)
	}
	defer func() { err = errors.Join(err, removeAll(folder)) }()
	if blueprint, err = c.find(ctx, collection, version); err != nil {
		return blueprint, err
	}
	archive, err := c.download(ctx, blueprint)
	if err != nil {
		return blueprint, err
	}
	if err = unpack(ctx, archive, folder, unpackedLimit, entryLimit); err != nil {
		return blueprint, fmt.Errorf("the blueprint's archive cannot be used: %w", err)
	}
	got, err := fingerprint(folder)
	if err != nil {
		return blueprint, fmt.Errorf("check the blueprint: %w", err)
	}
	if got != blueprint.SHA256 {
		return blueprint, fmt.Errorf("the blueprint is not the one the console describes: its fingerprint is %s, not %s", got, blueprint.SHA256)
	}
	if err = ctx.Err(); err != nil {
		return blueprint, err
	}
	// Unlike os.Rename, this replaces an empty folder, and it never replaces
	// one that has been filled in the meantime.
	if err = syscall.Rename(folder, output); err != nil {
		return blueprint, fmt.Errorf("move the blueprint to %s: %w", output, err)
	}
	return blueprint, nil
}

// vacant checks that nothing would be replaced at output.
func vacant(output string) error {
	info, err := os.Lstat(output)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return fmt.Errorf("the output %s exists and is not a folder", output)
	}
	entries, err := os.ReadDir(output)
	if err != nil {
		return err
	}
	if len(entries) != 0 {
		return fmt.Errorf("the output %s is not empty: it holds %q", output, entries[0].Name())
	}
	if current, err := os.Stat("."); err == nil && os.SameFile(info, current) {
		// The folder is replaced, which would leave the caller in the old one.
		return errors.New("the output is the current folder; name a new one, or run the command from another folder")
	}
	return nil
}

// metered ends a stream that holds more than its limit.
type metered struct {
	from  io.Reader
	limit int64
	read  int64
}

func (m *metered) Read(p []byte) (int, error) {
	n, err := m.from.Read(p)
	if m.read += int64(n); m.read > m.limit {
		return 0, tooLarge(m.limit)
	}
	return n, err
}

func tooLarge(limit int64) error {
	return fmt.Errorf("it unpacks to more than %d bytes", limit)
}

// unpack writes a tar compressed with zstd into an empty folder, with the modes
// it gives. Nothing is written outside the folder, and no link leads out of it.
func unpack(ctx context.Context, archive []byte, folder string, maxBytes int64, maxEntries int) error {
	decoder, err := zstd.NewReader(bytes.NewReader(archive), zstd.WithDecoderConcurrency(1), zstd.WithDecoderMaxWindow(windowLimit))
	if err != nil {
		return err
	}
	defer decoder.Close()
	root, err := os.OpenRoot(folder)
	if err != nil {
		return err
	}
	defer root.Close()

	kinds := map[string]byte{".": tar.TypeDir}
	var folders, links []*tar.Header
	var size int64
	reader := tar.NewReader(&metered{from: decoder, limit: maxBytes})
	for {
		header, err := reader.Next()
		if err == io.EOF {
			break
		}
		if err == nil {
			err = ctx.Err()
		}
		if err != nil {
			return err
		}
		name := path.Clean(header.Name)
		if header.Typeflag == tar.TypeXGlobalHeader || name == "." && header.Typeflag == tar.TypeDir {
			continue
		}
		if !filepath.IsLocal(header.Name) {
			return fmt.Errorf("%q is not a path inside its folder", header.Name)
		}
		if _, twice := kinds[name]; twice {
			return fmt.Errorf("it holds %q twice", name)
		}
		// This also keeps anything from being written through a link. The mode of
		// every folder is part of environment_digest, so none is made up here.
		if kinds[path.Dir(name)] != tar.TypeDir {
			return fmt.Errorf("it holds %q without the folder that it is in, whose permissions are part of the environment; push the blueprint again with Operator", name)
		}
		if len(kinds) > maxEntries {
			return fmt.Errorf("it holds more than %d files", maxEntries)
		}
		// A sparse file is larger than what the archive holds of it.
		if size += header.Size; size > maxBytes || size < 0 {
			return tooLarge(maxBytes)
		}
		if header.Mode&0o7000 != 0 {
			return fmt.Errorf("%q has special permissions (%04o)", name, header.Mode&0o7777)
		}
		header.Name, kinds[name] = name, header.Typeflag
		switch header.Typeflag {
		case tar.TypeDir:
			folders = append(folders, header)
			err = root.Mkdir(name, 0o700)
		case tar.TypeSymlink:
			links = append(links, header)
		case tar.TypeReg:
			err = writeFile(root, header, reader)
		default:
			err = fmt.Errorf("%q is neither a file, a folder nor a link", name)
		}
		if err != nil {
			return err
		}
	}
	for _, link := range links {
		if path.IsAbs(link.Linkname) || !filepath.IsLocal(path.Join(path.Dir(link.Name), link.Linkname)) {
			return fmt.Errorf("the link %q leads out of its folder, to %q", link.Name, link.Linkname)
		}
		if err := root.Symlink(link.Linkname, link.Name); err != nil {
			return err
		}
	}
	// Following each link shows where it really leads, also through other links.
	for _, link := range links {
		if _, err := root.Stat(link.Name); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("the link %q to %q cannot be followed: %w", link.Name, link.Linkname, err)
		}
	}
	// A folder may not let its owner write, so it gets its mode when it is full.
	for _, folder := range folders {
		if err := root.Chmod(folder.Name, fs.FileMode(folder.Mode).Perm()); err != nil {
			return err
		}
	}
	return nil
}

func writeFile(root *os.Root, header *tar.Header, from io.Reader) error {
	file, err := root.OpenFile(header.Name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	_, err = io.Copy(file, from)
	if err == nil {
		err = file.Chmod(fs.FileMode(header.Mode).Perm()) // whatever the umask
	}
	return errors.Join(err, file.Close())
}

// fingerprint is the console's digest of a blueprint, taken from what is on
// disk: of a line with the mode, digest and path of each file and link.
func fingerprint(folder string) (string, error) {
	assets, err := environment.Inventory(folder)
	if err != nil {
		return "", err
	}
	var lines strings.Builder
	for _, asset := range assets {
		mode := fmt.Sprintf("%04o", asset.Mode)
		if asset.Type == "symlink" {
			mode = "link"
		}
		if asset.Type == "directory" || asset.Path == receiptFile {
			continue
		}
		sum, err := digest.Hex(asset.Digest)
		if err != nil {
			return "", err
		}
		fmt.Fprintf(&lines, "%s %s %s\n", mode, sum, asset.Path)
	}
	return digest.Bytes([]byte(lines.String())), nil
}

// removeAll also removes folders that their owner may not write to.
func removeAll(folder string) error {
	err := filepath.WalkDir(folder, func(name string, entry fs.DirEntry, err error) error {
		if err == nil && entry.IsDir() {
			err = os.Chmod(name, 0o700)
		}
		return err
	})
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	return errors.Join(err, os.RemoveAll(folder))
}
