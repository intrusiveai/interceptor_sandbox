package environment

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

// A link's own mode depends on the system and, on macOS, on the umask. It must not
// make the same files another environment.
func TestALinksOwnModeIsNotPartOfItsEnvironment(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "file"), []byte("text"), 0o640); err != nil {
		t.Fatal(err)
	}
	for name, umask := range map[string]int{"open": 0, "closed": 0o077} {
		old := syscall.Umask(umask)
		err := os.Symlink("file", filepath.Join(root, name))
		syscall.Umask(old)
		if err != nil {
			t.Fatal(err)
		}
	}
	named, err := collectAssets(root, []string{"open", "closed", "file"})
	if err != nil {
		t.Fatal(err)
	}
	all, err := Inventory(root)
	if err != nil {
		t.Fatal(err)
	}
	if len(all) != 3 || !assetsEqual(all, named) {
		t.Errorf("the folder holds %+v, and its named assets are %+v", all, named)
	}
	for _, asset := range all {
		if want := map[string]uint32{"file": 0o640, "open": 0o777, "closed": 0o777}[asset.Path]; asset.Mode != want {
			t.Errorf("%s has mode %04o, not %04o", asset.Path, asset.Mode, want)
		}
	}
}
