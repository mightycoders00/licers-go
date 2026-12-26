package licers

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// Another copy made the device id file a moment ago and is still writing it: its id is taken.
func TestStoredIDWaitsForTheFirstCopy(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("LICERS_HWID_DIR", dir)
	f := filepath.Join(dir, "device_id")
	if err := os.WriteFile(f, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	go func() {
		time.Sleep(200 * time.Millisecond)
		_ = os.WriteFile(f, []byte("the-first-one"), 0o600)
	}()
	if id := storedID(); id != "the-first-one" {
		t.Fatalf("made a second id: %s", id)
	}
}
