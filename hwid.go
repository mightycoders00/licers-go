package licers

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"
)

var (
	hwidOnce   sync.Once
	hwidCached string
)

// HWID is this machine's device id: SHA-256 of "licers:" + the OS machine id
// (Windows MachineGuid, Linux /etc/machine-id, macOS IOPlatformUUID), as 64
// lowercase hex characters. Every Licers SDK computes the same value on the
// same machine. Where no machine id can be read, a random id is stored once in
// the user's data folder.
func HWID() string {
	hwidOnce.Do(func() {
		source, ok := osMachineID()
		if !ok {
			source = storedID()
		}
		sum := sha256.Sum256([]byte("licers:" + source))
		hwidCached = hex.EncodeToString(sum[:])
	})
	return hwidCached
}

// deviceID is the device id a call sends: the app's own (cut to the 256 characters
// the server takes, the same for every call and offline file) or this machine's.
func deviceID(own string) string {
	if own == "" {
		return HWID()
	}
	return truncateRunes(own, 256)
}

// DetectOS returns "windows", "macos", "linux" or "": the names offline OS locks use.
func DetectOS() string {
	switch runtime.GOOS {
	case "darwin":
		return "macos"
	case "windows":
		return "windows"
	case "linux": // Android is not Linux for an OS lock (as in the Kotlin SDK and the API)
		return "linux"
	}
	return ""
}

// run starts a system tool by its full path (never whatever is first on PATH)
// and gives it 5 seconds: a hung tool must not hang the app's start.
func run(name string, args ...string) (string, bool) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	hideWindow(cmd)
	out, err := cmd.Output()
	if err != nil && len(out) == 0 {
		return "", false
	}
	return string(out), true
}

func osMachineID() (string, bool) {
	switch runtime.GOOS {
	case "windows":
		out, ok := run(filepath.Join(systemRoot(), "System32", "reg.exe"), "query", `HKLM\SOFTWARE\Microsoft\Cryptography`, "/v", "MachineGuid", "/reg:64")
		if !ok {
			return "", false
		}
		for _, line := range strings.Split(out, "\n") {
			if strings.Contains(line, "MachineGuid") {
				f := strings.Fields(line)
				if len(f) > 0 && len(f[len(f)-1]) == 36 {
					return f[len(f)-1], true
				}
				return "", false
			}
		}
		return "", false
	case "darwin":
		out, ok := run("/usr/sbin/ioreg", "-rd1", "-c", "IOPlatformExpertDevice")
		if !ok {
			return "", false
		}
		for _, line := range strings.Split(out, "\n") {
			if strings.Contains(line, `"IOPlatformUUID"`) {
				kv := strings.SplitN(line, "=", 3)
				if len(kv) < 2 {
					return "", false
				}
				v := strings.Trim(strings.TrimSpace(kv[1]), `"`)
				return v, v != ""
			}
		}
		return "", false
	}
	for _, f := range []string{"/etc/machine-id", "/var/lib/dbus/machine-id"} {
		if b, err := os.ReadFile(f); err == nil {
			if s := strings.TrimSpace(string(b)); s != "" {
				return s, true
			}
		}
	}
	return "", false
}

func dataDir() string {
	if d := os.Getenv("LICERS_HWID_DIR"); d != "" {
		return d
	}
	homeVar := "HOME"
	if runtime.GOOS == "windows" {
		homeVar = "USERPROFILE"
	}
	home := os.Getenv(homeVar)
	switch runtime.GOOS {
	case "windows":
		base := os.Getenv("LOCALAPPDATA")
		if base == "" {
			base = home
		}
		return filepath.Join(base, "licers")
	case "darwin":
		return filepath.Join(home, "Library", "Application Support", "licers")
	}
	base := os.Getenv("XDG_DATA_HOME")
	if base == "" {
		base = filepath.Join(home, ".local", "share")
	}
	return filepath.Join(base, "licers")
}

// storedID is created exactly once even when several processes start
// together: O_EXCL lets the first writer win and everyone else adopts its id.
func storedID() string {
	dir := dataDir()
	file := filepath.Join(dir, "device_id")
	read := func() (string, bool) {
		b, err := os.ReadFile(file)
		if err != nil {
			return "", false
		}
		s := strings.TrimSpace(string(b))
		return s, s != ""
	}
	if id, ok := read(); ok {
		return id
	}
	buf := make([]byte, 16)
	_, _ = rand.Read(buf)
	fresh := hex.EncodeToString(buf)
	_ = os.MkdirAll(dir, 0o700)
	// Readable by this user only: not a secret, but a stable machine identifier.
	f, err := os.OpenFile(file, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		// Another process made the file a moment ago and may still be writing it.
		for i := 0; ; i++ {
			if id, ok := read(); ok {
				return id
			}
			if !os.IsExist(err) || i >= 20 {
				return fresh
			}
			time.Sleep(50 * time.Millisecond)
		}
	}
	_, _ = f.WriteString(fresh)
	_ = f.Close()
	return fresh
}

func systemRoot() string {
	if r := os.Getenv("SystemRoot"); r != "" && filepath.IsAbs(r) {
		return r
	}
	return `C:\Windows`
}
