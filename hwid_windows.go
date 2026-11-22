//go:build windows

package licers

import (
	"os/exec"
	"syscall"
)

// hideWindow keeps a console window from flashing up in GUI apps.
func hideWindow(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000} // CREATE_NO_WINDOW
}
