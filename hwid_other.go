//go:build !windows

package licers

import "os/exec"

func hideWindow(*exec.Cmd) {}
