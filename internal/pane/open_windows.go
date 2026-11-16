package pane

import (
	"os"
	"os/exec"
	"syscall"
)

const createNewConsole = 0x00000010

func open(id string) error {
	self, err := os.Executable()
	if err != nil {
		return err
	}
	if os.Getenv("WT_SESSION") != "" {
		// Only the opaque id and our own path reach wt's command line: wt splits on ';'.
		if err := exec.Command("wt.exe", "-w", "0", "split-pane", "-V", "--size", "0.45", "--title", "cofre", "--", self, "pane", id).Start(); err == nil {
			return nil
		}
	}
	// Any other console host: a new console window (Windows Terminal when it is the default).
	cmd := exec.Command(self, "pane", id)
	cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: createNewConsole}
	return cmd.Start()
}
