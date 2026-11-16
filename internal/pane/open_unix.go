//go:build !windows

package pane

import (
	"errors"
	"os"
	"os/exec"
	"runtime"
	"strings"
)

func open(id string) error {
	self, err := os.Executable()
	if err != nil {
		return err
	}
	if os.Getenv("TMUX") != "" {
		return exec.Command("tmux", "split-window", "-h", "-l", "45%", self, "pane", id).Run()
	}
	if runtime.GOOS == "darwin" {
		line := shellQuote(self) + " pane " + id + "; exit"
		script := `tell application "Terminal" to do script "` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(line) + `"` + "\n" + `tell application "Terminal" to activate`
		return exec.Command("osascript", "-e", script).Run()
	}
	for _, t := range [][]string{
		{"x-terminal-emulator", "-e"}, {"gnome-terminal", "--"}, {"konsole", "-e"}, {"xterm", "-e"},
	} {
		if _, err := exec.LookPath(t[0]); err == nil {
			return exec.Command(t[0], append(t[1:], self, "pane", id)...).Start()
		}
	}
	return errors.New("nenhum terminal encontrado (use tmux)")
}

func shellQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }
