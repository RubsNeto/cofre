//go:build !windows

package setup

import (
	"os"
	"path/filepath"
	"strings"
)

// AddToPath cannot edit a shell profile safely; it reports whether dir is missing from PATH.
func AddToPath(dir string) (bool, error) {
	for _, p := range filepath.SplitList(os.Getenv("PATH")) {
		if strings.TrimRight(p, "/") == strings.TrimRight(dir, "/") {
			return false, nil
		}
	}
	return false, errPathMissing
}

type pathError string

func (e pathError) Error() string { return string(e) }

const errPathMissing = pathError("~/.local/bin não está no PATH; adicione ao seu ~/.bashrc ou ~/.zshrc: export PATH=\"$HOME/.local/bin:$PATH\"")
