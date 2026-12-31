package pathutil

import (
	"os"
	"os/user"
	"path/filepath"
	"strings"
)

func Expand(dir *string) error {

	if dir == nil || *dir == "" || (*dir)[0] != '~' {
		return nil
	}

	// Handle simple expansion of current user where paths like "~" or "~/..."
	if len(*dir) == 1 || (*dir)[1] == os.PathSeparator {

		var home, err = os.UserHomeDir()

		if err != nil {
			return err
		}

		*dir = filepath.Join(home, (*dir)[1:])
	} else {
		// Handle a user lookup to expand formats like "~user" and "~user/..."
		var name, rest, _ = strings.Cut((*dir)[1:], string(os.PathSeparator))

		usr, err := user.Lookup(name)

		if err != nil {
			return err
		}

		*dir = filepath.Join(usr.HomeDir, rest)
	}

	return nil
}
