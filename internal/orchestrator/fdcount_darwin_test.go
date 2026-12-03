//go:build darwin

package orchestrator

import "os"

func currentProcessFDCount() (int, error) {
	entries, err := os.ReadDir("/dev/fd")
	if err != nil {
		return 0, err
	}
	return len(entries), nil
}
