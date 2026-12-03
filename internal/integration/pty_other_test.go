//go:build !windows && !darwin && !linux

package integration

import "testing"

func runInRealTerminal(
	t *testing.T,
	exe string,
	args []string,
	dir string,
	env []string,
	steps []terminalStep,
) (int, string, error) {
	t.Helper()
	t.Skipf("real interactive terminal harness is only supported on windows/darwin/linux")
	return 0, "", nil
}
