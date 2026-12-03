//go:build !windows && !linux && !darwin

package orchestrator

func currentProcessFDCount() (int, error) {
	return 0, errFDCountUnsupported
}
