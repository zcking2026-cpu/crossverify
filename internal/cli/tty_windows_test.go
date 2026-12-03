//go:build windows

package cli

import (
	"errors"
	"os"
	"testing"
)

func TestPhase3WindowsConsoleModeDisableAndRestoreEcho(t *testing.T) {
	// 1. Nil file fails safe.
	restore, disabled := disableConsoleEchoWith(nil, func(uintptr, *uint32) error {
		t.Fatalf("getMode must not be called for nil file")
		return nil
	}, func(uintptr, uint32) error {
		t.Fatalf("setMode must not be called for nil file")
		return nil
	})
	if disabled {
		t.Fatalf("nil file must not report disabled=true")
	}
	restore()

	// 2. GetConsoleMode error fails safe without calling SetConsoleMode.
	f := os.Stdin
	restore, disabled = disableConsoleEchoWith(f, func(uintptr, *uint32) error {
		return errors.New("invalid handle")
	}, func(uintptr, uint32) error {
		t.Fatalf("setMode must not be called when getMode fails")
		return nil
	})
	if disabled {
		t.Fatalf("getMode failure must return disabled=false")
	}
	restore()

	// 3. Clears ENABLE_ECHO_INPUT (0x0004), preserves other bits, and restores original mode idempotently.
	const origMode uint32 = 0x0007 // ENABLE_PROCESSED_INPUT | ENABLE_LINE_INPUT | ENABLE_ECHO_INPUT
	var curMode uint32 = origMode
	var setCalls []uint32

	restore, disabled = disableConsoleEchoWith(f, func(handle uintptr, mode *uint32) error {
		if handle != f.Fd() {
			t.Fatalf("unexpected handle %v, want %v", handle, f.Fd())
		}
		*mode = curMode
		return nil
	}, func(handle uintptr, mode uint32) error {
		if handle != f.Fd() {
			t.Fatalf("unexpected handle %v, want %v", handle, f.Fd())
		}
		curMode = mode
		setCalls = append(setCalls, mode)
		return nil
	})
	if !disabled {
		t.Fatalf("expected disabled=true")
	}
	if wantMode := origMode &^ enableEchoInput; curMode != wantMode || curMode != 0x0003 {
		t.Fatalf("expected ENABLE_ECHO_INPUT cleared (0x0003), got 0x%04x", curMode)
	}

	restore()
	if curMode != origMode {
		t.Fatalf("restore() did not restore original mode 0x%04x, got 0x%04x", origMode, curMode)
	}
	// Second restore() must be idempotent no-op.
	restore()
	if len(setCalls) != 2 || setCalls[0] != 0x0003 || setCalls[1] != origMode {
		t.Fatalf("unexpected SetConsoleMode call sequence: %v", setCalls)
	}

	// 4. Non-console handles (os.DevNull, pipe, regular file) return disabled=false safely on live Windows.
	devNull, err := os.Open(os.DevNull)
	if err == nil {
		defer devNull.Close()
		r, d := disableTerminalEcho(devNull)
		if d {
			t.Fatalf("os.DevNull must return disabled=false")
		}
		r()
	}
	if pr, pw, err := os.Pipe(); err == nil {
		defer pr.Close()
		defer pw.Close()
		r, d := disableTerminalEcho(pr)
		if d {
			t.Fatalf("pipe must return disabled=false")
		}
		r()
	}
}
