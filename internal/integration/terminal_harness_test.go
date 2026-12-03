package integration

import (
	"bufio"
	"fmt"
	"os"
	"strings"
	"testing"
)

type terminalStep struct {
	WaitFor string
	Input   string
}

// stripANSIVT removes ANSI/VT escape sequences (CSI, OSC, DCS/PM/APC/SOS, and 2/3-byte ESC
// sequences) from raw PTY/ConPTY output, normalizes CRLF to LF, and stops before any trailing
// incomplete escape sequence so streaming prefix checks never see partial control bytes.
func stripANSIVT(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	n := len(s)
	for i := 0; i < n; {
		ch := s[i]
		if ch == '\x1b' {
			if i+1 >= n {
				break
			}
			next := s[i+1]
			switch {
			case next == '[':
				// CSI: ESC [ params intermediate final
				j := i + 2
				for j < n && s[j] >= 0x30 && s[j] <= 0x3F {
					j++
				}
				paramEnd := j
				for j < n && s[j] >= 0x20 && s[j] <= 0x2F {
					j++
				}
				if j >= n {
					// Incomplete CSI sequence at end of stream.
					return b.String()
				}
				final := s[j]
				if final >= 0x40 && final <= 0x7E {
					if final == 'C' {
						// ConPTY sometimes optimizes horizontal spaces as CSI [N] C.
						count := 1
						if paramEnd > i+2 {
							parsed := 0
							valid := true
							for k := i + 2; k < paramEnd; k++ {
								if s[k] < '0' || s[k] > '9' {
									valid = false
									break
								}
								parsed = parsed*10 + int(s[k]-'0')
							}
							if valid && parsed > 0 {
								count = parsed
							}
						}
						if count > 16 {
							count = 16
						}
						for k := 0; k < count; k++ {
							b.WriteByte(' ')
						}
					}
					i = j + 1
					continue
				}
				i = j + 1
				continue
			case next == ']':
				// OSC: ESC ] ... (BEL | ST)
				j := i + 2
				terminated := false
				for j < n {
					if s[j] == '\x07' {
						j++
						terminated = true
						break
					}
					if s[j] == '\x1b' {
						if j+1 >= n {
							return b.String()
						}
						if s[j+1] == '\\' {
							j += 2
							terminated = true
							break
						}
					}
					j++
				}
				if !terminated {
					return b.String()
				}
				i = j
				continue
			case next == 'P' || next == 'X' || next == '^' || next == '_':
				// DCS / SOS / PM / APC: terminated by ST (ESC \) or BEL.
				j := i + 2
				terminated := false
				for j < n {
					if s[j] == '\x07' {
						j++
						terminated = true
						break
					}
					if s[j] == '\x1b' {
						if j+1 >= n {
							return b.String()
						}
						if s[j+1] == '\\' {
							j += 2
							terminated = true
							break
						}
					}
					j++
				}
				if !terminated {
					return b.String()
				}
				i = j
				continue
			case next >= 0x20 && next <= 0x2F:
				j := i + 2
				for j < n && s[j] >= 0x20 && s[j] <= 0x2F {
					j++
				}
				if j >= n {
					return b.String()
				}
				i = j + 1
				continue
			default:
				i += 2
				continue
			}
		}
		switch ch {
		case '\r':
			// Normalize CRLF -> LF and drop standalone CR.
			i++
		case '\x00', '\x07':
			i++
		default:
			b.WriteByte(ch)
			i++
		}
	}
	return b.String()
}

func TestStripANSIVT(t *testing.T) {
	raw := "\x1b]0;C:\\bin\\crossverify.exe\x07\x1b[?25l\x1b[2J\x1b[H" +
		"CrossVerify\x1b[1CHuman Sign-Off\r\n" +
		"Type \"APPROVE\" to sign off: \x1b[?25h"
	want := "CrossVerify Human Sign-Off\nType \"APPROVE\" to sign off: "
	if got := stripANSIVT(raw); got != want {
		t.Fatalf("stripANSIVT() = %q, want %q", got, want)
	}
	if got := stripANSIVT("hello\x1b[12"); got != "hello" {
		t.Fatalf("stripANSIVT(partial CSI) = %q, want %q", got, "hello")
	}
	if got := stripANSIVT("hello\x1b]0;title"); got != "hello" {
		t.Fatalf("stripANSIVT(partial OSC) = %q, want %q", got, "hello")
	}
}

func TestHelperTerminalHarnessEcho(t *testing.T) {
	if os.Getenv("CROSSVERIFY_TEST_HELPER_TTY_HARNESS") != "1" {
		return
	}
	br := bufio.NewReader(os.Stdin)
	fmt.Print("First prompt: ")
	line1, err := br.ReadString('\n')
	if err != nil {
		fmt.Fprintf(os.Stderr, "read1 err: %v\n", err)
		os.Exit(2)
	}
	fmt.Print("Second prompt: ")
	line2, err := br.ReadString('\n')
	if err != nil {
		fmt.Fprintf(os.Stderr, "read2 err: %v\n", err)
		os.Exit(3)
	}
	l1 := strings.TrimRight(line1, "\r\n")
	l2 := strings.TrimRight(line2, "\r\n")
	fmt.Printf("GOT:%s:%s\n", l1, l2)
	if l1 != "alpha" || l2 != "beta" {
		os.Exit(4)
	}
	os.Exit(0)
}

func TestRealTerminalHarnessTwoPrompts(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	env := append(os.Environ(), "CROSSVERIFY_TEST_HELPER_TTY_HARNESS=1")
	code, out, err := runInRealTerminal(t, exe, []string{"-test.run=^TestHelperTerminalHarnessEcho$"}, "", env, []terminalStep{
		{WaitFor: "First prompt: ", Input: "alpha"},
		{WaitFor: "Second prompt: ", Input: "beta"},
	})
	if err != nil {
		t.Fatalf("runInRealTerminal failed: %v\noutput=%q", err, out)
	}
	if code != 0 || !strings.Contains(out, "GOT:alpha:beta") {
		t.Fatalf("unexpected result: code=%d out=%q", code, out)
	}
}
