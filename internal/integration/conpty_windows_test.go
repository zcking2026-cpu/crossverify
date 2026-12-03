//go:build windows

package integration

import (
	"errors"
	"fmt"
	"os"
	"runtime"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
	"unicode/utf16"
	"unsafe"
)

const (
	procThreadAttributePseudoconsole = 0x00020016
	extendedStartupinfoPresent       = 0x00080000
	createUnicodeEnvironment         = 0x00000400

	winErrInsufficientBuffer syscall.Errno = 122
	winErrBrokenPipe         syscall.Errno = 109
	winErrHandleEOF          syscall.Errno = 38
)

var (
	conptyKernel32                        = syscall.NewLazyDLL("kernel32.dll")
	procCreatePipe                        = conptyKernel32.NewProc("CreatePipe")
	procCreatePseudoConsole               = conptyKernel32.NewProc("CreatePseudoConsole")
	procClosePseudoConsole                = conptyKernel32.NewProc("ClosePseudoConsole")
	procInitializeProcThreadAttributeList = conptyKernel32.NewProc("InitializeProcThreadAttributeList")
	procUpdateProcThreadAttribute         = conptyKernel32.NewProc("UpdateProcThreadAttribute")
	procDeleteProcThreadAttributeList     = conptyKernel32.NewProc("DeleteProcThreadAttributeList")
	procCreateProcessW                    = conptyKernel32.NewProc("CreateProcessW")
	procWaitForSingleObject               = conptyKernel32.NewProc("WaitForSingleObject")
	procGetExitCodeProcess                = conptyKernel32.NewProc("GetExitCodeProcess")
	procTerminateProcess                  = conptyKernel32.NewProc("TerminateProcess")
)

type startupInfoEx struct {
	StartupInfo   syscall.StartupInfo
	AttributeList uintptr
}

func winCreatePipe() (syscall.Handle, syscall.Handle, error) {
	if err := procCreatePipe.Find(); err != nil {
		return syscall.InvalidHandle, syscall.InvalidHandle, err
	}
	var r, w syscall.Handle
	r1, _, callErr := procCreatePipe.Call(
		uintptr(unsafe.Pointer(&r)),
		uintptr(unsafe.Pointer(&w)),
		0,
		0,
	)
	if r1 == 0 {
		return syscall.InvalidHandle, syscall.InvalidHandle, fmt.Errorf("CreatePipe: %w", callErr)
	}
	return r, w, nil
}

func buildWindowsEnvBlock(env []string) ([]uint16, error) {
	if env == nil {
		env = os.Environ()
	}
	dedup := make(map[string]string, len(env))
	order := make([]string, 0, len(env))
	for _, kv := range env {
		if strings.IndexByte(kv, 0) != -1 {
			return nil, fmt.Errorf("environment entry contains NUL byte")
		}
		eq := strings.IndexByte(kv, '=')
		if eq <= 0 {
			continue
		}
		upperKey := strings.ToUpper(kv[:eq])
		if _, exists := dedup[upperKey]; !exists {
			order = append(order, upperKey)
		}
		dedup[upperKey] = kv
	}
	slices.Sort(order)
	if len(order) == 0 {
		return []uint16{0, 0}, nil
	}
	var block []uint16
	for _, k := range order {
		block = append(block, utf16.Encode([]rune(dedup[k]))...)
		block = append(block, 0)
	}
	block = append(block, 0)
	return block, nil
}

func writeAllHandle(h syscall.Handle, data []byte) error {
	for len(data) > 0 {
		n, err := syscall.Write(h, data)
		if err != nil {
			return err
		}
		if n == 0 {
			return fmt.Errorf("short write (0 bytes) to ConPTY input pipe")
		}
		data = data[n:]
	}
	return nil
}

func closeHandleIfValid(h *syscall.Handle) {
	if h != nil && *h != 0 && *h != syscall.InvalidHandle {
		_ = syscall.CloseHandle(*h)
		*h = syscall.InvalidHandle
	}
}

func runInRealTerminal(
	t *testing.T,
	exe string,
	args []string,
	dir string,
	env []string,
	steps []terminalStep,
) (int, string, error) {
	t.Helper()
	for _, p := range []*syscall.LazyProc{
		procCreatePipe,
		procCreatePseudoConsole,
		procClosePseudoConsole,
		procInitializeProcThreadAttributeList,
		procUpdateProcThreadAttribute,
		procDeleteProcThreadAttributeList,
		procCreateProcessW,
		procWaitForSingleObject,
		procGetExitCodeProcess,
		procTerminateProcess,
	} {
		if err := p.Find(); err != nil {
			return 0, "", fmt.Errorf("Win32 ConPTY proc %s unavailable: %w", p.Name, err)
		}
	}

	inRead, inWrite, err := winCreatePipe()
	if err != nil {
		return 0, "", err
	}
	defer closeHandleIfValid(&inRead)
	defer closeHandleIfValid(&inWrite)

	outRead, outWrite, err := winCreatePipe()
	if err != nil {
		return 0, "", err
	}
	defer closeHandleIfValid(&outRead)
	defer closeHandleIfValid(&outWrite)

	const cols, rows uint16 = 240, 40
	packedCoord := uintptr(uint32(cols) | (uint32(rows) << 16))
	var hPC uintptr
	r1, _, _ := procCreatePseudoConsole.Call(
		packedCoord,
		uintptr(inRead),
		uintptr(outWrite),
		0,
		uintptr(unsafe.Pointer(&hPC)),
	)
	if r1 != 0 || hPC == 0 {
		return 0, "", fmt.Errorf("CreatePseudoConsole failed: HRESULT=0x%08x", uint32(r1))
	}
	var closePCOnce sync.Once
	closePC := func() {
		closePCOnce.Do(func() {
			_, _, _ = procClosePseudoConsole.Call(hPC)
		})
	}
	defer closePC()

	var attrSize uintptr
	_, _, callErr := procInitializeProcThreadAttributeList.Call(0, 1, 0, uintptr(unsafe.Pointer(&attrSize)))
	if !errors.Is(callErr, winErrInsufficientBuffer) || attrSize == 0 {
		return 0, "", fmt.Errorf("InitializeProcThreadAttributeList(size): %w", callErr)
	}
	wordSize := unsafe.Sizeof(uintptr(0))
	attrBuf := make([]uintptr, (attrSize+wordSize-1)/wordSize)
	attrListPtr := uintptr(unsafe.Pointer(&attrBuf[0]))
	r1, _, callErr = procInitializeProcThreadAttributeList.Call(attrListPtr, 1, 0, uintptr(unsafe.Pointer(&attrSize)))
	if r1 == 0 {
		return 0, "", fmt.Errorf("InitializeProcThreadAttributeList: %w", callErr)
	}
	defer func() {
		_, _, _ = procDeleteProcThreadAttributeList.Call(attrListPtr)
		runtime.KeepAlive(attrBuf)
	}()

	r1, _, callErr = procUpdateProcThreadAttribute.Call(
		attrListPtr,
		0,
		procThreadAttributePseudoconsole,
		hPC,
		unsafe.Sizeof(hPC),
		0,
		0,
	)
	if r1 == 0 {
		return 0, "", fmt.Errorf("UpdateProcThreadAttribute: %w", callErr)
	}

	var siEx startupInfoEx
	siEx.StartupInfo.Cb = uint32(unsafe.Sizeof(siEx))
	siEx.StartupInfo.Flags = syscall.STARTF_USESTDHANDLES
	siEx.AttributeList = attrListPtr

	cmdParts := make([]string, 0, 1+len(args))
	cmdParts = append(cmdParts, syscall.EscapeArg(exe))
	for _, a := range args {
		cmdParts = append(cmdParts, syscall.EscapeArg(a))
	}
	cmdLinePtr, err := syscall.UTF16PtrFromString(strings.Join(cmdParts, " "))
	if err != nil {
		return 0, "", fmt.Errorf("encode command line: %w", err)
	}
	appNamePtr, err := syscall.UTF16PtrFromString(exe)
	if err != nil {
		return 0, "", fmt.Errorf("encode executable path: %w", err)
	}
	var dirPtr uintptr
	var dirUTF16 *uint16
	if dir != "" {
		dirUTF16, err = syscall.UTF16PtrFromString(dir)
		if err != nil {
			return 0, "", fmt.Errorf("encode working dir: %w", err)
		}
		dirPtr = uintptr(unsafe.Pointer(dirUTF16))
	}
	envBlock, err := buildWindowsEnvBlock(env)
	if err != nil {
		return 0, "", err
	}

	var pi syscall.ProcessInformation
	r1, _, callErr = procCreateProcessW.Call(
		uintptr(unsafe.Pointer(appNamePtr)),
		uintptr(unsafe.Pointer(cmdLinePtr)),
		0,
		0,
		0,
		extendedStartupinfoPresent|createUnicodeEnvironment,
		uintptr(unsafe.Pointer(&envBlock[0])),
		dirPtr,
		uintptr(unsafe.Pointer(&siEx)),
		uintptr(unsafe.Pointer(&pi)),
	)
	runtime.KeepAlive(appNamePtr)
	runtime.KeepAlive(cmdLinePtr)
	runtime.KeepAlive(dirUTF16)
	runtime.KeepAlive(envBlock)
	runtime.KeepAlive(attrBuf)
	runtime.KeepAlive(siEx)
	if r1 == 0 {
		return 0, "", fmt.Errorf("CreateProcessW: %w", callErr)
	}
	defer closeHandleIfValid(&pi.Process)
	closeHandleIfValid(&pi.Thread)

	// Close parent copies of the ConPTY-owned pipe ends so EOF propagates cleanly.
	closeHandleIfValid(&inRead)
	closeHandleIfValid(&outWrite)

	var mu sync.Mutex
	var rawOut []byte
	var readErr error
	notifyCh := make(chan struct{}, 1)
	readDoneCh := make(chan struct{})

	go func() {
		defer close(readDoneCh)
		buf := make([]byte, 4096)
		for {
			n, rerr := syscall.Read(outRead, buf)
			if n > 0 {
				mu.Lock()
				rawOut = append(rawOut, buf[:n]...)
				mu.Unlock()
				select {
				case notifyCh <- struct{}{}:
				default:
				}
			}
			if rerr != nil {
				if !errors.Is(rerr, winErrBrokenPipe) && !errors.Is(rerr, winErrHandleEOF) {
					mu.Lock()
					readErr = rerr
					mu.Unlock()
				}
				return
			}
			if n == 0 {
				return
			}
		}
	}()

	type waitResult struct {
		exitCode uint32
		err      error
	}
	procDoneCh := make(chan waitResult, 1)
	go func() {
		wr, _, werr := procWaitForSingleObject.Call(uintptr(pi.Process), uintptr(syscall.INFINITE))
		if uint32(wr) != 0 {
			procDoneCh <- waitResult{err: fmt.Errorf("WaitForSingleObject returned 0x%x (%w)", wr, werr)}
			return
		}
		var code uint32
		gr, _, gerr := procGetExitCodeProcess.Call(uintptr(pi.Process), uintptr(unsafe.Pointer(&code)))
		if gr == 0 {
			procDoneCh <- waitResult{err: fmt.Errorf("GetExitCodeProcess: %w", gerr)}
			return
		}
		procDoneCh <- waitResult{exitCode: code}
	}()

	getStripped := func() string {
		mu.Lock()
		defer mu.Unlock()
		return stripANSIVT(string(rawOut))
	}
	waitReadEOF := func() {
		select {
		case <-readDoneCh:
		case <-time.After(5 * time.Second):
			closeHandleIfValid(&outRead)
			<-readDoneCh
		}
	}

	deadline := time.NewTimer(30 * time.Second)
	defer deadline.Stop()

	searchFrom := 0
	for _, step := range steps {
		for {
			stripped := getStripped()
			if step.WaitFor == "" {
				if err := writeAllHandle(inWrite, []byte(step.Input+"\r\n")); err != nil {
					closePC()
					waitReadEOF()
					return 0, getStripped(), fmt.Errorf("write ConPTY input: %w", err)
				}
				break
			}
			if searchFrom <= len(stripped) {
				if idx := strings.Index(stripped[searchFrom:], step.WaitFor); idx >= 0 {
					searchFrom += idx + len(step.WaitFor)
					if err := writeAllHandle(inWrite, []byte(step.Input+"\r\n")); err != nil {
						closePC()
						waitReadEOF()
						return 0, getStripped(), fmt.Errorf("write ConPTY input: %w", err)
					}
					break
				}
			}

			select {
			case <-notifyCh:
			case res := <-procDoneCh:
				closePC()
				waitReadEOF()
				finalOut := getStripped()
				if res.err != nil {
					return 0, finalOut, res.err
				}
				if searchFrom <= len(finalOut) && strings.Contains(finalOut[searchFrom:], step.WaitFor) {
					return int(res.exitCode), finalOut, fmt.Errorf("process exited (%d) before prompt %q could receive input", res.exitCode, step.WaitFor)
				}
				return int(res.exitCode), finalOut, fmt.Errorf("process exited (%d) before prompt %q appeared", res.exitCode, step.WaitFor)
			case <-deadline.C:
				_, _, _ = procTerminateProcess.Call(uintptr(pi.Process), 1)
				closePC()
				<-procDoneCh
				waitReadEOF()
				return 0, getStripped(), fmt.Errorf("timeout waiting for ConPTY prompt %q", step.WaitFor)
			}
		}
	}

	var res waitResult
	select {
	case res = <-procDoneCh:
	case <-deadline.C:
		_, _, _ = procTerminateProcess.Call(uintptr(pi.Process), 1)
		res = <-procDoneCh
		closePC()
		waitReadEOF()
		return 0, getStripped(), fmt.Errorf("timeout waiting for process exit under ConPTY")
	}

	// Close ConPTY BEFORE waiting for outRead EOF so conhost closes the output pipe cleanly.
	closePC()
	waitReadEOF()

	finalOut := getStripped()
	mu.Lock()
	rErr := readErr
	mu.Unlock()
	if res.err != nil {
		return 0, finalOut, res.err
	}
	if rErr != nil {
		return int(res.exitCode), finalOut, fmt.Errorf("ConPTY read error: %w", rErr)
	}
	return int(res.exitCode), finalOut, nil
}
