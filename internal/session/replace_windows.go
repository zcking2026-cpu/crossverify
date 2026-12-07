//go:build windows

package session

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"syscall"
	"time"
	"unsafe"
)

var (
	replaceKernel32                = syscall.NewLazyDLL("kernel32.dll")
	procMoveFileExW                = replaceKernel32.NewProc("MoveFileExW")
	procSetFileInformationByHandle = replaceKernel32.NewProc("SetFileInformationByHandle")
)

const (
	movefileReplaceExisting = 0x00000001
	movefileWriteThrough    = 0x00000008

	fileRenameInfoEx              = 22
	fileRenameFlagReplaceIfExists = 0x00000001
	fileRenameFlagPosixSemantics  = 0x00000002
	accessDelete                  = 0x00010000

	errInvalidFunction  syscall.Errno = 1
	errAccessDenied     syscall.Errno = 5
	errSharingViolation syscall.Errno = 32
	errNotSupported     syscall.Errno = 50
	errFileExists       syscall.Errno = 80
	errInvalidParameter syscall.Errno = 87
	errAlreadyExists    syscall.Errno = 183
)

type fileRenameInfoExHeader struct {
	Flags          uint32
	RootDirectory  syscall.Handle
	FileNameLength uint32
	FileName       [1]uint16
}

// replaceFilePosixWithRetry atomically replaces dst with src using Win32
// SetFileInformationByHandle(FileRenameInfoEx) with FILE_RENAME_FLAG_REPLACE_IF_EXISTS |
// FILE_RENAME_FLAG_POSIX_SEMANTICS. Unlike legacy MoveFileExW (which returns
// ERROR_ACCESS_DENIED whenever any reader holds an open handle to dst, even with
// FILE_SHARE_DELETE), POSIX rename semantics atomically unlink/supersede dst while
// concurrent FILE_SHARE_DELETE readers (readFileNoSymlink / readKnowledgeFileArtifactFree)
// finish reading the prior snapshot cleanly. External handles opened without
// FILE_SHARE_DELETE (e.g., os.Open) still return ERROR_SHARING_VIOLATION/ERROR_ACCESS_DENIED
// and retry across the bounded ~425ms window before failing cleanly.
//
// Returns (supported=false, nil) when the OS or underlying filesystem does not support
// FileRenameInfoEx POSIX semantics so callers can fall back cleanly to MoveFileExW.
func replaceFilePosixWithRetry(src, dst string) (supported bool, err error) {
	if procSetFileInformationByHandle.Find() != nil {
		return false, nil
	}
	absDst, err := filepath.Abs(dst)
	if err != nil {
		return false, fmt.Errorf("resolve destination path %s: %w", dst, err)
	}
	srcPtr, err := syscall.UTF16PtrFromString(src)
	if err != nil {
		return false, fmt.Errorf("encode source path %s: %w", src, err)
	}
	dstUTF16, err := syscall.UTF16FromString(absDst)
	if err != nil {
		return false, fmt.Errorf("encode target path %s: %w", absDst, err)
	}

	headerBytes := int(unsafe.Offsetof(fileRenameInfoExHeader{}.FileName))
	totalBytes := headerBytes + len(dstUTF16)*2
	buf := make([]uint64, (totalBytes+7)/8)
	hdr := (*fileRenameInfoExHeader)(unsafe.Pointer(&buf[0]))
	hdr.Flags = fileRenameFlagReplaceIfExists | fileRenameFlagPosixSemantics
	hdr.RootDirectory = 0
	hdr.FileNameLength = uint32((len(dstUTF16) - 1) * 2)
	dstSlice := unsafe.Slice((*uint16)(unsafe.Pointer(uintptr(unsafe.Pointer(&buf[0]))+uintptr(headerBytes))), len(dstUTF16))
	copy(dstSlice, dstUTF16)

	const maxAttempts = 20
	var lastErr error
	for attempt := 0; attempt < maxAttempts; attempt++ {
		h, openErr := syscall.CreateFile(
			srcPtr,
			accessDelete,
			fileShareReadWriteDelete,
			nil,
			syscall.OPEN_EXISTING,
			syscall.FILE_ATTRIBUTE_NORMAL|fileFlagOpenReparsePoint,
			0,
		)
		if openErr != nil {
			lastErr = openErr
			if !errors.Is(openErr, errSharingViolation) && !errors.Is(openErr, errAccessDenied) {
				return true, openErr
			}
		} else {
			r1, _, callErr := procSetFileInformationByHandle.Call(
				uintptr(h),
				uintptr(fileRenameInfoEx),
				uintptr(unsafe.Pointer(&buf[0])),
				uintptr(totalBytes),
			)
			runtime.KeepAlive(buf)
			_ = syscall.CloseHandle(h)
			if r1 != 0 {
				return true, nil
			}
			if errors.Is(callErr, errInvalidFunction) || errors.Is(callErr, errNotSupported) || errors.Is(callErr, errInvalidParameter) {
				return false, nil
			}
			lastErr = callErr
			if !errors.Is(callErr, errSharingViolation) && !errors.Is(callErr, errAccessDenied) {
				return true, callErr
			}
		}
		if attempt < maxAttempts-1 {
			delay := time.Duration(attempt+1) * 5 * time.Millisecond
			if delay > 25*time.Millisecond {
				delay = 25 * time.Millisecond
			}
			time.Sleep(delay)
		}
	}
	return true, lastErr
}

// moveFileExWithRetry wraps Win32 MoveFileExW with bounded backoff retries across
// ERROR_SHARING_VIOLATION (32) and ERROR_ACCESS_DENIED (5).
//
// Windows open-handle behavior:
//   - Internal readers (readFileNoSymlink in filelock_windows.go) open files with
//     FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE so concurrent replacement/unlink
//     does not immediately fail on share-mode exclusion; once unlinked/superseded, existing
//     reader handles drain cleanly.
//   - Even so, MoveFileExW(MOVEFILE_REPLACE_EXISTING) does NOT replace an indefinitely
//     conflicting open destination without closing/retrying: a handle opened without
//     FILE_SHARE_DELETE (e.g., os.Open or external AV/indexer scans) causes
//     ERROR_SHARING_VIOLATION, and a handle-draining delete-pending target causes
//     ERROR_ACCESS_DENIED.
//   - Retrying across up to 20 attempts (~425ms max sleep budget) lets transient handles close
//     cleanly; if held past the retry window, MoveFileExW returns the error and atomicReplaceFile
//     fails cleanly while leaving the previous destination file intact.
func moveFileExWithRetry(src, dst string, flags uintptr) error {
	srcPtr, err := syscall.UTF16PtrFromString(src)
	if err != nil {
		return fmt.Errorf("encode source path %s: %w", src, err)
	}
	dstPtr, err := syscall.UTF16PtrFromString(dst)
	if err != nil {
		return fmt.Errorf("encode target path %s: %w", dst, err)
	}
	const maxAttempts = 20
	var lastErr error
	for attempt := 0; attempt < maxAttempts; attempt++ {
		r1, _, callErr := procMoveFileExW.Call(
			uintptr(unsafe.Pointer(srcPtr)),
			uintptr(unsafe.Pointer(dstPtr)),
			flags,
		)
		if r1 != 0 {
			return nil
		}
		lastErr = callErr
		if !errors.Is(callErr, errSharingViolation) && !errors.Is(callErr, errAccessDenied) {
			break
		}
		if attempt < maxAttempts-1 {
			delay := time.Duration(attempt+1) * 5 * time.Millisecond
			if delay > 25*time.Millisecond {
				delay = 25 * time.Millisecond
			}
			time.Sleep(delay)
		}
	}
	return lastErr
}

func removeFileWithRetry(path string) error {
	const maxAttempts = 20
	var lastErr error
	for attempt := 0; attempt < maxAttempts; attempt++ {
		err := os.Remove(path)
		if err == nil || errors.Is(err, os.ErrNotExist) {
			return err
		}
		lastErr = err
		if !errors.Is(err, errSharingViolation) && !errors.Is(err, errAccessDenied) {
			break
		}
		if attempt < maxAttempts-1 {
			delay := time.Duration(attempt+1) * 5 * time.Millisecond
			if delay > 25*time.Millisecond {
				delay = 25 * time.Millisecond
			}
			time.Sleep(delay)
		}
	}
	return lastErr
}

func atomicReplaceFile(src, dst string) error {
	if supported, err := replaceFilePosixWithRetry(src, dst); supported {
		if err != nil {
			return fmt.Errorf("SetFileInformationByHandle(FileRenameInfoEx) %s -> %s: %w", src, dst, err)
		}
		return nil
	}
	if err := moveFileExWithRetry(src, dst, uintptr(movefileReplaceExisting|movefileWriteThrough)); err != nil {
		return fmt.Errorf("MoveFileExW %s -> %s: %w", src, dst, err)
	}
	return nil
}

func atomicCreateFileNoReplace(src, dst string) error {
	if err := moveFileExWithRetry(src, dst, uintptr(movefileWriteThrough)); err != nil {
		_ = os.Remove(src)
		if errors.Is(err, errAlreadyExists) || errors.Is(err, errFileExists) || errors.Is(err, os.ErrExist) {
			return fmt.Errorf("MoveFileExW %s -> %s: %w", src, dst, errors.Join(os.ErrExist, err))
		}
		return fmt.Errorf("MoveFileExW %s -> %s: %w", src, dst, err)
	}
	return nil
}
