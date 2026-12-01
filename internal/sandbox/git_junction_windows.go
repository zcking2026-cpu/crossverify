//go:build windows

package sandbox

import (
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"unicode/utf16"
)

const (
	fsctlSetReparsePoint    = 0x000900A4
	ioReparseTagMountPoint  = 0xA0000003
	fileFlagOpenReparsePt   = 0x00200000
	fileFlagBackupSemantics = 0x02000000
)

// linkShadowDir creates a read-only NTFS directory junction from dst -> src using native Win32
// DeviceIoControl (no Administrator privileges required, no cmd.exe shell invocation, full UTF-16
// path support across drives). Removal MUST use os.Remove(dst) before os.RemoveAll(parent).
func linkShadowDir(src, dst string) error {
	absSrc, err := filepath.Abs(src)
	if err != nil {
		return err
	}
	absSrc = filepath.Clean(absSrc)
	if err := os.Mkdir(dst, 0o700); err != nil {
		return err
	}
	dstPtr, err := syscall.UTF16PtrFromString(dst)
	if err != nil {
		_ = os.Remove(dst)
		return err
	}
	h, err := syscall.CreateFile(
		dstPtr,
		syscall.GENERIC_WRITE,
		syscall.FILE_SHARE_READ|syscall.FILE_SHARE_WRITE|syscall.FILE_SHARE_DELETE,
		nil,
		syscall.OPEN_EXISTING,
		fileFlagBackupSemantics|fileFlagOpenReparsePt,
		0,
	)
	if err != nil {
		_ = os.Remove(dst)
		return err
	}
	subName := utf16.Encode([]rune(`\??\` + absSrc))
	printName := utf16.Encode([]rune(absSrc))
	subBytes := len(subName) * 2
	printBytes := len(printName) * 2
	// PathBuffer contains: SubstituteName + NUL + PrintName + NUL
	pathBufLen := subBytes + 2 + printBytes + 2
	reparseDataLen := 8 + pathBufLen // 4 uint16 fields + PathBuffer
	totalLen := 8 + reparseDataLen   // ReparseTag (4) + ReparseDataLength (2) + Reserved (2) + data

	buf := make([]byte, totalLen)
	binary.LittleEndian.PutUint32(buf[0:4], ioReparseTagMountPoint)
	binary.LittleEndian.PutUint16(buf[4:6], uint16(reparseDataLen))
	binary.LittleEndian.PutUint16(buf[6:8], 0)
	binary.LittleEndian.PutUint16(buf[8:10], 0)                      // SubstituteNameOffset
	binary.LittleEndian.PutUint16(buf[10:12], uint16(subBytes))      // SubstituteNameLength
	binary.LittleEndian.PutUint16(buf[12:14], uint16(subBytes+2))    // PrintNameOffset
	binary.LittleEndian.PutUint16(buf[14:16], uint16(printBytes))    // PrintNameLength

	off := 16
	for _, u := range subName {
		binary.LittleEndian.PutUint16(buf[off:off+2], u)
		off += 2
	}
	off += 2 // NUL terminator
	for _, u := range printName {
		binary.LittleEndian.PutUint16(buf[off:off+2], u)
		off += 2
	}

	var returned uint32
	ioctlErr := syscall.DeviceIoControl(h, fsctlSetReparsePoint, &buf[0], uint32(len(buf)), nil, 0, &returned, nil)
	_ = syscall.CloseHandle(h)
	if ioctlErr != nil {
		_ = os.Remove(dst)
		return fmt.Errorf("create junction %s -> %s: %w", dst, absSrc, ioctlErr)
	}
	return nil
}
