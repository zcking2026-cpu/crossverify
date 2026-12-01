//go:build windows

package sandbox

import (
	"os/exec"
	"strconv"
	"syscall"
	"unsafe"
)

var (
	modKernel32              = syscall.NewLazyDLL("kernel32.dll")
	procCreateJobObjectW     = modKernel32.NewProc("CreateJobObjectW")
	procSetInfoJobObject     = modKernel32.NewProc("SetInformationJobObject")
	procAssignProcessToJob   = modKernel32.NewProc("AssignProcessToJobObject")
	procTerminateJobObject   = modKernel32.NewProc("TerminateJobObject")
	procOpenProcess          = modKernel32.NewProc("OpenProcess")
)

const (
	jobObjectExtendedLimitInformation = 9
	jobObjectLimitKillOnJobClose      = 0x00002000
	processSetQuota                   = 0x0100
	processTerminate                  = 0x0001
)

type ioCounters struct {
	ReadOperationCount  uint64
	WriteOperationCount uint64
	OtherOperationCount uint64
	ReadTransferCount   uint64
	WriteTransferCount  uint64
	OtherTransferCount  uint64
}

type jobObjectBasicLimitInfo struct {
	PerProcessUserTimeLimit int64
	PerJobUserTimeLimit     int64
	LimitFlags              uint32
	MinimumWorkingSetSize   uintptr
	MaximumWorkingSetSize   uintptr
	ActiveProcessLimit      uint32
	Affinity                uintptr
	PriorityClass           uint32
	SchedulingClass         uint32
}

type jobObjectExtendedLimitInfo struct {
	BasicLimitInformation jobObjectBasicLimitInfo
	IoInfo                ioCounters
	ProcessMemoryLimit    uintptr
	JobMemoryLimit        uintptr
	PeakProcessMemoryUsed uintptr
	PeakJobMemoryUsed     uintptr
}

func startProcessIsolated(cmd *exec.Cmd) (func(kill bool), error) {
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	pid := cmd.Process.Pid

	var jobHandle syscall.Handle
	r1, _, _ := procCreateJobObjectW.Call(0, 0)
	if r1 != 0 {
		jobHandle = syscall.Handle(r1)
		var info jobObjectExtendedLimitInfo
		info.BasicLimitInformation.LimitFlags = jobObjectLimitKillOnJobClose
		_, _, _ = procSetInfoJobObject.Call(
			uintptr(jobHandle),
			uintptr(jobObjectExtendedLimitInformation),
			uintptr(unsafe.Pointer(&info)),
			unsafe.Sizeof(info),
		)
		ph, _, _ := procOpenProcess.Call(uintptr(processSetQuota|processTerminate), 0, uintptr(pid))
		if ph != 0 {
			_, _, _ = procAssignProcessToJob.Call(uintptr(jobHandle), ph)
			_ = syscall.CloseHandle(syscall.Handle(ph))
		}
	}

	return func(kill bool) {
		if kill {
			if jobHandle != 0 {
				_, _, _ = procTerminateJobObject.Call(uintptr(jobHandle), 1)
			}
			_ = exec.Command("taskkill", "/T", "/F", "/PID", strconv.Itoa(pid)).Run()
		}
		if jobHandle != 0 {
			_ = syscall.CloseHandle(jobHandle)
		}
	}, nil
}
