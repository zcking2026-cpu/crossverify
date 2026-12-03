//go:build darwin || linux

package integration

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os/exec"
	"testing"
)

type unixPTYRequest struct {
	Exe   string         `json:"exe"`
	Args  []string       `json:"args"`
	Dir   string         `json:"dir"`
	Env   []string       `json:"env"`
	Steps []terminalStep `json:"steps"`
}

type unixPTYResponse struct {
	ExitCode  int    `json:"exit_code"`
	OutputB64 string `json:"output_b64"`
	Error     string `json:"error"`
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
	python3, err := exec.LookPath("python3")
	if err != nil {
		t.Skipf("python3 not available in PATH for PTY test: %v", err)
	}

	const pyScript = `
import base64, errno, fcntl, json, os, pty, select, subprocess, sys, termios, time

cfg = json.loads(sys.stdin.read())
exe = cfg["exe"]
args = cfg.get("args") or []
cwd = cfg.get("dir") or None
env_list = cfg.get("env")
steps = cfg.get("steps") or []

child_env = None
if env_list is not None:
    child_env = {}
    for kv in env_list:
        if "=" in kv:
            k, v = kv.split("=", 1)
            child_env[k] = v

master_fd, slave_fd = pty.openpty()
slave_closed = False
proc = None
out = bytearray()

def read_master_chunk():
    try:
        return os.read(master_fd, 4096)
    except OSError as e:
        if e.errno in (errno.EIO, errno.EBADF):
            return b""
        raise

def drain_master():
    # Critical for macOS/XNU ctty drain: read remaining buffered PTY output BEFORE proc.wait().
    drain_deadline = time.monotonic() + 2.0
    while time.monotonic() < drain_deadline:
        r, _, _ = select.select([master_fd], [], [], 0.05)
        if not r:
            break
        chunk = read_master_chunk()
        if not chunk:
            break
        out.extend(chunk)

def write_all(fd, data):
    view = memoryview(data)
    while len(view) > 0:
        n = os.write(fd, view)
        view = view[n:]

try:
    attrs = termios.tcgetattr(slave_fd)
    attrs[3] |= termios.ECHO | termios.ICANON
    termios.tcsetattr(slave_fd, termios.TCSANOW, attrs)

    def attach_ctty():
        fcntl.ioctl(0, termios.TIOCSCTTY, 0)

    proc = subprocess.Popen(
        [exe, *args],
        stdin=slave_fd,
        stdout=slave_fd,
        stderr=slave_fd,
        cwd=cwd,
        env=child_env,
        start_new_session=True,
        preexec_fn=attach_ctty,
        close_fds=True,
    )
    os.close(slave_fd)
    slave_closed = True

    deadline = time.monotonic() + 30.0
    search_from = 0
    err_msg = ""

    for step in steps:
        wait_for = step.get("WaitFor", "")
        inp = step.get("Input", "")
        wait_bytes = wait_for.encode("utf-8")
        matched = False
        while time.monotonic() < deadline:
            if wait_bytes == b"":
                write_all(master_fd, (inp + "\n").encode("utf-8"))
                matched = True
                break
            idx = bytes(out).find(wait_bytes, search_from)
            if idx != -1:
                search_from = idx + len(wait_bytes)
                write_all(master_fd, (inp + "\n").encode("utf-8"))
                matched = True
                break
            r, _, _ = select.select([master_fd], [], [], 0.05)
            if r:
                chunk = read_master_chunk()
                if chunk:
                    out.extend(chunk)
                    continue
                time.sleep(0.01)
            if proc.poll() is not None:
                drain_master()
                idx2 = bytes(out).find(wait_bytes, search_from)
                rc = proc.wait(timeout=5)
                if idx2 != -1:
                    err_msg = f"process exited ({rc}) before prompt {wait_for!r} could receive input"
                else:
                    err_msg = f"process exited ({rc}) before prompt {wait_for!r} appeared"
                print(json.dumps({
                    "exit_code": rc,
                    "output_b64": base64.b64encode(bytes(out)).decode("ascii"),
                    "error": err_msg,
                }))
                sys.exit(0)
        if not matched:
            proc.kill()
            drain_master()
            proc.wait(timeout=5)
            print(json.dumps({
                "exit_code": -1,
                "output_b64": base64.b64encode(bytes(out)).decode("ascii"),
                "error": f"timeout waiting for PTY prompt {wait_for!r}",
            }))
            sys.exit(0)

    while time.monotonic() < deadline:
        r, _, _ = select.select([master_fd], [], [], 0.05)
        if r:
            chunk = read_master_chunk()
            if chunk:
                out.extend(chunk)
                continue
            time.sleep(0.01)
        if proc.poll() is not None:
            drain_master()
            rc = proc.wait(timeout=5)
            print(json.dumps({
                "exit_code": rc,
                "output_b64": base64.b64encode(bytes(out)).decode("ascii"),
                "error": "",
            }))
            sys.exit(0)

    proc.kill()
    drain_master()
    proc.wait(timeout=5)
    print(json.dumps({
        "exit_code": -1,
        "output_b64": base64.b64encode(bytes(out)).decode("ascii"),
        "error": "timeout waiting for process exit under PTY",
    }))
finally:
    if not slave_closed:
        os.close(slave_fd)
    os.close(master_fd)
    if proc is not None and proc.poll() is None:
        proc.kill()
        proc.wait(timeout=5)
`

	reqBytes, err := json.Marshal(unixPTYRequest{
		Exe:   exe,
		Args:  args,
		Dir:   dir,
		Env:   env,
		Steps: steps,
	})
	if err != nil {
		return 0, "", fmt.Errorf("marshal PTY request: %w", err)
	}

	cmd := exec.Command(python3, "-c", pyScript)
	cmd.Stdin = bytes.NewReader(reqBytes)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return 0, "", fmt.Errorf("python3 PTY runner failed: %v\nstdout=%s\nstderr=%s", err, stdout.String(), stderr.String())
	}

	var resp unixPTYResponse
	if err := json.Unmarshal(stdout.Bytes(), &resp); err != nil {
		return 0, "", fmt.Errorf("decode PTY runner output %q: %w (stderr=%s)", stdout.String(), err, stderr.String())
	}
	rawOut, err := base64.StdEncoding.DecodeString(resp.OutputB64)
	if err != nil {
		return resp.ExitCode, "", fmt.Errorf("decode base64 PTY output: %w", err)
	}
	cleaned := stripANSIVT(string(rawOut))
	if resp.Error != "" {
		return resp.ExitCode, cleaned, fmt.Errorf("%s", resp.Error)
	}
	return resp.ExitCode, cleaned, nil
}
