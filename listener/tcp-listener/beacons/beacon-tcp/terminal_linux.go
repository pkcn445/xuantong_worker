//go:build linux

package main

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"sync"
	"syscall"
	"unsafe"
)

// Linux 侧的终端 shell：真实 PTY（/dev/ptmx + /dev/pts/N）。
//
// 与 Windows 的管道形态不同，真 PTY 自己会回显输入、处理行编辑与信号，
// 后门只搬运原始字节。窗口尺寸用 TIOCSWINSZ 调整（浏览器 resize 经终端
// 节点的 WS Ping 载荷下发）。
const (
	// Linux ioctl 编号（asm-generic；amd64/arm64 等常见架构一致）。
	ioctlTIOCSPTLCK = 0x40045431
	ioctlTIOCGPTN   = 0x80045430
	ioctlTIOCSWINSZ = 0x5414
	// 默认窗口尺寸：与常见 xterm 接近，前端连上后可按实际尺寸调整。
	terminalDefaultCols = 120
	terminalDefaultRows = 40
)

// winSize 是终端窗口尺寸（struct winsize，四个 uint16）。
type winSize struct {
	Rows   uint16
	Cols   uint16
	Xpixel uint16
	Ypixel uint16
}

// linuxTerminalShell 持有 PTY 主端与子进程。
type linuxTerminalShell struct {
	master *os.File
	cmd    *exec.Cmd
	mu     sync.Mutex
	closed bool
}

// newTerminalShell 申请 PTY 并拉起终端程序。
func newTerminalShell(execPath string) (terminalShell, error) {
	master, err := os.OpenFile("/dev/ptmx", os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		return nil, fmt.Errorf("打开 /dev/ptmx 失败：%w", err)
	}
	// 解锁从端（TIOCSPTLCK=0），否则 /dev/pts/N 打不开。
	var unlock int32
	if err := terminalIoctl(master.Fd(), ioctlTIOCSPTLCK, uintptr(unsafe.Pointer(&unlock))); err != nil {
		_ = master.Close()
		return nil, fmt.Errorf("解锁 PTY 失败：%w", err)
	}
	var ptyNr uint32
	if err := terminalIoctl(master.Fd(), ioctlTIOCGPTN, uintptr(unsafe.Pointer(&ptyNr))); err != nil {
		_ = master.Close()
		return nil, fmt.Errorf("获取 PTY 编号失败：%w", err)
	}
	slavePath := fmt.Sprintf("/dev/pts/%d", ptyNr)
	slave, err := os.OpenFile(slavePath, os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		_ = master.Close()
		return nil, fmt.Errorf("打开 PTY 从端失败：%w", err)
	}
	setTerminalWinsize(master, terminalDefaultCols, terminalDefaultRows)

	cmd := exec.Command(execPath)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = slave, slave, slave
	// Setsid + Setctty：让子进程成为会话首进程、并把 PTY 从端作为控制终端，
	// 这样 Ctrl+C 等信号与 job control 才按终端语义工作。
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true, Ctty: 0}
	if err := cmd.Start(); err != nil {
		_ = slave.Close()
		_ = master.Close()
		return nil, fmt.Errorf("启动终端程序失败：%w", err)
	}
	// 父进程只用主端；从端交给子进程后立刻关闭，否则子进程退出时主端读不到 EOF。
	_ = slave.Close()
	return &linuxTerminalShell{master: master, cmd: cmd}, nil
}

// WriteInput 把操作员输入原样写给 PTY（回显与行编辑由终端驱动负责）。
func (s *linuxTerminalShell) WriteInput(plain string) error {
	s.mu.Lock()
	closed := s.closed
	s.mu.Unlock()
	if closed {
		return errors.New("终端已关闭")
	}
	_, err := s.master.Write([]byte(plain))
	return err
}

// Output 读一段 PTY 输出（原始字节，任意二进制都保留）。
func (s *linuxTerminalShell) Output() ([]byte, error) {
	buf := make([]byte, 4096)
	n, err := s.master.Read(buf)
	if n == 0 {
		if err == nil {
			return nil, nil
		}
		return nil, err
	}
	return buf[:n], nil
}

// EchoInput 表示由 PTY 自己回显输入，宿主不要重复回显。
func (s *linuxTerminalShell) EchoInput() bool { return false }

// SupportsResize 表示支持窗口尺寸调整。
func (s *linuxTerminalShell) SupportsResize() bool { return true }

// Resize 调整 PTY 窗口尺寸。
func (s *linuxTerminalShell) Resize(cols, rows int) bool {
	s.mu.Lock()
	closed := s.closed
	s.mu.Unlock()
	if closed || cols <= 0 || rows <= 0 {
		return false
	}
	setTerminalWinsize(s.master, cols, rows)
	return true
}

// Close 关闭 PTY 主端（子进程收到 SIGHUP）并结束进程。
func (s *linuxTerminalShell) Close() {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	s.closed = true
	s.mu.Unlock()
	// 先关主端：阻塞中的 Read 立即返回，shell 收到终端挂断信号。
	_ = s.master.Close()
	if s.cmd.Process != nil {
		// 子进程是会话首进程，按进程组收尸更干净；失败再退回单进程 kill。
		_ = syscall.Kill(-s.cmd.Process.Pid, syscall.SIGHUP)
		_ = s.cmd.Process.Kill()
	}
	go func() { _ = s.cmd.Wait() }()
}

// terminalIoctl 是 ioctl 的裸封装。
func terminalIoctl(fd uintptr, req uintptr, arg uintptr) error {
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, fd, req, arg)
	if errno != 0 {
		return errno
	}
	return nil
}

// setTerminalWinsize 设置 PTY 窗口尺寸。
func setTerminalWinsize(f *os.File, cols, rows int) {
	if f == nil {
		return
	}
	ws := winSize{Rows: uint16(rows), Cols: uint16(cols)}
	_ = terminalIoctl(f.Fd(), ioctlTIOCSWINSZ, uintptr(unsafe.Pointer(&ws)))
}
