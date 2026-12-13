// maskscan 是外部内存扫描工具：读取目标进程的可读内存，统计标记出现次数并
// 打印命中地址，用于验证 Sleep Mask 是否真的让扫描器在睡眠期间读不到映像内容。
//
// 用法：maskscan.exe <pid> <marker> [durationSeconds] [phaseFile] [imageBase] [imageSize]
//   - phaseFile: 目标进程写出的阶段文件（AWAKE / SLEEPING）
//   - imageBase/imageSize: 目标映像范围（十六进制，可省略），用于判断命中地址
//     是否落在映像里
package main

import (
	"fmt"
	"os"
	"strconv"
	"syscall"
	"time"
	"unsafe"
)

const (
	processQueryInformation = 0x0400
	processVMRead           = 0x0010
	memCommit               = 0x1000
	pageNoAccess            = 0x01
	pageGuard               = 0x100
)

type memoryBasicInformation struct {
	BaseAddress       uintptr
	AllocationBase    uintptr
	AllocationProtect uint32
	_                 uint32
	RegionSize        uintptr
	State             uint32
	Protect           uint32
	Type              uint32
	_                 uint32
}

var (
	kernel32              = syscall.NewLazyDLL("kernel32.dll")
	procOpenProcess       = kernel32.NewProc("OpenProcess")
	procVirtualQueryEx    = kernel32.NewProc("VirtualQueryEx")
	procReadProcessMemory = kernel32.NewProc("ReadProcessMemory")
	procCloseHandle       = kernel32.NewProc("CloseHandle")
)

// scanOnce 扫描一次目标进程全部可读的已提交内存，返回 (命中次数, 命中地址)。
func scanOnce(h syscall.Handle, needle []byte) (int, []uintptr) {
	var hits int
	var hitAddrs []uintptr
	var addr uintptr
	var mbi memoryBasicInformation
	size := unsafe.Sizeof(mbi)
	for {
		r, _, _ := procVirtualQueryEx.Call(uintptr(h), addr, uintptr(unsafe.Pointer(&mbi)), size)
		if r == 0 {
			break
		}
		regionEnd := mbi.BaseAddress + mbi.RegionSize
		if mbi.State == memCommit && mbi.RegionSize > 0 && mbi.RegionSize <= 64<<20 &&
			mbi.Protect&pageNoAccess == 0 && mbi.Protect&pageGuard == 0 {
			buf := make([]byte, mbi.RegionSize)
			var read uintptr
			ok, _, _ := procReadProcessMemory.Call(uintptr(h), mbi.BaseAddress,
				uintptr(unsafe.Pointer(&buf[0])), mbi.RegionSize, uintptr(unsafe.Pointer(&read)))
			if ok != 0 && read > 0 {
				buf = buf[:read]
				n, addrs := countNeedle(buf, needle, mbi.BaseAddress)
				hits += n
				hitAddrs = append(hitAddrs, addrs...)
			}
		}
		if regionEnd <= addr {
			break
		}
		addr = regionEnd
	}
	return hits, hitAddrs
}

func countNeedle(hay, needle []byte, base uintptr) (int, []uintptr) {
	if len(needle) == 0 || len(hay) < len(needle) {
		return 0, nil
	}
	var n int
	var addrs []uintptr
	first := needle[0]
	for i := 0; i+len(needle) <= len(hay); i++ {
		if hay[i] != first {
			continue
		}
		match := true
		for j := 1; j < len(needle); j++ {
			if hay[i+j] != needle[j] {
				match = false
				break
			}
		}
		if match {
			n++
			addrs = append(addrs, base+uintptr(i))
			i += len(needle) - 1
		}
	}
	return n, addrs
}

func readPhase(path string) string {
	if path == "" {
		return ""
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return string(raw)
}

func inRange(addr, lo, hi uintptr) bool { return hi > lo && addr >= lo && addr < hi }

func main() {
	if len(os.Args) < 3 {
		fmt.Fprintln(os.Stderr, "用法：maskscan <pid> <marker> [durationSeconds] [phaseFile] [imageBaseHex] [imageSizeHex]")
		os.Exit(2)
	}
	pid, _ := strconv.Atoi(os.Args[1])
	needle := []byte(os.Args[2])
	secs := 6
	if len(os.Args) > 3 {
		if v, err := strconv.Atoi(os.Args[3]); err == nil {
			secs = v
		}
	}
	phaseFile := ""
	if len(os.Args) > 4 {
		phaseFile = os.Args[4]
	}
	var imgBase, imgSize uintptr
	if len(os.Args) > 6 {
		if v, err := strconv.ParseUint(os.Args[5], 0, 64); err == nil {
			imgBase = uintptr(v)
		}
		if v, err := strconv.ParseUint(os.Args[6], 0, 64); err == nil {
			imgSize = uintptr(v)
		}
	}
	h, _, lastErr := procOpenProcess.Call(processQueryInformation|processVMRead, 0, uintptr(pid))
	if h == 0 {
		fmt.Fprintf(os.Stderr, "打开进程 %d 失败：%v\n", pid, lastErr)
		os.Exit(1)
	}
	defer procCloseHandle.Call(h)

	type sample struct {
		phase   string
		hits    int
		inImage int
		addrs   []uintptr
	}
	var samples []sample
	deadline := time.Now().Add(time.Duration(secs) * time.Second)
	for time.Now().Before(deadline) {
		phase := readPhase(phaseFile)
		hits, addrs := scanOnce(syscall.Handle(h), needle)
		inImg := 0
		for _, a := range addrs {
			if inRange(a, imgBase, imgBase+imgSize) {
				inImg++
			}
		}
		samples = append(samples, sample{phase, hits, inImg, addrs})
		time.Sleep(120 * time.Millisecond)
	}
	awakeHit, awakeImg, awakeN := 0, 0, 0
	sleepHit, sleepImg, sleepN := 0, 0, 0
	for _, s := range samples {
		fmt.Printf("phase=%-8s hits=%d inImage=%d addrs=%v\n", s.phase, s.hits, s.inImage, s.addrs)
		switch s.phase {
		case "SLEEPING":
			sleepN++
			if s.hits > 0 {
				sleepHit++
			}
			if s.inImage > 0 {
				sleepImg++
			}
		case "AWAKE", "":
			awakeN++
			if s.hits > 0 {
				awakeHit++
			}
			if s.inImage > 0 {
				awakeImg++
			}
		}
	}
	fmt.Printf("汇总：AWAKE 采样=%d 命中=%d 映像内命中=%d；SLEEPING 采样=%d 命中=%d 映像内命中=%d\n",
		awakeN, awakeHit, awakeImg, sleepN, sleepHit, sleepImg)
	if sleepN > 0 && sleepImg == 0 && awakeImg > 0 {
		fmt.Println("结论：Sleep Mask 生效（睡眠期间映像内扫描不到标记）")
	} else {
		fmt.Println("结论：未观察到预期差异")
	}
}
