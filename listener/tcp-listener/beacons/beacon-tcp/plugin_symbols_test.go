//go:build windows && amd64

package main

import (
	"strings"
	"testing"
)

// TestSystemDLLsCoversCommonDeps 守住「裸符号搜索面」这条回归线。
//
// 曾经的实现只在 msvcrt.dll 与 kernel32.dll 里找不带前缀的符号，导致
// `__imp_MessageBoxW`（user32）、`__imp_WinHttpOpen`（winhttp）这类
// 「链接期丢了模块信息」的导入全部解析失败——插件加载阶段报「未解析符号」，
// 看起来像后门能力缺失，实际是搜索面太窄。这张表是修复的核心，缩表必须是
// 有意为之的决定，不能悄悄退化回去。
func TestSystemDLLsCoversCommonDeps(t *testing.T) {
	// 每个 DLL 都必须能被下面的「常见依赖」至少命中一次；缺任何一个都说明
	// 表被削过。
	required := []string{
		"kernel32.dll", // lstrlenW / GetProcessHeap / HeapAlloc
		"user32.dll",   // MessageBoxW / toWideChar 之外的窗口 API
		"advapi32.dll", // 令牌 / 注册表 / 服务
		"winhttp.dll",  // WinHttp* 家族
		"wininet.dll",  // Internet* 家族
		"crypt32.dll",  // Cert* 家族
		"netapi32.dll", // NetShareEnum / NetApiBufferFree
		"ws2_32.dll",   // socket / WSA*
		"msvcrt.dll",   // CRT 下划线形式
		"ucrtbase.dll", // 现代 CRT
		"ntdll.dll",    // Rtl* / __C_specific_handler
	}
	have := map[string]bool{}
	for _, d := range systemDLLs {
		have[d] = true
	}
	for _, want := range required {
		if !have[want] {
			t.Errorf("systemDLLs 缺少 %s：裸符号解析会退化", want)
		}
	}
	if len(systemDLLs) < len(required) {
		t.Fatalf("systemDLLs 只有 %d 项，少于必须覆盖的 %d 项", len(systemDLLs), len(required))
	}
}

// TestCRTAliasesSymmetry 校验别名表是双向的。
//
// msvcrt.dll 导出下划线形式（`_snprintf`），而 MinGW/Clang 生成的 COFF 常写
// 现代名（`snprintf`）。任一侧缺失都会让一类编译产物解析失败，所以每条别名
// 都必须在两个方向上都可查。
func TestCRTAliasesSymmetry(t *testing.T) {
	pairs := [][2]string{
		{"snprintf", "_snprintf"},
		{"stricmp", "_stricmp"},
		{"strnicmp", "_strnicmp"},
		{"strdup", "_strdup"},
	}
	for _, p := range pairs {
		a, b := p[0], p[1]
		if got := aliasesFor(a); !contains(got, b) {
			t.Errorf("aliasesFor(%q) = %v，应含 %q", a, got, b)
		}
		if got := aliasesFor(b); !contains(got, a) {
			t.Errorf("aliasesFor(%q) = %v，应含 %q", b, got, a)
		}
	}
	// time 是单向的：msvcrt 只有 _time64，没有 time。
	if got := aliasesFor("time"); !contains(got, "_time64") {
		t.Errorf("aliasesFor(\"time\") = %v，应含 _time64", got)
	}
	// 无别名的符号必须原样返回，否则扫描会用一个错名字去查。
	if got := aliasesFor("MessageBoxW"); len(got) != 1 || got[0] != "MessageBoxW" {
		t.Errorf("aliasesFor(\"MessageBoxW\") = %v，应原样返回自身", got)
	}
}

// TestIsChkstk 校验栈探测函数的识别（各编译器写法都要覆盖）。
func TestIsChkstk(t *testing.T) {
	yes := []string{"__chkstk", "_chkstk", "__chkstk_ms", "___chkstk_ms"}
	for _, n := range yes {
		if !isChkstk(n) {
			t.Errorf("isChkstk(%q) = false，应为 true", n)
		}
	}
	for _, n := range []string{"chkstk", "__C_specific_handler", "MessageBoxW"} {
		if isChkstk(n) {
			t.Errorf("isChkstk(%q) = true，应为 false", n)
		}
	}
}

// TestIsLoaderAPIName 校验加载器自有命名空间的识别。
//
// 这类名字在系统 DLL 里根本不存在；未命中只可能是后门版本旧，必须报
// 「需重新编译部署」，而不是让 Resolve 一路扫完 30 个 DLL 最后报
// 「系统 DLL 中不存在」——后者会把操作员引向错误的排查方向。
func TestIsLoaderAPIName(t *testing.T) {
	for _, n := range []string{"BeaconPrintf", "BeaconDataParse", "toWideChar"} {
		if !isLoaderAPIName(n) {
			t.Errorf("isLoaderAPIName(%q) = false，应为 true", n)
		}
	}
	for _, n := range []string{"MessageBoxW", "strlen", "KERNEL32$CreateFileA"} {
		if isLoaderAPIName(n) {
			t.Errorf("isLoaderAPIName(%q) = true，应为 false", n)
		}
	}
}

// TestDLLNameForPrefixes 校验 DLL 前缀映射（BOF 里 `PREFIX$fn` 的解析）。
//
// 前缀一律大小写不敏感：BOF 源码里既有 `KERNEL32$…` 也有 `kernel32$…`。
func TestDLLNameForPrefixes(t *testing.T) {
	cases := map[string]string{
		"KERNEL32": "kernel32.dll",
		"kernel32": "kernel32.dll",
		"USER32":   "user32.dll",
		"WINHTTP":  "winhttp.dll",
		"CRYPT32":  "crypt32.dll",
		"NETAPI32": "netapi32.dll",
		"MSVCRT":   "msvcrt.dll",
	}
	for prefix, want := range cases {
		got, ok := dllNameFor(prefix)
		if !ok || got != want {
			t.Errorf("dllNameFor(%q) = (%q, %v)，应为 (%q, true)", prefix, got, ok, want)
		}
	}
	if _, ok := dllNameFor("NOSUCHDLL"); ok {
		t.Error("未知前缀不应被映射成某个 DLL")
	}
}

// TestResolveSplitsQualifiedName 校验 `DLL$函数` 的拆分与裸符号的区分。
//
// 这条分支决定「走前缀映射」还是「走全 DLL 扫描」，拆错就会拿错名字去查。
func TestResolveSplitsQualifiedName(t *testing.T) {
	r := &bofResolver{host: &beaconHost{api: map[string]uintptr{}}}

	// 带前缀：必须走 dllNameFor，且函数名是 $ 之后的部分。
	if i := indexByte("KERNEL32$CreateFileA", '$'); i <= 0 {
		t.Fatal("indexByte 未找到 $ 分隔符")
	} else if dll, ok := dllNameFor("KERNEL32$CreateFileA"[:i]); !ok || dll != "kernel32.dll" {
		t.Fatalf("前缀解析错误：%q -> (%q, %v)", "KERNEL32$CreateFileA"[:i], dll, ok)
	}
	// 裸符号：没有 $，必须走扫描分支（aliasesFor 返回自身）。
	if i := indexByte("MessageBoxW", '$'); i > 0 {
		t.Fatal("裸符号不应被识别为带前缀")
	}
	// 前导 $ 不是合法前缀（`$fn` 的空模块名）。
	if i := indexByte("$fn", '$'); i != 0 {
		t.Fatalf("前导 $ 的下标应为 0，实得 %d", i)
	}
	_ = r
}

// TestResolveRejectsEmptyName 校验空符号名被明确拒绝。
//
// 空名若落到扫描分支，会拿着空字符串去 GetProcAddress——Windows 上这是
// 未定义行为，不能靠运气。
func TestResolveRejectsEmptyName(t *testing.T) {
	r := &bofResolver{host: &beaconHost{api: map[string]uintptr{}}}
	if _, err := r.Resolve(""); err == nil {
		t.Fatal("空符号名应被拒绝")
	} else if !strings.Contains(err.Error(), "空符号名") {
		t.Fatalf("空符号名的错误信息应可读，实得 %v", err)
	}
}

// TestResolveHostAPITakesPrecedence 校验 Beacon API 优先于系统 DLL。
//
// 插件里的 `__imp_BeaconPrintf` 必须解析到宿主回调，而不是某个恰好同名的
// 系统导出——否则插件会调进系统函数，静默跑错。
func TestResolveHostAPITakesPrecedence(t *testing.T) {
	sentinel := uintptr(0xdeadbeef)
	h := &beaconHost{api: map[string]uintptr{"BeaconPrintf": sentinel}}
	r := &bofResolver{host: h, dll: map[string]uintptr{}, fn: map[string]uintptr{}}
	got, err := r.Resolve("BeaconPrintf")
	if err != nil {
		t.Fatalf("已注册的 Beacon API 不应解析失败：%v", err)
	}
	if got != sentinel {
		t.Fatalf("Beacon API 未优先命中：实得 %#x", got)
	}
	// 未注册的 Beacon* 必须报「需重新编译部署」，不得回落系统 DLL 扫描。
	if _, err := r.Resolve("BeaconNotRegistered"); err == nil {
		t.Fatal("未注册的 Beacon API 应报错")
	} else if !strings.Contains(err.Error(), "重新编译部署") {
		t.Fatalf("未注册 Beacon API 的错误信息应指向版本问题，实得 %v", err)
	}
}

func contains(list []string, want string) bool {
	for _, s := range list {
		if s == want {
			return true
		}
	}
	return false
}
