package bridge

import (
	"testing"

	"xuantong/webshelllistener/engines"
)

func TestHostOf(t *testing.T) {
	cases := map[string]string{
		"http://192.0.2.10:8888/shell.php": "192.0.2.10",
		"192.0.2.11":                       "192.0.2.11",
		"https://a.example.com:8443/x.asp": "a.example.com",
	}
	for in, want := range cases {
		if got := hostOf(in); got != want {
			t.Fatalf("hostOf(%q)=%q 期望 %q", in, got, want)
		}
	}
	if _, port := urlHostPort("http://h/x"); port != "80" {
		t.Fatalf("缺端口应回落 80，实际 %q", port)
	}
	if _, port := urlHostPort("https://h/x"); port != "443" {
		t.Fatalf("https 应回落 443，实际 %q", port)
	}
}

func TestCSVPickImage(t *testing.T) {
	out := "\"svchost.exe\",\"1000\",\"Services\",\"0\",\"10,000 K\"\r\n" +
		"\"w3wp.exe\",\"2488\",\"Services\",\"0\",\"44,648 K\"\r\n" +
		"\"httpd.exe\",\"900\",\"Console\",\"1\",\"9,000 K\""
	if pid := csvPickImage(out, "w3wp.exe", "httpd.exe"); pid != "2488" {
		t.Fatalf("应优先 w3wp，实际 %q", pid)
	}
	if pid := csvPickImage(out, "httpd.exe"); pid != "900" {
		t.Fatalf("应命中 httpd，实际 %q", pid)
	}
	if pid := csvPickImage(out, "nginx.exe"); pid != "" {
		t.Fatalf("未命中应回空，实际 %q", pid)
	}
}

func TestParseSSPid(t *testing.T) {
	ss := `LISTEN 0 511 0.0.0.0:8888 0.0.0.0:* users:(("php",pid=96962,fd=3))`
	if pid := parseSSPid(ss); pid != "96962" {
		t.Fatalf("ss 解析失败: %q", pid)
	}
	// php -S 会把监听 fd 传给 fork 出来的 sh / ss：必须跳过它们，取 php
	inherit := `LISTEN 0 4096 0.0.0.0:8888 0.0.0.0:* users:(("ss",pid=102266,fd=4),("sh",pid=102265,fd=4),("php",pid=89327,fd=4))`
	if pid := parseSSPid(inherit); pid != "89327" {
		t.Fatalf("应跳过 ss/sh 取 php，实际 %q", pid)
	}
	ns := `tcp 0 0 0.0.0.0:8090 0.0.0.0:* LISTEN 86125/java`
	if pid := parseSSPid(ns); pid != "86125" {
		t.Fatalf("netstat 解析失败: %q", pid)
	}
	if pid := parseSSPid("nothing here"); pid != "" {
		t.Fatalf("无 pid 应回空: %q", pid)
	}
}

func TestArchName(t *testing.T) {
	cases := map[string]string{
		"64": "x64", "amd64": "x64", "x86_64": "x64", "x64": "x64",
		"32": "x86", "x86": "x86", "AMD64 ": "x64",
		"arm64": "arm64", "aarch64": "arm64",
	}
	for in, want := range cases {
		if got := archName(in); got != want {
			t.Fatalf("archName(%q)=%q 期望 %q", in, got, want)
		}
	}
}

func TestCleanUser(t *testing.T) {
	if got := cleanUser("root"); got != "root" {
		t.Fatalf("正常账户名应保留: %q", got)
	}
	if got := cleanUser(`nt authority\system`); got != `nt authority\system` {
		t.Fatalf("带空格账户名应保留: %q", got)
	}
	for _, bad := range []string{"错误: 拒绝访问。", "Access is denied.", "", "x < y"} {
		if got := cleanUser(bad); got != "" {
			t.Fatalf("应过滤 %q，实际 %q", bad, got)
		}
	}
}

func TestValidIP(t *testing.T) {
	for _, ok := range []string{"192.0.2.10", "10.0.0.1", "::ffff:10.0.0.1"} {
		if !validIP(ok) {
			t.Fatalf("%q 应合法", ok)
		}
	}
	for _, bad := range []string{"", "127.0.0.1", "::1", "not-an-ip", "192.168.1"} {
		if validIP(bad) {
			t.Fatalf("%q 应非法", bad)
		}
	}
}

func TestOsTypeOf(t *testing.T) {
	if got := osTypeOf(map[string]string{"OsInfo": "Microsoft Windows NT 6.1.7600.0"}, &engines.Host{}); got != "windows" {
		t.Fatalf("Windows 判定失败: %q", got)
	}
	if got := osTypeOf(map[string]string{"OsInfo": "Linux dev 7.0.0-44-generic"}, &engines.Host{}); got != "linux" {
		t.Fatalf("Linux 判定失败: %q", got)
	}
}

func TestInfoStale(t *testing.T) {
	if !infoStale(nil) || !infoStale(map[string]string{}) {
		t.Fatal("空信息应判过期")
	}
	if infoStale(map[string]string{probeKey: "not-a-number"}) != true {
		t.Fatal("非法时间应判过期")
	}
}

func TestLocalAddrHasPort(t *testing.T) {
	ss := `LISTEN 0 511 0.0.0.0:8888 0.0.0.0:* users:(("php",pid=89327,fd=3))`
	if !localAddrHasPort(ss, "8888") {
		t.Fatal("LISTEN 行应命中")
	}
	est := `ESTAB 0 0 192.0.2.10:8888 192.0.2.1:51234 users:(("php",pid=89327,fd=9))`
	if !localAddrHasPort(est, "8888") {
		t.Fatal("本地地址命中（是否 LISTEN 由调用方另行判断）")
	}
	peer := `ESTAB 0 0 192.0.2.10:51234 192.0.2.1:8888 users:(("x",pid=1,fd=9))`
	if localAddrHasPort(peer, "8888") {
		t.Fatal("只有对端地址带该端口时不应命中")
	}
	win := `  TCP    0.0.0.0:80             0.0.0.0:0              LISTENING       4`
	if !localAddrHasPort(win, "80") {
		t.Fatal("Windows netstat 行应命中")
	}
	winPeer := `  TCP    192.0.2.11:51234   192.0.2.1:80      ESTABLISHED     2488`
	if localAddrHasPort(winPeer, "80") {
		t.Fatal("Windows 对端端口不应命中")
	}
}
