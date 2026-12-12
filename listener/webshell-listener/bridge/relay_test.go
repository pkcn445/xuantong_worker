package bridge

import (
	"os"
	"path/filepath"
	"testing"
)

func TestParseDeliver(t *testing.T) {
	addr, cred, name, dir, route, err := parseDeliver("1.2.3.4:27003|abc123|a.txt|/tmp/")
	if err != nil {
		t.Fatal(err)
	}
	if addr != "1.2.3.4:27003" || cred != "abc123" || name != "a.txt" || dir != "/tmp/" || route != "" {
		t.Fatalf("解析结果不符: %q %q %q %q %q", addr, cred, name, dir, route)
	}

	// Windows 目录带反斜杠
	_, _, _, dir, _, err = parseDeliver(`1.2.3.4:27003|abc|a.txt|C:\Users\Public\`)
	if err != nil || dir != `C:\Users\Public\` {
		t.Fatalf("Windows 目录解析失败: %q %v", dir, err)
	}

	// additive 第 5 段路由
	_, _, _, _, route, err = parseDeliver("1.2.3.4:27003|abc|a.txt|/tmp/|/abcdefgh/aaaa")
	if err != nil || route != "/abcdefgh/aaaa" {
		t.Fatalf("路由段解析失败: %q %v", route, err)
	}

	for _, bad := range []string{"", "1.2.3.4:27003|abc", "1.2.3.4:27003|abc|a.txt",
		"|abc|a.txt|/tmp/", "1.2.3.4:27003||a.txt|/tmp/", "1.2.3.4:27003|abc||/tmp/"} {
		if _, _, _, _, _, err := parseDeliver(bad); err == nil {
			t.Fatalf("异常内容应报错: %q", bad)
		}
	}
}

func TestParseExfil(t *testing.T) {
	addr, cred, p, route, err := parseExfil(`1.2.3.4:27003|abc123|C:\Windows\Temp\a.txt`)
	if err != nil {
		t.Fatal(err)
	}
	if addr != "1.2.3.4:27003" || cred != "abc123" || p != `C:\Windows\Temp\a.txt` || route != "" {
		t.Fatalf("解析结果不符: %q %q %q %q", addr, cred, p, route)
	}
	if _, _, _, route, _ = parseExfil("1.2.3.4:27003|abc|/etc/passwd|/abcdefgh/bbbb"); route != "/abcdefgh/bbbb" {
		t.Fatalf("路由段解析失败: %q", route)
	}
	for _, bad := range []string{"", "1.2.3.4:27003|abc", "|abc|/etc/passwd", "1.2.3.4:27003||/etc/passwd"} {
		if _, _, _, _, err := parseExfil(bad); err == nil {
			t.Fatalf("异常内容应报错: %q", bad)
		}
	}
}

func TestJoinLandingPath(t *testing.T) {
	cases := []struct{ dir, name, want string }{
		{"/tmp/", "a.txt", "/tmp/a.txt"},
		{"/tmp", "a.txt", "/tmp/a.txt"},
		{`C:\Users\Public\`, "a.txt", `C:\Users\Public\a.txt`},
		{`C:\Users\Public`, "a.txt", `C:\Users\Public\a.txt`},
		{"C:/Users/Public/", "a.txt", "C:/Users/Public/a.txt"},
	}
	for _, c := range cases {
		got, err := joinLandingPath(c.dir, c.name)
		if err != nil || got != c.want {
			t.Fatalf("joinLandingPath(%q,%q)=%q,%v 期望 %q", c.dir, c.name, got, err, c.want)
		}
	}
	if _, err := joinLandingPath("", "a.txt"); err == nil {
		t.Fatal("空目录应报错")
	}
}

func TestRemoteBaseName(t *testing.T) {
	cases := map[string]string{
		"/var/log/x.log":      "x.log",
		`C:\Windows\Temp\a`:   "a",
		"C:/mixed/path/b.bin": "b.bin",
		"/tmp/dir/":           "dir",
		"file.txt":            "file.txt",
	}
	for in, want := range cases {
		if got := remoteBaseName(in); got != want {
			t.Fatalf("remoteBaseName(%q)=%q 期望 %q", in, got, want)
		}
	}
}

func TestRedactContent(t *testing.T) {
	if got := redactContent(TaskUpload, "1.2.3.4:27003|deadbeef|a.txt|/tmp/"); got != "1.2.3.4:27003|***|a.txt|/tmp/" {
		t.Fatalf("0xA5 脱敏失败: %q", got)
	}
	if got := redactContent(TaskDownload, "1.2.3.4:27003|deadbeef|/etc/passwd"); got != "1.2.3.4:27003|***|/etc/passwd" {
		t.Fatalf("0xA6 脱敏失败: %q", got)
	}
	if got := redactContent(TaskExec, "id; uname -a"); got != "id; uname -a" {
		t.Fatalf("0xA1 不应改动: %q", got)
	}
}

func TestFormatFileSize(t *testing.T) {
	cases := map[int64]string{
		0:           "0 B",
		512:         "512 B",
		1024:        "1.00 KB",
		1536:        "1.50 KB",
		2500 * 1024: "2.44 MB",
	}
	for in, want := range cases {
		if got := formatFileSize(in); got != want {
			t.Fatalf("formatFileSize(%d)=%q 期望 %q", in, got, want)
		}
	}
}

func TestFileNodes(t *testing.T) {
	dir := t.TempDir()
	f, err := OpenFileNodes(dir)
	if err != nil {
		t.Fatal(err)
	}
	routes := []string{"/a/0", "/a/1", "/a/2", "/a/3", "/a/4", "/a/5", "/a/6"}
	if err := f.Add("192.0.2.10:27003", routes, "final"); err != nil {
		t.Fatal(err)
	}
	// 带 scheme / 大写必须归一命中
	fn := f.Get("HTTP://192.0.2.10:27003/")
	if fn == nil {
		t.Fatal("归一后应命中")
	}
	if fn.Route(RoutePullHTTP) != "/a/3" || fn.Route(RoutePushHTTP) != "/a/4" {
		t.Fatalf("路由下标错位: pull=%q push=%q", fn.Route(RoutePullHTTP), fn.Route(RoutePushHTTP))
	}

	// 只给两条时按 HTTP 下标补齐
	if err := f.Add("10.0.0.9:27003", []string{"p1", "p2"}, ""); err != nil {
		t.Fatal(err)
	}
	fn = f.Get("10.0.0.9:27003")
	if fn.Route(RoutePullHTTP) != "/p1" || fn.Route(RoutePushHTTP) != "/p2" {
		t.Fatalf("两条路由补齐失败: %+v", fn.Routes)
	}

	// 重开进程后仍在（持久化）
	f2, err := OpenFileNodes(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(f2.List()) != 2 {
		t.Fatalf("持久化丢失: %d", len(f2.List()))
	}
	if !f2.Remove("10.0.0.9:27003") {
		t.Fatal("删除失败")
	}
	if f2.Count() != 1 {
		t.Fatalf("删除后条数 %d", f2.Count())
	}
	if _, err := os.Stat(filepath.Join(dir, "filenodes.json")); err != nil {
		t.Fatal("台账文件未落盘")
	}
}

func TestRouteFor(t *testing.T) {
	files, err := OpenFileNodes(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	n := &Node{files: files}
	if err := n.files.Add("1.2.3.4:27003", []string{"/r0", "/r1", "/r2", "/r3", "/r4"}, ""); err != nil {
		t.Fatal(err)
	}
	if r, err := n.routeFor("1.2.3.4:27003", RoutePullHTTP, ""); err != nil || r != "/r3" {
		t.Fatalf("取路由失败: %q %v", r, err)
	}
	if r, err := n.routeFor("1.2.3.4:27003", RoutePullHTTP, "/override"); err != nil || r != "/override" {
		t.Fatalf("覆盖路由失败: %q %v", r, err)
	}
	if _, err := n.routeFor("9.9.9.9:1", RoutePullHTTP, ""); err == nil {
		t.Fatal("未登记应报错")
	}
}
