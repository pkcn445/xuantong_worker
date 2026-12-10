package main

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"unicode/utf8"

	"google.golang.org/protobuf/proto"

	pb "xuantong/sdk/proto"
	"xuantong/tcpproto"
)

// gbkBytes 是一段 GBK 编码的中文（"中文输出"），用来模拟中文 Windows 的命令输出。
var gbkBytes = []byte{0xd6, 0xd0, 0xce, 0xc4, 0xca, 0xe4, 0xb3, 0xf6}

// TestDecodeText 校 UTF-8 / GBK / 垃圾字节三种输入都能得到合法 UTF-8。
func TestDecodeText(t *testing.T) {
	if got := decodeText([]byte("plain-ascii")); got != "plain-ascii" {
		t.Fatalf("ASCII 应原样返回：%q", got)
	}
	if got := decodeText([]byte("中文 UTF-8")); got != "中文 UTF-8" {
		t.Fatalf("UTF-8 应原样返回：%q", got)
	}
	if !utf8.Valid(gbkBytes) {
		t.Skip("测试向量实际上已是合法 UTF-8")
	}
	got := decodeText(gbkBytes)
	if got != "中文输出" {
		t.Fatalf("GBK 解码不符：%q", got)
	}
	if !utf8.ValidString(got) {
		t.Fatal("解码结果必须是合法 UTF-8")
	}
	// 既非 UTF-8 也非 GB18030 的字节：退化成替换字符，但仍是合法 UTF-8。
	junk := []byte{0xff, 0xfe, 0xfd}
	out := decodeText(junk)
	if !utf8.ValidString(out) || !strings.Contains(out, replacementRune) {
		t.Fatalf("不可解码字节应当被替换：%q", out)
	}
	if decodeText(nil) != "" {
		t.Fatal("空输入应返回空串")
	}
}

// TestNormalizeDirEntries 校 "b64:" 转义的文件名被还原，其余字段原样。
func TestNormalizeDirEntries(t *testing.T) {
	escaped := "b64:" + base64.StdEncoding.EncodeToString(gbkBytes)
	rows := normalizeDirEntries([][]string{
		{escaped, "12", "file", "1730000000"},
		{"plain.txt", "0", "file", "1730000000"},
		{"b64:!!!notbase64", "1", "file", "0"},
	})
	if rows[0][0] != "中文输出" {
		t.Fatalf("b64 文件名未还原：%q", rows[0][0])
	}
	if rows[0][1] != "12" || rows[0][2] != "file" {
		t.Fatalf("其它列不应改动：%+v", rows[0])
	}
	if rows[1][0] != "plain.txt" {
		t.Fatalf("普通文件名不应改动：%q", rows[1][0])
	}
	if !strings.HasPrefix(rows[2][0], "b64:") {
		t.Fatalf("非法 base64 应原样保留：%q", rows[2][0])
	}
}

// TestResultTextIsValidProtoString 校 GBK 任务输出经回写与查询后仍是合法 UTF-8，
// 且能通过 proto 序列化——这正是实机上「master 取结果报 invalid UTF-8」的回归。
func TestResultTextIsValidProtoString(t *testing.T) {
	svc, led, _ := newTestService(t)
	onlineHost(t, led, "h1")
	if _, err := svc.SendCommand(nil, &pb.SendCommandReq{HostId: "h1", Type: "0xA1", Content: "ver"}); err != nil {
		t.Fatal(err)
	}
	task := led.takeTask("h1")
	if task == nil {
		t.Fatal("应当取到任务")
	}
	if code := led.writeResult("h1", tcpproto.Result{
		TaskID: task.ID, Token: task.Token, Status: tcpproto.StatusOK,
		Output: append([]byte("Microsoft Windows ["), gbkBytes...),
	}); code != resultAccepted {
		t.Fatalf("结果回写失败：%d", code)
	}
	list, err := svc.GetTaskResults(nil, &pb.TaskQueryReq{HostId: "h1"})
	if err != nil || len(list.GetResults()) != 1 {
		t.Fatalf("查询结果失败：%v", err)
	}
	if !utf8.ValidString(list.GetResults()[0].GetResult()) {
		t.Fatalf("结果不是合法 UTF-8：%q", list.GetResults()[0].GetResult())
	}
	if !strings.Contains(list.GetResults()[0].GetResult(), "中文输出") {
		t.Fatalf("GBK 中文未解码：%q", list.GetResults()[0].GetResult())
	}
	if _, err := proto.Marshal(list); err != nil {
		t.Fatalf("结果列表必须能被 proto 序列化：%v", err)
	}
}

// TestDirCacheTextIsValidUTF8 校目录缓存里的中文文件名不出现乱码。
func TestDirCacheTextIsValidUTF8(t *testing.T) {
	svc, led, _ := newTestService(t)
	payload, err := tcpproto.EncodeDir(tcpproto.DirListing{
		Path: `C:\中文`,
		Entries: [][]string{
			{"b64:" + base64.StdEncoding.EncodeToString(gbkBytes), "5", "file", "0"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	led.cacheDir("h1", payload)
	rsp, err := svc.GetFileDir(nil, &pb.HostDirReq{HostId: "h1", Path: `C:\中文`})
	if err != nil || !rsp.GetOk() {
		t.Fatalf("目录缓存读取失败：%+v %v", rsp, err)
	}
	if !utf8.ValidString(rsp.GetContent()) || !strings.Contains(rsp.GetContent(), "中文输出") {
		t.Fatalf("目录内容不符：%q", rsp.GetContent())
	}
}

// TestFormatSize 校验目录大小列的人类可读格式（与内置监听器逐字节一致）。
//
// 期望值取自实机对比：同一台 Win7、同一路径下，内置 http 监听器的 GetFileDir
// 返回 "0 B" / "2.72 KB" / "716.50 KB"，而我们最初给的是裸字节 "0" / "2790"。
func TestFormatSize(t *testing.T) {
	cases := map[int64]string{
		0:          "0 B",
		-1:         "0 B",
		1:          "1 B",
		1023:       "1023 B",
		1024:       "1.00 KB",
		2790:       "2.72 KB",
		733696:     "716.50 KB",
		2966016:    "2.83 MB",
		1073741824: "1.00 GB",
	}
	for in, want := range cases {
		if got := formatSize(in); got != want {
			t.Fatalf("formatSize(%d)=%q，期望 %q", in, got, want)
		}
	}
}

// TestDirCacheSizeIsHumanReadable 校缓存里的 "名称*大小*权限" 大小列已格式化。
func TestDirCacheSizeIsHumanReadable(t *testing.T) {
	led := newLedger()
	onlineHost(t, led, "h1")
	payload, err := tcpproto.EncodeDir(tcpproto.DirListing{
		Path: `C:\Windows`,
		Entries: [][]string{
			{"AppCompat", "0", "dir", "0", "drwxrwxrwx"},
			{"DtcInstall.log", "2790", "file", "0", "-rw-rw-rw-"},
			{"HelpPane.exe", "733696", "file", "0", "-rw-rw-rw-"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	led.cacheDir("h1", payload)
	content, ok := led.getDir("h1", `C:\Windows`)
	if !ok {
		t.Fatal("目录缓存未写入")
	}
	var rows [][]string
	if err := json.Unmarshal([]byte(content), &rows); err != nil {
		t.Fatal(err)
	}
	if len(rows) != 2 {
		t.Fatalf("应为 [目录项, 文件项] 两段：%+v", rows)
	}
	if rows[0][0] != "AppCompat*0 B*drwxrwxrwx" {
		t.Fatalf("目录项不符：%q", rows[0][0])
	}
	if rows[1][0] != "DtcInstall.log*2.72 KB*-rw-rw-rw-" {
		t.Fatalf("文件项大小未格式化：%q", rows[1][0])
	}
	if rows[1][1] != "HelpPane.exe*716.50 KB*-rw-rw-rw-" {
		t.Fatalf("文件项大小未格式化：%q", rows[1][1])
	}
}
