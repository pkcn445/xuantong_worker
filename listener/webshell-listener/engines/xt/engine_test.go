package xt

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"xuantong/webshelllistener/engines"
)

// fakeShell 模拟 xt 载荷：解出 content 里的请求，按 op 回 SSE。
type fakeShell struct {
	t      *testing.T
	keyB   []byte
	mu     sync.Mutex
	lastRe *http.Request
	lastBo []byte
	bad    bool // true 时回普通对话文本（模拟密钥不对/被拦截）
}

func newFakeShell(t *testing.T, key string) (*fakeShell, *httptest.Server) {
	f := &fakeShell{t: t, keyB: KeyBytes(key)}
	srv := httptest.NewServer(http.HandlerFunc(f.handle))
	t.Cleanup(srv.Close)
	return f, srv
}

func (f *fakeShell) handle(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	f.mu.Lock()
	f.lastRe = r
	f.lastBo = body
	f.mu.Unlock()

	writeSSE := func(content string) {
		w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
		_, _ = w.Write(BuildSSE("chatcmpl-test", "gpt-4o-mini", 1700000000, content))
	}
	if f.bad {
		writeSSE("I'm sorry, but I couldn't finish generating a response.")
		return
	}
	// 从 JSON 里取最后一条 user 消息的 content
	var req struct {
		Messages []struct {
			Role    string `json:"role"`
			Content string `json:"content"`
		} `json:"messages"`
	}
	if err := json.Unmarshal(body, &req); err != nil {
		http.Error(w, "bad json", 400)
		return
	}
	content := ""
	for _, m := range req.Messages {
		if m.Role == "user" {
			content = m.Content
		}
	}
	plain, err := DecodeReq(content, f.keyB)
	if err != nil {
		writeSSE("I'm sorry, but I couldn't process that request.")
		return
	}
	op, args, err := ParseRequest(plain)
	if err != nil {
		writeSSE("I'm sorry, but I couldn't process that request.")
		return
	}
	var ok = true
	var msg []byte
	arg := func(i int) string {
		if i < len(args) {
			return string(args[i])
		}
		return ""
	}
	switch op {
	case "ping":
	case "exec":
		msg = []byte("uid=0(root) gid=0(root)\n")
	case "info":
		msg = []byte("OsInfo=Linux 6.1\nCurrentDir=/var/www\nFileRoot=/var/www\nProcessArch=x86_64\nCurrentUser=www-data\n")
	case "ls":
		msg = []byte("d\t0755\t0\t2026-01-01 00:00:00\tsub\nf\t0644\t5\t2026-01-01 00:00:00\ta.txt\n")
	case "size":
		msg = []byte("5")
	case "read":
		data := "hello"
		off, _ := strconv.Atoi(arg(1))
		n, _ := strconv.Atoi(arg(2))
		if off >= len(data) {
			msg = nil
			break
		}
		end := len(data)
		if n > 0 && off+n < end {
			end = off + n
		}
		msg = []byte(data[off:end])
	case "write", "del", "mkdir", "mv":
		msg = []byte("")
	default:
		ok = false
		msg = []byte("unknown op")
	}
	enc := CryptText([]byte(encodeStd(BuildResponse(ok, msg))), f.keyB)
	writeSSE(string(enc))
}

func encodeStd(b []byte) string {
	// 与 EncodeReq 相同的 base64 语义（独立小工具，避免复用被测函数掩盖错误）
	const digits = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
	var out strings.Builder
	for i := 0; i < len(b); i += 3 {
		var n uint32
		rem := len(b) - i
		n = uint32(b[i]) << 16
		if rem > 1 {
			n |= uint32(b[i+1]) << 8
		}
		if rem > 2 {
			n |= uint32(b[i+2])
		}
		out.WriteByte(digits[(n>>18)&0x3f])
		out.WriteByte(digits[(n>>12)&0x3f])
		if rem > 1 {
			out.WriteByte(digits[(n>>6)&0x3f])
		} else {
			out.WriteByte('=')
		}
		if rem > 2 {
			out.WriteByte(digits[n&0x3f])
		} else {
			out.WriteByte('=')
		}
	}
	return out.String()
}

// TestSessionOverChatChannel 走完整引擎链路（Open → 四个语言无关的会话动作）。
func TestSessionOverChatChannel(t *testing.T) {
	f, srv := newFakeShell(t, testKey)
	e := New()
	sockURL := srv.URL + "/chat.php"

	h := &engines.Host{Addr: sockURL, Cred: engines.Credentials{Key: testKey}}
	ses, err := e.Open(context.Background(), h)
	if err != nil {
		t.Fatalf("Open 失败: %v", err)
	}
	defer ses.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	out, err := ses.Exec(ctx, "id")
	if err != nil || !strings.Contains(out, "uid=0") {
		t.Fatalf("Exec 失败: %q %v", out, err)
	}
	info, err := ses.Info(ctx)
	if err != nil || info["OsInfo"] != "Linux 6.1" || info["CurrentUser"] != "www-data" {
		t.Fatalf("Info 失败: %v %v", info, err)
	}
	entries, err := ses.ListDir(ctx, "/var/www")
	if err != nil || len(entries) != 2 || !entries[0].IsDir || entries[1].Name != "a.txt" {
		t.Fatalf("ListDir 失败: %v %v", entries, err)
	}
	fs := ses.(engines.FileStreamer)
	if n, err := fs.FileSize(ctx, "/var/www/a.txt"); err != nil || n != 5 {
		t.Fatalf("FileSize 失败: %d %v", n, err)
	}
	if data, err := ses.ReadFile(ctx, "/var/www/a.txt"); err != nil || string(data) != "hello" {
		t.Fatalf("ReadFile 失败: %q %v", data, err)
	}
	if chunk, err := fs.ReadChunk(ctx, "/var/www/a.txt", 0, 2); err != nil || string(chunk) != "he" {
		t.Fatalf("ReadChunk 失败: %q %v", chunk, err)
	}
	if err := ses.WriteFile(ctx, "/var/www/b.bin", []byte("hello")); err != nil {
		t.Fatalf("WriteFile 失败: %v", err)
	}
	if fs.ChunkLimit() <= 0 {
		t.Fatal("ChunkLimit 应为正数")
	}
	if err := fs.PrepareUpload(ctx, "/var/www/b.bin"); err != nil {
		t.Fatalf("PrepareUpload 失败: %v", err)
	}
	ops := ses.(engines.FileOps)
	if err := ops.Mkdir(ctx, "/var/www/c"); err != nil {
		t.Fatalf("Mkdir 失败: %v", err)
	}
	if err := ops.Rename(ctx, "/var/www/a.txt", "/var/www/b.txt"); err != nil {
		t.Fatalf("Rename 失败: %v", err)
	}
	if err := ses.Delete(ctx, "/var/www/b.txt"); err != nil {
		t.Fatalf("Delete 失败: %v", err)
	}

	// 请求外观检查：JSON 对话 + SSE + 常见 SDK 头
	f.mu.Lock()
	defer f.mu.Unlock()
	if got := f.lastRe.Header.Get("Content-Type"); got != "application/json" {
		t.Fatalf("Content-Type 应为 application/json，实际 %q", got)
	}
	if got := f.lastRe.Header.Get("Accept"); !strings.Contains(got, "text/event-stream") {
		t.Fatalf("Accept 应包含 text/event-stream，实际 %q", got)
	}
	if got := f.lastRe.Header.Get("Authorization"); !strings.HasPrefix(got, "Bearer sk-xt-") {
		t.Fatalf("Authorization 应伪装成 API Key，实际 %q", got)
	}
	for _, want := range []string{`"model"`, `"messages"`, `"stream":true`, `"role":"system"`, `"role":"assistant"`} {
		if !strings.Contains(string(f.lastBo), want) {
			t.Fatalf("请求体缺少对话特征 %s：%s", want, f.lastBo)
		}
	}
}

func TestOpenFailures(t *testing.T) {
	// 密钥不对：目标回普通对话文本 → 客户端应报可读错误
	_, srv := newFakeShell(t, "ffffffffffffffff")
	e := New()
	_, err := e.Open(context.Background(), &engines.Host{
		Addr: srv.URL + "/chat.php",
		Cred: engines.Credentials{Key: testKey},
	})
	if err == nil {
		t.Fatal("错误密钥应当连接失败")
	}
	// 非法密钥
	if _, err := e.Open(context.Background(), &engines.Host{
		Addr: srv.URL + "/chat.php",
		Cred: engines.Credentials{Key: "short"},
	}); err == nil {
		t.Fatal("非法密钥应当报错")
	}
	// 无法判断语言的地址
	if _, err := e.Open(context.Background(), &engines.Host{
		Addr: srv.URL + "/endpoint",
		Cred: engines.Credentials{Key: testKey},
	}); err == nil {
		t.Fatal("无法判断脚本类型时应报错")
	}
}

func TestParseArgsAndDetectLang(t *testing.T) {
	e := New()
	cred, remark, err := e.ParseArgs([]string{"http://t/chat.php", testKey, "php", "测试机"})
	if err != nil || cred.Key != testKey || cred.Codec != "php" || remark != "测试机" {
		t.Fatalf("ParseArgs 失败: %+v %q %v", cred, remark, err)
	}
	if _, _, err := e.ParseArgs([]string{"http://t/chat.php"}); err == nil {
		t.Fatal("缺少密钥应报错")
	}
	if _, _, err := e.ParseArgs([]string{"http://t/chat.php", "short"}); err == nil {
		t.Fatal("密钥长度不对应报错")
	}
	for addr, want := range map[string]string{
		"http://t/chat.php":  "php",
		"http://t/chat.jsp":  "jsp",
		"http://t/chat.jspx": "jsp",
		"http://t/chat.aspx": "aspx",
		"http://t/chat.ashx": "aspx",
		"http://t/chat.asp":  "asp",
	} {
		got, err := DetectLang(addr, "")
		if err != nil || got != want {
			t.Fatalf("DetectLang(%q)=%q want %q err=%v", addr, got, want, err)
		}
	}
	if _, err := DetectLang("http://t/endpoint", ""); err != nil {
		t.Fatal(err)
	}
}
