package tcpproto

import (
	"bytes"
	"strings"
	"testing"
	"unicode/utf8"
)

// TestTaskRoundTrip 校验任务报文往返（含含管道符与二进制的原样内容）。
func TestTaskRoundTrip(t *testing.T) {
	content := []byte("10.0.0.1:8000|deadbeef|bof|go|QUJD|REVG|base64==")
	task := Task{ID: "6f1c1d0e-1111-4222-8333-444455556666", Type: "0xA8", Token: 1730000000123456789, Content: content}
	raw, err := task.Encode()
	if err != nil {
		t.Fatal(err)
	}
	back, err := DecodeTask(raw)
	if err != nil {
		t.Fatal(err)
	}
	if back.ID != task.ID || back.Type != task.Type || back.Token != task.Token {
		t.Fatalf("任务字段不符：%+v", back)
	}
	if !bytes.Equal(back.Content, content) {
		t.Fatal("任务内容未逐字节保持")
	}
	// 二进制内容也必须原样（命令输出可能含非 UTF-8 字节）。
	bin := []byte{0x00, 0xff, 0x0a, 0x80}
	task2 := Task{ID: "id", Type: "0xA1", Content: bin}
	raw2, _ := task2.Encode()
	back2, err := DecodeTask(raw2)
	if err != nil || !bytes.Equal(back2.Content, bin) {
		t.Fatalf("二进制内容往返失败：%v %v", err, back2.Content)
	}
	if _, err := DecodeTask(raw[:len(raw)-3]); err == nil {
		t.Fatal("截断的任务报文应当被拒绝")
	}
	if _, err := DecodeTask(append(raw, 0x00)); err == nil {
		t.Fatal("多余字节的任务报文应当被拒绝")
	}
}

// TestPollAckRoundTrip 校验空任务与带任务两种应答。
func TestPollAckRoundTrip(t *testing.T) {
	empty, err := PollAck{}.Encode()
	if err != nil {
		t.Fatal(err)
	}
	back, err := DecodePollAck(empty)
	if err != nil || back.Task != nil {
		t.Fatalf("空应答往返失败：%v %+v", err, back)
	}

	task := &Task{ID: "t-1", Type: "0xA1", Token: 7, Content: []byte("whoami")}
	raw, err := PollAck{Task: task}.Encode()
	if err != nil {
		t.Fatal(err)
	}
	back, err = DecodePollAck(raw)
	if err != nil {
		t.Fatal(err)
	}
	if back.Task == nil || back.Task.ID != "t-1" || string(back.Task.Content) != "whoami" {
		t.Fatalf("带任务应答往返不符：%+v", back.Task)
	}
}

// TestResultRoundTrip 校验结果报文往返与扩展字段的确定性编码。
func TestResultRoundTrip(t *testing.T) {
	proc := []byte(`{"version":2,"entries":[]}`)
	dir, err := EncodeDir(DirListing{Path: "/tmp", Entries: [][]string{{"a.txt", "12", "file", "1730000000"}}})
	if err != nil {
		t.Fatal(err)
	}
	res := Result{
		TaskID: "t-1", Token: 99, Status: StatusOK,
		Output: []byte("line1\nline2\n"), Sleep: 5,
		Extras: map[string][]byte{ExtraProcess: proc, ExtraDir: dir},
	}
	raw, err := res.Encode()
	if err != nil {
		t.Fatal(err)
	}
	back, err := DecodeResult(raw)
	if err != nil {
		t.Fatal(err)
	}
	if back.TaskID != res.TaskID || back.Token != res.Token || back.Status != res.Status || back.Sleep != res.Sleep {
		t.Fatalf("结果字段不符：%+v", back)
	}
	if !bytes.Equal(back.Output, res.Output) {
		t.Fatal("结果正文未逐字节保持")
	}
	if !bytes.Equal(back.Extras[ExtraProcess], proc) {
		t.Fatal("进程快照未原样保持")
	}
	listing, err := DecodeDir(back.Extras[ExtraDir])
	if err != nil || listing.Path != "/tmp" || len(listing.Entries) != 1 {
		t.Fatalf("目录清单解析不符：%+v %v", listing, err)
	}
	// 同一 map 的编码结果必须唯一（key 字典序），否则两侧黄金向量会抖动。
	raw2, _ := res.Encode()
	if !bytes.Equal(raw, raw2) {
		t.Fatal("结果报文编码不确定")
	}
}

// TestResultStatusRejected 校验未知状态码被拒绝。
func TestResultStatusRejected(t *testing.T) {
	res := Result{TaskID: "t", Token: 1, Status: 9}
	raw, err := res.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := DecodeResult(raw); err == nil {
		t.Fatal("未知状态码应当被拒绝")
	}
}

// TestResultAckHeartbeatError 校验回执、心跳与错误帧的往返。
func TestResultAckHeartbeatError(t *testing.T) {
	ack := ResultAck{TaskID: "t-9", Token: 123, Code: 2}
	raw, err := ack.Encode()
	if err != nil {
		t.Fatal(err)
	}
	back, err := DecodeResultAck(raw)
	if err != nil || back != ack {
		t.Fatalf("回执往返失败：%v %+v", err, back)
	}

	hb := Heartbeat{TS: 1730000000, Sleep: 10}
	raw, err = hb.Encode()
	if err != nil {
		t.Fatal(err)
	}
	hbBack, err := DecodeHeartbeat(raw)
	if err != nil || hbBack != hb {
		t.Fatalf("心跳往返失败：%v %+v", err, hbBack)
	}

	pe := ProtoError{Code: ErrCodeAuth, Msg: "握手认证失败"}
	raw, err = pe.Encode()
	if err != nil {
		t.Fatal(err)
	}
	peBack, err := DecodeProtoError(raw)
	if err != nil || peBack != pe {
		t.Fatalf("错误帧往返失败：%v %+v", err, peBack)
	}
}

// TestPollRoundTrip 校验 POLL 报文。
func TestPollRoundTrip(t *testing.T) {
	p := Poll{BeaconID: "h1", Sleep: 5}
	raw, err := p.Encode()
	if err != nil {
		t.Fatal(err)
	}
	back, err := DecodePoll(raw)
	if err != nil || back != p {
		t.Fatalf("POLL 往返失败：%v %+v", err, back)
	}
	if _, err := DecodePoll(append(raw, 0x01)); err == nil {
		t.Fatal("多余字节的 POLL 应当被拒绝")
	}
}

// TestSummarizeRedactsCredentials 校验摘要脱敏：凭据段替成 ***，其余逐字节保留。
func TestSummarizeRedactsCredentials(t *testing.T) {
	cases := []struct {
		name    string
		typ     string
		content string
		want    string
	}{
		{
			name:    "0xA8 第 2 段",
			typ:     "0xA8",
			content: "10.0.0.1:8000|0123456789abcdef0123456789abcdef|bof|go|QUJD",
			want:    "10.0.0.1:8000|***|bof|go|QUJD",
		},
		{
			name:    "0xA5 第 2 段",
			typ:     "0xA5",
			content: "10.0.0.1:8000|cred|tool.exe|C:\\Temp",
			want:    "10.0.0.1:8000|***|tool.exe|C:\\Temp",
		},
		{
			name:    "0xA6 第 2 段",
			typ:     "0xa6",
			content: "10.0.0.1:8000|cred|C:\\secret.txt",
			want:    "10.0.0.1:8000|***|C:\\secret.txt",
		},
		{
			name:    "0xB4 第 3 段",
			typ:     "0xB4",
			content: "10.0.0.1:8000|/pull/x|cred|4242|sha256hex",
			want:    "10.0.0.1:8000|/pull/x|***|4242|sha256hex",
		},
		{
			name:    "0xB3 第 2 段",
			typ:     "0xB3",
			content: "ws://1.2.3.4/ws|0123456789abcdef0123456789abcdef|cmd.exe",
			want:    "ws://1.2.3.4/ws|***|cmd.exe",
		},
		{
			name:    "0xB5 第 2 段",
			typ:     "0xB5",
			content: "ws://1.2.3.4/c|0123456789abcdef|10.0.0.9:3389|fwd-1|port|direct",
			want:    "ws://1.2.3.4/c|***|10.0.0.9:3389|fwd-1|port|direct",
		},
		{
			name:    "无凭据任务原样",
			typ:     "0xA1",
			content: "whoami /all",
			want:    "whoami /all",
		},
		{
			name:    "段数不足原样",
			typ:     "0xA8",
			content: "only|two",
			want:    "only|***",
		},
		{
			name:    "空内容",
			typ:     "0x001",
			content: "",
			want:    "",
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := Summarize(c.typ, []byte(c.content), 0); got != c.want {
				t.Fatalf("摘要不符\n实际：%s\n期望：%s", got, c.want)
			}
		})
	}
}

// TestRedactKeepsCredentialOutOfEveryField 确认凭据原文不出现在摘要的任何位置。
func TestRedactKeepsCredentialOutOfEveryField(t *testing.T) {
	const cred = "0123456789abcdef0123456789abcdef"
	// credAt 是各任务类型凭据段的下标（0 起），与 redactSegment 的口径一致。
	credAt := map[string]int{
		"0xA8": 1, "0xA5": 1, "0xA6": 1, "0xA3": 2, "0xB4": 2, "0xB3": 1, "0xB5": 1,
	}
	for typ, idx := range credAt {
		parts := []string{"10.0.0.1:8000", "seg1", "seg2", "seg3", "seg4", "seg5"}
		parts[idx] = cred
		if strings.Contains(RedactContent(typ, strings.Join(parts, "|")), cred) {
			t.Fatalf("%s 的凭据没有被抹掉", typ)
		}
	}
}

// TestTruncateOnRuneBoundary 校验截断不会切坏 UTF-8。
func TestTruncateOnRuneBoundary(t *testing.T) {
	s := strings.Repeat("玄同", 100)
	got := Truncate(s, 7)
	if !strings.HasPrefix(got, strings.Repeat("玄同", 3)+"玄") {
		t.Fatalf("截断前缀不符：%q", got)
	}
	if !utf8.ValidString(got) {
		t.Fatal("截断后不是合法 UTF-8")
	}
	short := "短"
	if Truncate(short, 10) != short {
		t.Fatal("未超长时不应改动")
	}
}

// TestNewIDs 校验标识生成的形状。
func TestNewIDs(t *testing.T) {
	id, err := NewTaskID()
	if err != nil {
		t.Fatal(err)
	}
	if len(id) != 36 || strings.Count(id, "-") != 4 {
		t.Fatalf("task_id 形状不符：%q", id)
	}
	if id[14] != '4' {
		t.Fatalf("task_id 版本位不符：%q", id)
	}
	sid, err := NewSessionID()
	if err != nil {
		t.Fatal(err)
	}
	if len(sid) != 32 {
		t.Fatalf("session_id 形状不符：%q", sid)
	}
	psk, err := NewPSK()
	if err != nil || len(psk) != PSKSize {
		t.Fatalf("PSK 生成失败：%v", err)
	}
	if _, err := ParsePSK("zz"); err == nil {
		t.Fatal("非法 hex 应当被拒绝")
	}
	if _, err := ParsePSK("00112233"); err == nil {
		t.Fatal("长度不足的 PSK 应当被拒绝")
	}
}
