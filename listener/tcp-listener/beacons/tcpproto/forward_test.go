package tcpproto

import "testing"

// TestParseForward 校验 0xB5 任务内容六段/旧四段解析。
func TestParseForward(t *testing.T) {
	cases := []struct {
		name    string
		content string
		want    Forward
	}{
		{
			name:    "六段 port/direct",
			content: "ws://1.2.3.4:27006/ctl|0123456789abcdef|10.0.0.5:445|fwd-1|port|direct",
			want: Forward{
				ControlWS: "ws://1.2.3.4:27006/ctl", ForwardKey: "0123456789abcdef",
				Target: "10.0.0.5:445", ForwardID: "fwd-1",
				Mode: ForwardModePort, Transport: ForwardTransportDirect,
			},
		},
		{
			name:    "旧四段缺省 port/direct",
			content: "ws://h/ctl|0123456789abcdef|10.0.0.5:445|fwd-2",
			want: Forward{
				ControlWS: "ws://h/ctl", ForwardKey: "0123456789abcdef",
				Target: "10.0.0.5:445", ForwardID: "fwd-2",
				Mode: ForwardModePort, Transport: ForwardTransportDirect,
			},
		},
		{
			name:    "socks5 + lateral",
			content: "ws://h/ctl|0123456789abcdef|-|fwd-3|socks5|lateral",
			want: Forward{
				ControlWS: "ws://h/ctl", ForwardKey: "0123456789abcdef",
				Target: "-", ForwardID: "fwd-3",
				Mode: ForwardModeSOCKS5, Transport: ForwardTransportLateral,
			},
		},
		{
			name:    "空模式段回落缺省",
			content: "ws://h/ctl|0123456789abcdef|10.0.0.5:445|fwd-4||lateral",
			want: Forward{
				ControlWS: "ws://h/ctl", ForwardKey: "0123456789abcdef",
				Target: "10.0.0.5:445", ForwardID: "fwd-4",
				Mode: ForwardModePort, Transport: ForwardTransportLateral,
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ParseForward(tc.content)
			if err != nil {
				t.Fatalf("解析失败：%v", err)
			}
			if got != tc.want {
				t.Fatalf("解析结果不符：\n got=%+v\nwant=%+v", got, tc.want)
			}
		})
	}

	bad := []string{
		"",
		"ws://h/ctl|key|10.0.0.5:445",      // 只有三段
		"ws://h/ctl|key|t|id|bogus|direct", // 未知模式
		"ws://h/ctl|key|t|id|port|bogus",   // 未知传输
	}
	for _, content := range bad {
		if _, err := ParseForward(content); err == nil {
			t.Fatalf("非法内容应报错：%q", content)
		}
	}
}

// TestParseForwardOpen 校验 open 控制帧在不同模式/协商下的段数口径。
func TestParseForwardOpen(t *testing.T) {
	// mode=port：第 3 段缺省，第 3 段是可选密文版本（4 段形态）。
	o, err := ParseForwardOpen("open|tok1|streamkey1", ForwardModePort)
	if err != nil {
		t.Fatalf("port 三段解析失败：%v", err)
	}
	if o.Token != "tok1" || o.StreamKey != "streamkey1" || o.Target != "" || o.CipherVer != 0 {
		t.Fatalf("port 三段解析结果不符：%+v", o)
	}
	o, err = ParseForwardOpen("open|tok2|streamkey2|3", ForwardModePort)
	if err != nil || o.CipherVer != 3 {
		t.Fatalf("port 四段密文版本解析失败：%+v err=%v", o, err)
	}

	// mode=socks5：第 4 段是动态目标，第 5 段是可选密文版本。
	o, err = ParseForwardOpen("open|tok3|streamkey3|10.0.0.9:3389", ForwardModeSOCKS5)
	if err != nil {
		t.Fatalf("socks5 四段解析失败：%v", err)
	}
	if o.Target != "10.0.0.9:3389" || o.CipherVer != 0 {
		t.Fatalf("socks5 四段解析结果不符：%+v", o)
	}
	o, err = ParseForwardOpen("open|tok4|streamkey4|10.0.0.9:3389|3", ForwardModeSOCKS5)
	if err != nil || o.Target != "10.0.0.9:3389" || o.CipherVer != 3 {
		t.Fatalf("socks5 五段解析失败：%+v err=%v", o, err)
	}

	bad := []string{
		"",
		"ready|fwd|30000",
		"open|",
		"open|tok",
		"open||streamkey",
	}
	for _, frame := range bad {
		if _, err := ParseForwardOpen(frame, ForwardModePort); err == nil {
			t.Fatalf("非法控制帧应报错：%q", frame)
		}
	}
}
