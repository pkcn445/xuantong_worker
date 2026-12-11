package tcpproto

import "testing"

const (
	testRelayKey = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	testLinkID   = "fedcba9876543210fedcba9876543210"
)

func TestParseRelayWS(t *testing.T) {
	content := "xtl1|ws|tcp://10.0.0.9:27902/ab12cd34|" + testRelayKey + "|" + testLinkID +
		"|tcp|bind|10.0.0.7:44500|600|5"
	r, err := ParseRelay(content)
	if err != nil {
		t.Fatalf("解析失败：%v", err)
	}
	if r.Form != RelayFormWS || r.IsStream() {
		t.Fatalf("形态解析错误：%+v", r)
	}
	if r.RelayURL != "tcp://10.0.0.9:27902/ab12cd34" {
		t.Fatalf("中继地址解析错误：%q", r.RelayURL)
	}
	if r.RelayKey != testRelayKey {
		t.Fatalf("relay_key 解析错误：%q", r.RelayKey)
	}
	if r.LinkID != testLinkID {
		t.Fatalf("link_id 解析错误：%q", r.LinkID)
	}
	if r.Transport != "tcp" || r.Direction != "bind" {
		t.Fatalf("传输/方向解析错误：%+v", r)
	}
	if r.ParentAddr != "10.0.0.7:44500" {
		t.Fatalf("父级地址解析错误：%q", r.ParentAddr)
	}
	if r.ConnectTimeout != 600 || r.RetryInterval != 5 {
		t.Fatalf("超时解析错误：%+v", r)
	}
}

func TestParseRelayStream(t *testing.T) {
	content := "xtl1|stream|-|" + testLinkID + "|tcp|reverse|:44500|600|5"
	r, err := ParseRelay(content)
	if err != nil {
		t.Fatalf("解析失败：%v", err)
	}
	if !r.IsStream() {
		t.Fatalf("形态解析错误：%+v", r)
	}
	if r.RelayURL != "" || r.RelayKey != "" {
		t.Fatalf("stream 形态不应带中继地址/凭据：%+v", r)
	}
	if r.LinkID != testLinkID {
		t.Fatalf("子链路标识解析错误：%q", r.LinkID)
	}
}

func TestParseRelayLegacyEightSegments(t *testing.T) {
	// 历史遗留：无占位段的八段写法，第 3 段直接是子链路标识。
	content := "xtl1|stream|" + testLinkID + "|tcp|bind|10.0.0.7:44500|600|5"
	r, err := ParseRelay(content)
	if err != nil {
		t.Fatalf("解析失败：%v", err)
	}
	if !r.IsStream() || r.LinkID != testLinkID {
		t.Fatalf("遗留写法解析错误：%+v", r)
	}
}

func TestParseRelayRejects(t *testing.T) {
	cases := map[string]string{
		"段数不足":   "xtl1|ws|tcp://h:1/k|" + testRelayKey,
		"前缀非法":   "xtl2|ws|tcp://h:1/k|" + testRelayKey + "|" + testLinkID + "|tcp|bind|a:1|600|5",
		"形态非法":   "xtl1|http|tcp://h:1/k|" + testRelayKey + "|" + testLinkID + "|tcp|bind|a:1|600|5",
		"凭据长度非法": "xtl1|ws|tcp://h:1/k|deadbeef|" + testLinkID + "|tcp|bind|a:1|600|5",
		"链路标识非法": "xtl1|ws|tcp://h:1/k|" + testRelayKey + "|zz|" + "|tcp|bind|a:1|600|5",
		"传输非法":   "xtl1|ws|tcp://h:1/k|" + testRelayKey + "|" + testLinkID + "|udp|bind|a:1|600|5",
		"方向非法":   "xtl1|ws|tcp://h:1/k|" + testRelayKey + "|" + testLinkID + "|tcp|sideways|a:1|600|5",
		"父级地址空":  "xtl1|ws|tcp://h:1/k|" + testRelayKey + "|" + testLinkID + "|tcp|bind| |600|5",
		"超时非法":   "xtl1|ws|tcp://h:1/k|" + testRelayKey + "|" + testLinkID + "|tcp|bind|a:1|abc|5",
	}
	for name, content := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := ParseRelay(content); err == nil {
				t.Fatalf("应当拒绝非法内容：%q", content)
			}
		})
	}
}

func TestBuildRelayRoundTrip(t *testing.T) {
	content, err := BuildRelay("tcp://10.0.0.9:27902/ab12", testRelayKey, testLinkID,
		"tcp", "bind", "10.0.0.7:44500", 600, 5)
	if err != nil {
		t.Fatalf("构造失败：%v", err)
	}
	r, err := ParseRelay(content)
	if err != nil {
		t.Fatalf("回环解析失败：%v", err)
	}
	if r.RelayURL != "tcp://10.0.0.9:27902/ab12" || r.RelayKey != testRelayKey ||
		r.LinkID != testLinkID || r.ParentAddr != "10.0.0.7:44500" {
		t.Fatalf("回环结果不一致：%+v", r)
	}
}

func TestBuildRelayRejects(t *testing.T) {
	if _, err := BuildRelay("", testRelayKey, testLinkID, "tcp", "bind", "a:1", 600, 5); err == nil {
		t.Fatal("空中继地址应当被拒绝")
	}
	if _, err := BuildRelay("tcp://h:1/k", "short", testLinkID, "tcp", "bind", "a:1", 600, 5); err == nil {
		t.Fatal("非法 relay_key 应当被拒绝")
	}
	if _, err := BuildRelay("tcp://h:1|k", testRelayKey, testLinkID, "tcp", "bind", "a:1", 600, 5); err == nil {
		t.Fatal("含分隔符的地址应当被拒绝")
	}
}

func TestParseRelayClose(t *testing.T) {
	if _, err := ParseRelayClose(testLinkID); err != nil {
		t.Fatalf("解析失败：%v", err)
	}
	if _, err := ParseRelayClose("not-a-link-id"); err == nil {
		t.Fatal("非法 link_id 应当被拒绝")
	}
}

// 0xB6 的 relay_key 段必须被脱敏（落库与展示共用同一张规则表）。
func TestRelayKeyRedacted(t *testing.T) {
	content := "xtl1|ws|tcp://10.0.0.9:27902/ab12cd34|" + testRelayKey + "|" + testLinkID +
		"|tcp|bind|10.0.0.7:44500|600|5"
	got := RedactContent(TaskRelayLink, content)
	if want := "xtl1|ws|tcp://10.0.0.9:27902/ab12cd34|***|" + testLinkID +
		"|tcp|bind|10.0.0.7:44500|600|5"; got != want {
		t.Fatalf("脱敏结果不符：\n实际 %s\n期望 %s", got, want)
	}
}
