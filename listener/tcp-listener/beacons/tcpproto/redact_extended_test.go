package tcpproto

import (
	"strings"
	"testing"
)

// TestRedactLateralAndTokenCredentials 锁定横向链路与令牌操纵任务的凭据脱敏。
//
// 这几类是漏网重灾区：0xB6 的 relay_key、0xB8 的登录凭据与 PULL 凭据、
// 0xB9 的 b64 口令，都是长期有效的秘密，一旦进任务日志就是明文泄漏。
func TestRedactLateralAndTokenCredentials(t *testing.T) {
	cases := []struct {
		name    string
		typ     string
		content string
		secrets []string
	}{
		{
			name:    "0xB6 建链 relay_key",
			typ:     "0xB6",
			content: "xtl1|ws|ws://relay.example|SECRETRELAYKEY|lk-1|ws|out|10.0.0.2:80|30|3",
			secrets: []string{"SECRETRELAYKEY"},
		},
		{
			name:    "0xB6 stream 形态无 relay_key",
			typ:     "0xB6",
			content: "xtl1|stream|-|lk-1|ws|out|10.0.0.2:80|30|3",
			secrets: []string{"lk-1"},
		},
		{
			name:    "0xB8 横向投递两段凭据",
			typ:     "0xB8",
			content: "xtle1|ssh|target|SECRETPW|10.0.0.3:9000|/api/v1|SECRETPULL|a.exe|abc123|target.exe|1|lk-1",
			secrets: []string{"SECRETPW", "SECRETPULL"},
		},
		{
			name:    "0xB9 令牌操纵口令",
			typ:     "0xB9",
			content: "make|dXNlcg==|U0VDUkVUV1BBU1NXT1JE|1",
			secrets: []string{"U0VDUkVUV1BBU1NXT1JE"},
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := RedactContent(c.typ, c.content)
			for _, s := range c.secrets {
				if strings.Contains(got, s) {
					t.Fatalf("凭据 %q 没有被抹掉：%s", s, got)
				}
			}
			if !strings.Contains(got, redacted) {
				t.Fatalf("没有出现脱敏占位符：%s", got)
			}
		})
	}
}

// TestRedactKeepsNonCredentialSegments 确认脱敏不误伤非凭据段。
func TestRedactKeepsNonCredentialSegments(t *testing.T) {
	got := RedactContent("0xA8", "10.0.0.1:8000|CRED|bof|go|AAAA|BBB")
	want := "10.0.0.1:8000|" + redacted + "|bof|go|AAAA|BBB"
	if got != want {
		t.Fatalf("0xA8 脱敏结果不符\n实际：%s\n期望：%s", got, want)
	}
	// 参数段允许含分隔符：只切前 N 段，尾部原样保留。
	if !strings.HasSuffix(got, "|AAAA|BBB") {
		t.Fatalf("参数段被破坏：%s", got)
	}
}

// TestRedactSegmentCountMismatchDoesNotLeak 确认段数异常时凭据仍被抹掉。
//
// 段数比预期少时凭据会落在别的下标上：只脱敏一个固定下标就会漏。
func TestRedactSegmentCountMismatchDoesNotLeak(t *testing.T) {
	const cred = "0123456789abcdef0123456789abcdef"
	// 0xB8 被截成两段，凭据落在第 1 段而不是第 3 段。
	got := RedactContent("0xB8", "xtle1|"+cred)
	if strings.Contains(got, cred) {
		t.Fatalf("段数异常时凭据泄漏：%s", got)
	}
}
