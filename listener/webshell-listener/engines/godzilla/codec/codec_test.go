package codec

import (
	"bytes"
	"fmt"
	"net/url"
	"strings"
	"testing"

	"xuantong/webshelllistener/engines/godzilla/param"
)

const (
	testPass   = "pass"
	testSecret = "CHANGE_ME_KEY"
)

// 参考值由 tools/javaref/AesRef.java（JDK 21，完全照搬哥斯拉的 Cipher 参数）按
// secretKey=CHANGE_ME_KEY、plain=methodName 算出；换测试密钥时同步重跑该参考实现。
const (
	wantJavaAES  = "r4yfHFb54Em1Cg05muRlgw=="
	wantCshapAES = "ErtouE6n8sum+Bj0lVDbXA=="
)

// bodyCT 从 "pass=<urlenc base64>" 形状的 body 中取出密文 base64。
func bodyCT(t *testing.T, body []byte) string {
	t.Helper()
	parts := strings.SplitN(string(body), "=", 2)
	if len(parts) != 2 {
		t.Fatalf("body 格式不对: %q", body)
	}
	dec, err := url.QueryUnescape(parts[1])
	if err != nil {
		t.Fatalf("urldecode 失败: %v", err)
	}
	return dec
}

func TestJavaAESMatchesJavaReference(t *testing.T) {
	c := JavaAESBase64{pass: testPass, key: []byte(key16(testSecret))}
	body, err := c.Encode([]byte("methodName"))
	if err != nil {
		t.Fatal(err)
	}
	if got := bodyCT(t, body); got != wantJavaAES {
		t.Fatalf("JAVA_AES_BASE64 密文不匹配\n got=%s\nwant=%s", got, wantJavaAES)
	}
}

func TestCSharpAESMatchesJavaReference(t *testing.T) {
	c := CSharpAESBase64{pass: testPass, key: []byte(key16(testSecret))}
	body, err := c.Encode([]byte("methodName"))
	if err != nil {
		t.Fatal(err)
	}
	if got := bodyCT(t, body); got != wantCshapAES {
		t.Fatalf("CSHAP_AES_BASE64 密文不匹配\n got=%s\nwant=%s", got, wantCshapAES)
	}
}

// TestRoundTrip 覆盖所有加密器的自洽性（编码后再解码应还原明文）。
func TestRoundTrip(t *testing.T) {
	names := Names()
	if len(names) == 0 {
		t.Fatal("没有注册任何加密器")
	}
	plain := param.Marshal(map[string][]byte{
		"methodName": []byte("getBasicsInfo"),
		"dirName":    []byte("/var/www"),
	})

	for _, name := range names {
		name := name
		t.Run(name, func(t *testing.T) {
			c, err := New(name, testPass, testSecret)
			if err != nil {
				t.Fatal(err)
			}
			body, err := c.Encode(plain)
			if err != nil {
				t.Fatalf("encode: %v", err)
			}
			// 模拟服务端：把密文原样回显（BASE64 系套上左右标记，RAW 系直接回）
			var resp []byte
			if isRaw(name) {
				resp = body
			} else if name == "CSHAP_EVAL_AES_BASE64" {
				l, r := bounds(testSecret, string([]byte(key16(testSecret))), true)
				resp = []byte("xx" + l + formValue(t, body, testSecret) + r + "yy")
			} else if strings.HasPrefix(name, "ASP_") {
				var l, r, ct string
				if name == "ASP_EVAL_BASE64" {
					innerKey := md5Hex(key16(testSecret))[:16]
					l, r = aspMarks(testSecret, innerKey)
					ct = formValue(t, body, testSecret)
				} else {
					l, r = aspMarks(testPass, string([]byte(key16(testSecret))))
					ct = bodyCT(t, body)
				}
				resp = []byte("<html>x</html>" + l + ct + r + "</html>")
			} else if name == "CSHAP_ASMX_AES_BASE64" {
				// body 是 SOAP XML，密文在 <pass>...</pass> 里且被 URL 编码过
				l, r := bounds(testPass, string([]byte(key16(testSecret))), true)
				xml := string(body)
				open := strings.Index(xml, "<"+testPass+">") + len(testPass) + 2
				closeIdx := strings.Index(xml[open:], "</"+testPass+">")
				if closeIdx >= 0 {
					closeIdx += open
				}
				if open < 0 || closeIdx < 0 {
					t.Fatalf("ASMX body 结构不对: %q", xml)
				}
				enc, err := url.QueryUnescape(xml[open:closeIdx])
				if err != nil {
					t.Fatal(err)
				}
				resp = []byte("xx" + l + enc + r + "yy")
			} else if strings.HasPrefix(name, "JAVA_") || strings.HasPrefix(name, "CSHAP_") {
				l, r := bounds(testPass, string([]byte(key16(testSecret))), true)
				resp = []byte("xx" + l + bodyCT(t, body) + r + "yy")
			} else if name == "PHP_EVAL_XOR_BASE64" {
				l, r := bounds(testSecret, string([]byte(key16(testSecret))), false)
				// 该变体 body 是 "pass=<eval>&<secretKey>=<b64>"，取最后一段
				parts := strings.Split(string(body), "&")
				resp = []byte(l + parts[len(parts)-1][len(testSecret)+1:] + r)
			} else {
				l, r := bounds(testPass, string([]byte(key16(testSecret))), false)
				resp = []byte("xx" + l + bodyCT(t, body) + r + "yy")
			}

			got, err := c.Decode(resp)
			if err != nil {
				t.Fatalf("decode: %v", err)
			}
			if !bytes.Equal(got, plain) {
				t.Fatalf("round-trip 不一致\n got=%q\nwant=%q", got, plain)
			}
		})
	}
}

func isRaw(name string) bool { return strings.HasSuffix(name, "_RAW") }

func TestParamMarshalUnmarshal(t *testing.T) {
	in := map[string][]byte{
		"methodName": []byte("execCommand"),
		"cmdLine":    []byte("whoami && pwd"),
	}
	got := param.Unmarshal(param.Marshal(in))
	if len(got) != len(in) {
		t.Fatalf("参数个数不符: %d != %d", len(got), len(in))
	}
	for k, v := range in {
		if !bytes.Equal(got[k], v) {
			t.Fatalf("%s 不一致: %q != %q", k, got[k], v)
		}
	}
}

// TestJavaAESMarkerLeadingZero 覆盖哥斯拉 JSP 马的上游 bug：
// 服务端用 BigInteger.toString(16) 生成标记、不补前导零；当 md5 以 0 开头时
// 客户端按补零标记去找会失败，必须能自动降级到「不补零」标记。
func TestJavaAESMarkerLeadingZero(t *testing.T) {
	secret := "CHANGE_ME_KEY"
	key := key16(secret)

	// 找一个让 md5(pass+key) 以 '0' 开头的 pass
	pass := ""
	for i := 0; i < 200000; i++ {
		p := fmt.Sprintf("p%d", i)
		if strings.HasPrefix(md5Hex(p+key), "0") {
			pass = p
			break
		}
	}
	if pass == "" {
		t.Skip("没找到前导零样本")
	}
	h := md5BigIntHex(pass, key) // 不补零的形态
	if len(h) != 31 {
		t.Fatalf("样本不是单个前导零: padded=%s bigint=%s", md5Hex(pass+key), h)
	}

	c := JavaAESBase64{pass: pass, key: []byte(key)}
	body, err := c.Encode([]byte("methodName"))
	if err != nil {
		t.Fatal(err)
	}
	ct := bodyCT(t, body)

	// 造服务端响应：标记用「不补零」的那种
	l, r := boundsBig(pass, key, true)
	resp := []byte("<html>x</html>" + l + ct + r + "tail")

	out, err := c.Decode(resp)
	if err != nil {
		t.Fatalf("补零兜底失败: %v", err)
	}
	if string(out) != "methodName" {
		t.Fatalf("解出内容不对: %q", out)
	}
	t.Logf("样本 pass=%s md5=%s（31 位，已兜底）", pass, h)
}

// formValue 从 form body 里取指定 key 的值（已 urldecode 的 base64 串）。
func formValue(t *testing.T, body []byte, key string) string {
	t.Helper()
	for _, kv := range strings.Split(string(body), "&") {
		i := strings.Index(kv, "=")
		if i < 0 || kv[:i] != key {
			continue
		}
		v, err := url.QueryUnescape(kv[i+1:])
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	t.Fatalf("body 里没有 %s: %q", key, body)
	return ""
}
