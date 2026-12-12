package codec

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/base64"
	"net/url"
	"strings"

	"xuantong/webshelllistener/engines/godzilla/assets"
)

// HeaderProvider 是可选接口：某些加密器需要额外请求头（ASMX 要 SOAPAction）。
type HeaderProvider interface {
	Headers() map[string]string
}

// CSharpASMX 对应 shells/cryptions/cshapAes/CShapAsmxAesBase64.java
//
// 与 CSHAP_AES_BASE64 的区别：
//   - 算法相同（AES/CBC/PKCS5，key = iv = md5(secretKey)[0:16]），标记也相同（大写、补零）
//   - 但要包一层 SOAP 信封，元素名 = pass，并带 SOAPAction 头
//   - 不套 reqLeft/reqRight（isSendRLData = false）
type CSharpASMX struct {
	pass string
	key  []byte
	xml  string
}

// NewCSharpASMX 构造 ASMX 加密器。
func NewCSharpASMX(pass, secretKey string) CSharpASMX {
	xml := string(assets.CSharpASMXRequestTemplate())
	xml = strings.ReplaceAll(xml, "{pass}", pass)
	return CSharpASMX{pass: pass, key: []byte(key16(secretKey)), xml: xml}
}

func (c CSharpASMX) Name() string { return "CSHAP_ASMX_AES_BASE64" }
func (c CSharpASMX) Wraps() bool  { return false }

func (c CSharpASMX) Headers() map[string]string {
	return map[string]string{
		"Content-Type": "text/xml; charset=utf-8",
		"SOAPAction":   `"http://tempuri.org/` + c.pass + `"`,
	}
}

func (c CSharpASMX) Encode(plain []byte) ([]byte, error) {
	b, err := aes.NewCipher(c.key)
	if err != nil {
		return nil, err
	}
	pt := pkcs5Pad(plain, b.BlockSize())
	ct := make([]byte, len(pt))
	cipher.NewCBCEncrypter(b, c.key).CryptBlocks(ct, pt)
	enc := url.QueryEscape(base64.StdEncoding.EncodeToString(ct))
	return []byte(strings.ReplaceAll(c.xml, "{data}", enc)), nil
}

func (c CSharpASMX) Decode(resp []byte) ([]byte, error) {
	mid, err := middleAny(resp, c.pass, string(c.key), true)
	if err != nil {
		return nil, err
	}
	raw, err := decodeBase64Tolerant(string(mid))
	if err != nil {
		return nil, err
	}
	return decryptCBC(c.key, raw)
}
