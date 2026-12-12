package codec

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"encoding/base64"
	"net/url"
)

// middleAny 先按补零标记找，找不到再按 BigInteger（不补零）标记找。
// 后者用于兼容哥斯拉 JSP/C# 马在 md5 以 0 开头时的上游 bug。
func middleAny(resp []byte, pass, key string, upper bool) ([]byte, error) {
	l, r := bounds(pass, key, upper)
	if mid, err := middle(resp, l, r); err == nil {
		return mid, nil
	}
	l, r = boundsBig(pass, key, upper)
	if l == "" {
		return nil, ErrMarkerNotFound
	}
	return middle(resp, l, r)
}

// ECB 模式在 Go 标准库没有现成实现，这里手写（Java 的 "AES" 默认即 AES/ECB/PKCS5Padding）。
type ecb struct{ b cipher.Block }

func (e ecb) BlockSize() int { return e.b.BlockSize() }

func (e ecb) Encrypt(dst, src []byte) {
	bs := e.b.BlockSize()
	for i := 0; i < len(src); i += bs {
		e.b.Encrypt(dst[i:i+bs], src[i:i+bs])
	}
}

func (e ecb) Decrypt(dst, src []byte) {
	bs := e.b.BlockSize()
	for i := 0; i < len(src); i += bs {
		e.b.Decrypt(dst[i:i+bs], src[i:i+bs])
	}
}

func pkcs5Pad(data []byte, bs int) []byte {
	n := bs - len(data)%bs
	return append(data, bytes.Repeat([]byte{byte(n)}, n)...)
}

func pkcs5Unpad(data []byte) ([]byte, error) {
	if len(data) == 0 || len(data)%16 != 0 {
		return nil, errBadCipher
	}
	n := int(data[len(data)-1])
	if n == 0 || n > 16 || n > len(data) {
		return nil, errBadCipher
	}
	return data[:len(data)-n], nil
}

var errBadCipher = errStr("密文长度/填充非法（密钥不对或马未正常工作）")

type errStr string

func (e errStr) Error() string { return string(e) }

// ---------------------------------------------------------------- JAVA_AES_BASE64

// JavaAESBase64 对应 shells/cryptions/JavaAes/JavaAesBase64.java
//
//	AES/ECB/PKCS5Padding, key = md5(secretKey)[0:16] 的原始字节
//	body   = pass=urlencode(base64(ct))
//	marker = md5(pass + key16) 前/后 16 位，**大写**
type JavaAESBase64 struct {
	pass string
	key  []byte
}

func (c JavaAESBase64) Name() string { return "JAVA_AES_BASE64" }
func (c JavaAESBase64) Wraps() bool  { return true }
func (c JavaAESBase64) ContentType() string {
	return "application/x-www-form-urlencoded"
}

func (c JavaAESBase64) block() (cipher.Block, error) { return aes.NewCipher(c.key) }

func (c JavaAESBase64) Encode(plain []byte) ([]byte, error) {
	b, err := c.block()
	if err != nil {
		return nil, err
	}
	ct := make([]byte, len(plain)+16)
	mode := ecb{b}
	pt := pkcs5Pad(plain, b.BlockSize())
	ct = ct[:len(pt)]
	mode.Encrypt(ct, pt)
	return []byte(c.pass + "=" + url.QueryEscape(base64.StdEncoding.EncodeToString(ct))), nil
}

func (c JavaAESBase64) Decode(resp []byte) ([]byte, error) {
	mid, err := middleAny(resp, c.pass, string(c.key), true)
	if err != nil {
		return nil, err
	}
	raw, err := decodeBase64Tolerant(string(mid))
	if err != nil {
		return nil, err
	}
	return decryptECB(c.key, raw)
}

func decryptECB(key, ct []byte) ([]byte, error) {
	b, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	if len(ct) == 0 || len(ct)%16 != 0 {
		return nil, errBadCipher
	}
	pt := make([]byte, len(ct))
	ecb{b}.Decrypt(pt, ct)
	return pkcs5Unpad(pt)
}

// ---------------------------------------------------------------- JAVA_AES_RAW

// JavaAESRaw 对应 JavaAesRaw.java：body 为裸密文，无 base64、无标记。
type JavaAESRaw struct{ JavaAESBase64 }

func (c JavaAESRaw) Name() string { return "JAVA_AES_RAW" }
func (c JavaAESRaw) Wraps() bool  { return true }

// ContentType 返回空串：RAW 变体的 body 是裸密文，不能声明成表单。
func (c JavaAESRaw) ContentType() string { return "" }

func (c JavaAESRaw) Encode(plain []byte) ([]byte, error) {
	b, err := c.block()
	if err != nil {
		return nil, err
	}
	pt := pkcs5Pad(plain, b.BlockSize())
	ct := make([]byte, len(pt))
	ecb{b}.Encrypt(ct, pt)
	return ct, nil
}

// Decode 先按 trim 后的 body 解（容忍服务端多打的换行），失败再回退原样：
// 密文本身可能以空白字节开头/结尾，trim 会削掉块边界。
func (c JavaAESRaw) Decode(resp []byte) ([]byte, error) {
	if pt, err := decryptECB(c.key, trimSpace(resp)); err == nil {
		return pt, nil
	}
	return decryptECB(c.key, resp)
}

// ---------------------------------------------------------------- CSHAP_AES_*

// CSharpAESBase64 对应 CShapAesBase64.java：AES/CBC/PKCS5Padding，key 与 IV 相同。
type CSharpAESBase64 struct {
	pass string
	key  []byte
}

func (c CSharpAESBase64) Name() string { return "CSHAP_AES_BASE64" }
func (c CSharpAESBase64) Wraps() bool  { return true }
func (c CSharpAESBase64) ContentType() string {
	return "application/x-www-form-urlencoded"
}

func (c CSharpAESBase64) Encode(plain []byte) ([]byte, error) {
	b, err := aes.NewCipher(c.key)
	if err != nil {
		return nil, err
	}
	pt := pkcs5Pad(plain, b.BlockSize())
	ct := make([]byte, len(pt))
	cipher.NewCBCEncrypter(b, c.key).CryptBlocks(ct, pt)
	return []byte(c.pass + "=" + url.QueryEscape(base64.StdEncoding.EncodeToString(ct))), nil
}

func (c CSharpAESBase64) Decode(resp []byte) ([]byte, error) {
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

func decryptCBC(key, ct []byte) ([]byte, error) {
	b, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	if len(ct) == 0 || len(ct)%16 != 0 {
		return nil, errBadCipher
	}
	pt := make([]byte, len(ct))
	cipher.NewCBCDecrypter(b, key).CryptBlocks(pt, ct)
	return pkcs5Unpad(pt)
}

// CSharpAESRaw 对应 CShapAesRaw.java。
type CSharpAESRaw struct{ CSharpAESBase64 }

func (c CSharpAESRaw) Name() string { return "CSHAP_AES_RAW" }
func (c CSharpAESRaw) Wraps() bool  { return true }

// ContentType 返回空串：RAW 变体读原始流，声明表单会让 ASP.NET 提前吃掉 body。
func (c CSharpAESRaw) ContentType() string { return "" }

func (c CSharpAESRaw) Encode(plain []byte) ([]byte, error) {
	b, err := aes.NewCipher(c.key)
	if err != nil {
		return nil, err
	}
	pt := pkcs5Pad(plain, b.BlockSize())
	ct := make([]byte, len(pt))
	cipher.NewCBCEncrypter(b, c.key).CryptBlocks(ct, pt)
	return ct, nil
}

// Decode 同 JavaAESRaw：先 trim 后原样回退，避免密文首尾空白字节被误删。
func (c CSharpAESRaw) Decode(resp []byte) ([]byte, error) {
	if pt, err := decryptCBC(c.key, trimSpace(resp)); err == nil {
		return pt, nil
	}
	return decryptCBC(c.key, resp)
}
