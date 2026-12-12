package codec

func init() {
	register([]string{"PHP_XOR_BASE64"}, func(pass, secretKey string) Codec {
		return PHPXorBase64{newPHP(pass, secretKey)}
	})
	register([]string{"PHP_XOR_RAW"}, func(pass, secretKey string) Codec {
		return PHPXorRaw{newPHP(pass, secretKey)}
	})
	register([]string{"PHP_EVAL_XOR_BASE64"}, func(pass, secretKey string) Codec {
		return newPHPEvalXor(pass, secretKey)
	})
	register([]string{"JAVA_AES_BASE64"}, func(pass, secretKey string) Codec {
		return JavaAESBase64{pass: pass, key: []byte(key16(secretKey))}
	})
	register([]string{"JAVA_AES_RAW"}, func(pass, secretKey string) Codec {
		return JavaAESRaw{JavaAESBase64{pass: pass, key: []byte(key16(secretKey))}}
	})
	register([]string{"CSHAP_AES_BASE64"}, func(pass, secretKey string) Codec {
		return CSharpAESBase64{pass: pass, key: []byte(key16(secretKey))}
	})
	register([]string{"ASP_BASE64"}, func(pass, secretKey string) Codec {
		return ASPBase64{newASP(pass, secretKey)}
	})
	register([]string{"ASP_XOR_BASE64"}, func(pass, secretKey string) Codec {
		return ASPXorBase64{newASP(pass, secretKey)}
	})
	register([]string{"ASP_RAW"}, func(pass, secretKey string) Codec {
		return ASPRaw{newASP(pass, secretKey)}
	})
	register([]string{"ASP_XOR_RAW"}, func(pass, secretKey string) Codec {
		return ASPXorRaw{newASP(pass, secretKey)}
	})
	register([]string{"ASP_EVAL_BASE64"}, func(pass, secretKey string) Codec {
		return NewASPEval(pass, secretKey)
	})
	register([]string{"CSHAP_EVAL_AES_BASE64"}, func(pass, secretKey string) Codec {
		return NewCSharpEval(pass, secretKey)
	})
	register([]string{"CSHAP_ASMX_AES_BASE64"}, func(pass, secretKey string) Codec {
		return NewCSharpASMX(pass, secretKey)
	})
	register([]string{"CSHAP_AES_RAW"}, func(pass, secretKey string) Codec {
		return CSharpAESRaw{CSharpAESBase64{pass: pass, key: []byte(key16(secretKey))}}
	})
}
