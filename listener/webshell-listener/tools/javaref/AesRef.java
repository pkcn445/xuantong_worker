import javax.crypto.Cipher;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.security.MessageDigest;
import java.util.Base64;

/** 参考实现：完全照搬 godzilla 的 JavaAesBase64 / CShapAesBase64 参数，用于交叉验证 Go 端。 */
public class AesRef {
    static String md5(String s) throws Exception {
        MessageDigest m = MessageDigest.getInstance("MD5");
        byte[] d = m.digest(s.getBytes());
        StringBuilder sb = new StringBuilder();
        for (byte b : d) {
            String h = Integer.toHexString(b & 0xFF);
            sb.append(h.length() == 1 ? "0" + h : h);
        }
        return sb.toString();
    }

    public static void main(String[] args) throws Exception {
        String secretKey = args.length > 0 ? args[0] : "CHANGE_ME_KEY";
        String plain = args.length > 1 ? args[1] : "methodName";
        String key = md5(secretKey).substring(0, 16);
        byte[] pt = plain.getBytes();

        // JAVA_AES_BASE64: AES/ECB/PKCS5Padding, key only
        Cipher ecb = Cipher.getInstance("AES");
        ecb.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key.getBytes(), "AES"));
        System.out.println("JAVA_AES_BASE64 " + Base64.getEncoder().encodeToString(ecb.doFinal(pt)));

        // CSHAP_AES_BASE64: AES/CBC/PKCS5Padding, key = iv
        Cipher cbc = Cipher.getInstance("AES/CBC/PKCS5Padding");
        cbc.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key.getBytes(), "AES"), new IvParameterSpec(key.getBytes()));
        System.out.println("CSHAP_AES_BASE64 " + Base64.getEncoder().encodeToString(cbc.doFinal(pt)));

        System.out.println("KEY16 " + key);
    }
}
