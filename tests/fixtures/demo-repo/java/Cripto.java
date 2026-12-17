import java.security.*;
import javax.crypto.*;

public class Cripto {
    public KeyPair gerar() throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(2048);
        return kpg.generateKeyPair();
    }

    public byte[] cifrar(byte[] dados, SecretKey k) throws Exception {
        Cipher c = Cipher.getInstance("AES/ECB/PKCS5Padding");
        c.init(Cipher.ENCRYPT_MODE, k);
        return c.doFinal(dados);
    }

    public byte[] resumo(byte[] dados) throws Exception {
        return MessageDigest.getInstance("MD5").digest(dados);
    }

    public Signature assinador() throws Exception {
        return Signature.getInstance("SHA1withRSA");
    }

    public Cipher legado() throws Exception {
        return Cipher.getInstance("DESede/CBC/PKCS5Padding");
    }
}
