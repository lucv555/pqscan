using System.Security.Cryptography;
using System.Security.Authentication;

public class Seguranca
{
    public void Exemplos()
    {
        using var rsa = RSA.Create(1024);
        using var ecdsa = ECDsa.Create();
        using var md5 = MD5.Create();
        using var sha1 = SHA1.Create();
        var des = new DESCryptoServiceProvider();
        var proto = SslProtocols.Tls11;
    }
}
