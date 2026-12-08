using System;
using System.IO;
using System.Security.Cryptography;
using System.Text;

class Program
{
    static string Folder => AppContext.BaseDirectory;
    static string Keys => Path.Combine(Folder, "keys");
    static string Pub => Path.Combine(Keys, "public.pem");
    static string Pri => Path.Combine(Keys, "private.pem");

    static void Main()
    {
        Directory.CreateDirectory(Keys);

        if (!File.Exists(Pub) || !File.Exists(Pri))
            MakeKeys();

        Console.WriteLine("1 = EncryptAll");
        Console.WriteLine("2 = DecryptAll");
        Console.Write("1 or 2 ");

        string c = Console.ReadLine() ?? "";

        if (c == "1") EncryptAll();
        else if (c == "2") DecryptAll();

        Console.WriteLine("OK");
        Console.ReadLine();
    }
    static void MakeKeys()
    {
        using RSA r = RSA.Create(2048);

        File.WriteAllText(
            Pub,
            r.ExportSubjectPublicKeyInfoPem());

        File.WriteAllText(
            Pri,
            r.ExportPkcs8PrivateKeyPem());
    }

    static void EncryptAll()
    {
        foreach (string f in Directory.GetFiles(
            Folder,
            "*",
            SearchOption.AllDirectories))
        {
            if (f.EndsWith(".enc",
                    StringComparison.OrdinalIgnoreCase) ||
                f.StartsWith(
                    Keys + Path.DirectorySeparatorChar,
                    StringComparison.OrdinalIgnoreCase) ||
                Path.GetFullPath(f) ==
                Path.GetFullPath(
                    Environment.ProcessPath ?? ""))
                continue;

            try
            {
                Encrypt(f);
                File.Delete(f);
            }
            catch
            {
            }
        }
    }
    static void Encrypt(string f)
    {
        byte[] data = File.ReadAllBytes(f);
        byte[] key = RandomNumberGenerator.GetBytes(32);
        byte[] nonce = RandomNumberGenerator.GetBytes(12);
        byte[] tag = new byte[16];
        byte[] enc = new byte[data.Length];

        using (AesGcm a = new AesGcm(key, 16))
            a.Encrypt(nonce, data, enc, tag);

        using RSA r = RSA.Create();
        r.ImportFromPem(File.ReadAllText(Pub));

        byte[] ek =
            r.Encrypt(key, RSAEncryptionPadding.OaepSHA256);

        using BinaryWriter w =
            new BinaryWriter(File.Create(f + ".enc"));

        w.Write(Encoding.ASCII.GetBytes("MYENC01"));
        w.Write((byte)1);
        w.Write(nonce);
        w.Write(tag);
        w.Write(ek.Length);
        w.Write(ek);
        w.Write(enc.Length);
        w.Write(enc);
    }
    static void DecryptAll()
    {
        foreach (string f in Directory.GetFiles(
            Folder,
            "*.enc",
            SearchOption.AllDirectories))
        {
            try
            {
                Decrypt(f);
                File.Delete(f);
            }
            catch
            {
            }
        }
    }
    static void Decrypt(string f)
    {
        using BinaryReader r =
            new BinaryReader(File.OpenRead(f));

        if (Encoding.ASCII.GetString(
                r.ReadBytes(7)) != "MYENC01")
            throw new Exception("");

        if (r.ReadByte() != 1)
            throw new Exception("");

        byte[] nonce = r.ReadBytes(12);
        byte[] tag = r.ReadBytes(16);
        byte[] ek = r.ReadBytes(r.ReadInt32());
        byte[] enc = r.ReadBytes(r.ReadInt32());

        using RSA rsa = RSA.Create();

        rsa.ImportFromPem(
            File.ReadAllText(Pri));

        byte[] key =
            rsa.Decrypt(
                ek,
                RSAEncryptionPadding.OaepSHA256);

        byte[] data = new byte[enc.Length];

        using (AesGcm a = new AesGcm(key, 16))
            a.Decrypt(nonce, enc, tag, data);

        File.WriteAllBytes(
            f[..^4],
            data);
    }
}