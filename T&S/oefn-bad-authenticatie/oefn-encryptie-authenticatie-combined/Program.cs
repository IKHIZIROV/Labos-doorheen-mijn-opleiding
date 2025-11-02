using System;
using System.Security.Cryptography.Pkcs;
using System.Security.Cryptography.X509Certificates;
using System.Text;

class Program
{
    static void Main()
    {
        // Dummy X509Certificate2 → LAAD ECHT CERT in jouw project
        X509Certificate2 cert = LoadCertificateFromStore();

        const string juisteGebruikersnaam = "admin";

        // Simuleer: opgeslagen encrypted wachtwoord
        string plainWachtwoord = "admin";
        byte[] encryptedWachtwoord = EncryptWithCms(plainWachtwoord, cert);

        Console.Write("Gebruikersnaam: ");
        string gebruiker = Console.ReadLine();

        Console.Write("Wachtwoord: ");
        string wachtwoordIngegeven = Console.ReadLine();

        // Decrypt opgeslagen wachtwoord
        string decryptedWachtwoord = DecryptWithCms(encryptedWachtwoord, cert);

        if (gebruiker == juisteGebruikersnaam && wachtwoordIngegeven == decryptedWachtwoord)
        {
            Console.ForegroundColor = ConsoleColor.Green;
            Console.WriteLine("Inloggen geslaagd!");
        }
        else
        {
            Console.ForegroundColor = ConsoleColor.Red;
            Console.WriteLine("Inloggen mislukt.");
        }

        Console.ResetColor();
        Console.WriteLine("\nDruk op Enter om af te sluiten...");
        Console.ReadLine();
    }

    // Encrypt met X509
    public static byte[] EncryptWithCms(string plainText, X509Certificate2 recipientCert)
    {
        byte[] dataToEncrypt = Encoding.UTF8.GetBytes(plainText);
        ContentInfo contentInfo = new ContentInfo(dataToEncrypt);
        EnvelopedCms cms = new EnvelopedCms(contentInfo);
        CmsRecipient recipient = new CmsRecipient(SubjectIdentifierType.IssuerAndSerialNumber, recipientCert);
        cms.Encrypt(recipient);
        return cms.Encode(); // Versleuteld CMS-bericht
    }

    // Decrypt met X509
    public static string DecryptWithCms(byte[] encryptedData, X509Certificate2 certWithPrivateKey)
    {
        EnvelopedCms cms = new EnvelopedCms();
        cms.Decode(encryptedData);
        cms.Decrypt(new X509Certificate2Collection(certWithPrivateKey));
        return Encoding.UTF8.GetString(cms.ContentInfo.Content); // Oorspronkelijke tekst
    }

    // Dummy: laad cert uit store (voor demo)
    public static X509Certificate2 LoadCertificateFromStore()
    {
        X509Store store = new X509Store(StoreLocation.CurrentUser);
        store.Open(OpenFlags.ReadOnly);

        // Neem EERSTE cert met private key (voor demo) — in praktijk betere filter!
        foreach (var cert in store.Certificates)
        {
            if (cert.HasPrivateKey)
            {
                store.Close();
                return cert;
            }
        }
        store.Close();
        throw new Exception("Geen geschikt certificaat gevonden.");
    }
}