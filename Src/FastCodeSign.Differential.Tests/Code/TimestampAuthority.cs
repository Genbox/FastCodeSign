using System.Formats.Asn1;
using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Numerics;
using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using System.Security.Cryptography.X509Certificates;
using System.Text;

namespace Genbox.FastCodeSign.Differential.Tests.Code;

/// <summary>
/// A local RFC 3161 timestamp authority on a loopback HTTP port, so Windows (SignerSignEx3) and FastCodeSign timestamp against the same server.
/// It answers deterministically: a fixed time, serial number and policy, an RSA key, and no signing time. The token therefore depends only on the request:
/// its message imprint, its nonce and whether it asks for the certificate (certReq). Two equal requests get byte-identical tokens.
/// </summary>
internal sealed class TimestampAuthority : IDisposable
{
    private const string PolicyOid = "1.3.6.1.4.1.311.3.2.1.999";
    private static readonly Lazy<TimestampAuthority> Lazy = new Lazy<TimestampAuthority>(() => new TimestampAuthority());

    private readonly TcpListener _listener;
    private readonly DateTimeOffset _time;

    private TimestampAuthority()
    {
        DateTimeOffset now = DateTimeOffset.UtcNow;
        _time = new DateTimeOffset(now.Year, now.Month, now.Day, now.Hour, now.Minute, now.Second, TimeSpan.Zero);

        using RSA key = RSA.Create(2048);
        CertificateRequest request = new CertificateRequest("CN=FastCodeSign Differential Timestamp Authority", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([new Oid("1.3.6.1.5.5.7.3.8")], true));
        request.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(request.PublicKey, false));

        // The signing certificates are valid from one day ago, so the timestamp is inside their validity too
        Certificate = request.CreateSelfSigned(now.AddDays(-2), now.AddYears(1));

        _listener = new TcpListener(IPAddress.Loopback, 0);
        _listener.Start();
        Url = new Uri($"http://127.0.0.1:{((IPEndPoint)_listener.LocalEndpoint).Port}/");
        new Thread(Accept) { IsBackground = true, Name = "Timestamp authority" }.Start();
        AppDomain.CurrentDomain.ProcessExit += (_, _) => Dispose();
    }

    internal static TimestampAuthority Instance => Lazy.Value;

    internal Uri Url { get; }

    /// <summary>The time in every timestamp: when the authority started, to the second.</summary>
    internal DateTimeOffset Time => _time;

    /// <summary>The self-signed TSA certificate. Verifiers must trust it as a root.</summary>
    internal X509Certificate2 Certificate { get; }

    public void Dispose()
    {
        _listener.Dispose();
        Certificate.Dispose();
    }

    /// <summary>
    /// Serves until the process exits. Each connection carries one request and is closed after the response. Requests are handled one at a time:
    /// they are small and local, and a timeout keeps a stalled client from blocking the others for long.
    /// </summary>
    private void Accept()
    {
        while (true)
        {
            try
            {
                using TcpClient client = _listener.AcceptTcpClient();
                client.ReceiveTimeout = 10_000;
                client.SendTimeout = 10_000;
                Handle(client);
            }
            catch (SocketException)
            {
                return; // The listener was stopped
            }
            catch (ObjectDisposedException)
            {
                return;
            }
        }
    }

    private void Handle(TcpClient client)
    {
        using NetworkStream stream = client.GetStream();

        try
        {
            // An RFC 3161 request is DER, which starts with 0x30. A legacy Authenticode request is base64, which then starts with "M".
            byte[] body = ReadRequest(stream);
            bool legacy = body is [(byte)'M', ..];
            byte[] response = legacy ? CreateLegacyResponse(body) : CreateResponse(body);
            stream.Write(Encoding.ASCII.GetBytes($"HTTP/1.1 200 OK\r\nContent-Type: {(legacy ? "application/octet-stream" : "application/timestamp-reply")}\r\nContent-Length: {response.Length.ToString(CultureInfo.InvariantCulture)}\r\nConnection: close\r\n\r\n"));
            stream.Write(response);
        }
        catch (Exception ex) when (ex is IOException or InvalidDataException or CryptographicException or AsnContentException or FormatException)
        {
            stream.Write("HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"u8);
        }
    }

    /// <summary>Reads one HTTP request and returns its body. Supports Content-Length and chunked bodies, and answers Expect: 100-continue.</summary>
    private static byte[] ReadRequest(NetworkStream stream)
    {
        using MemoryStream data = new MemoryStream();
        byte[] chunk = new byte[8192];

        bool Fill(int needed)
        {
            while (data.Length < needed)
            {
                int read = stream.Read(chunk);
                if (read == 0)
                    return false;

                data.Write(chunk.AsSpan(0, read));
            }

            return true;
        }

        int headerEnd;

        while ((headerEnd = IndexOf(data, "\r\n\r\n"u8, 0)) < 0)
        {
            if (!Fill((int)data.Length + 1))
                throw new InvalidDataException("The connection closed before the request headers ended.");
        }

        string[] headers = Encoding.ASCII.GetString(data.GetBuffer(), 0, headerEnd).Split("\r\n");
        string? Header(string name) => headers.Skip(1).Select(x => x.Split(':', 2)).Where(x => x.Length == 2 && x[0].Trim().Equals(name, StringComparison.OrdinalIgnoreCase)).Select(x => x[1].Trim()).FirstOrDefault();

        if (string.Equals(Header("Expect"), "100-continue", StringComparison.OrdinalIgnoreCase))
            stream.Write("HTTP/1.1 100 Continue\r\n\r\n"u8);

        int position = headerEnd + 4;

        if (!string.Equals(Header("Transfer-Encoding"), "chunked", StringComparison.OrdinalIgnoreCase))
        {
            int length = int.Parse(Header("Content-Length") ?? throw new InvalidDataException("The request has no Content-Length."), CultureInfo.InvariantCulture);
            if (!Fill(position + length))
                throw new InvalidDataException("The body ended early.");

            return data.GetBuffer().AsSpan(position, length).ToArray();
        }

        using MemoryStream body = new MemoryStream();

        while (true)
        {
            int lineEnd;

            while ((lineEnd = IndexOf(data, "\r\n"u8, position)) < 0)
            {
                if (!Fill((int)data.Length + 1))
                    throw new InvalidDataException("The chunked body ended early.");
            }

            int size = int.Parse(Encoding.ASCII.GetString(data.GetBuffer(), position, lineEnd - position).Split(';')[0], NumberStyles.HexNumber, CultureInfo.InvariantCulture);
            position = lineEnd + 2;

            if (size == 0)
                return body.ToArray();

            if (!Fill(position + size + 2))
                throw new InvalidDataException("The chunked body ended early.");

            body.Write(data.GetBuffer().AsSpan(position, size));
            position += size + 2;
        }
    }

    private static int IndexOf(MemoryStream stream, ReadOnlySpan<byte> value, int start)
    {
        int index = stream.GetBuffer().AsSpan(start, (int)stream.Length - start).IndexOf(value);
        return index < 0 ? -1 : index + start;
    }

    /// <summary>
    /// Re-encodes a TimeStampReq in DER. codesign encodes certReq TRUE as 0x01, which BER allows but DER does not, and .NET decodes requests as DER only.
    /// TimeStampReq ::= SEQUENCE { version, messageImprint, reqPolicy OID OPTIONAL, nonce INTEGER OPTIONAL, certReq BOOLEAN DEFAULT FALSE, extensions [0] OPTIONAL }
    /// </summary>
    private static byte[] ToDer(byte[] request)
    {
        AsnReader outer = new AsnReader(request, AsnEncodingRules.BER);
        AsnReader sequence = outer.ReadSequence();
        outer.ThrowIfNotEmpty();

        AsnWriter writer = new AsnWriter(AsnEncodingRules.DER);

        using (writer.PushSequence())
        {
            writer.WriteInteger(sequence.ReadInteger());
            writer.WriteEncodedValue(sequence.ReadEncodedValue().Span);

            if (sequence.HasData && sequence.PeekTag().HasSameClassAndValue(Asn1Tag.ObjectIdentifier))
                writer.WriteObjectIdentifier(sequence.ReadObjectIdentifier());

            if (sequence.HasData && sequence.PeekTag().HasSameClassAndValue(Asn1Tag.Integer))
                writer.WriteInteger(sequence.ReadIntegerBytes().Span);

            if (sequence.HasData && sequence.PeekTag().HasSameClassAndValue(Asn1Tag.Boolean) && sequence.ReadBoolean())
                writer.WriteBoolean(true); // FALSE is the default, which DER leaves out

            if (sequence.HasData)
                writer.WriteEncodedValue(sequence.ReadEncodedValue().Span);

            sequence.ThrowIfNotEmpty();
        }

        return writer.Encode();
    }

    /// <summary>
    /// Microsoft's legacy Authenticode timestamp protocol (signtool /t). The body is the base64 of
    /// TimeStampRequest ::= SEQUENCE { countersignatureType OBJECT IDENTIFIER (1.3.6.1.4.1.311.3.2.1), attributes OPTIONAL, content ContentInfo },
    /// whose content is the signature value to countersign. The reply is the base64 of a PKCS #7 SignedData over the same bytes, signed at <see cref="Time" />;
    /// Windows moves its signer into the signature as a PKCS #9 countersignature (1.2.840.113549.1.9.6).
    /// </summary>
    private byte[] CreateLegacyResponse(byte[] body)
    {
        // Windows ends the base64 with CRLF and a NUL
        AsnReader outer = new AsnReader(Convert.FromBase64String(Encoding.ASCII.GetString(body).TrimEnd('\0')), AsnEncodingRules.BER);
        AsnReader request = outer.ReadSequence();

        if (request.ReadObjectIdentifier() != "1.3.6.1.4.1.311.3.2.1")
            throw new InvalidDataException("The request is not for an Authenticode countersignature.");

        // Skip the attributes
        while (request.HasData && !request.PeekTag().HasSameClassAndValue(Asn1Tag.Sequence))
            request.ReadEncodedValue();

        AsnReader content = request.ReadSequence();
        if (content.ReadObjectIdentifier() != "1.2.840.113549.1.7.1")
            throw new InvalidDataException("The request content is not data.");

        byte[] signature = content.ReadSequence(new Asn1Tag(TagClass.ContextSpecific, 0, true)).ReadOctetString();

        CmsSigner signer = new CmsSigner(SubjectIdentifierType.IssuerAndSerialNumber, Certificate)
        {
            DigestAlgorithm = new Oid("2.16.840.1.101.3.4.2.1"),
            IncludeOption = X509IncludeOption.EndCertOnly
        };

        signer.SignedAttributes.Add(new Pkcs9SigningTime(_time.UtcDateTime));

        SignedCms reply = new SignedCms(new ContentInfo(signature));
        reply.ComputeSignature(signer, true);
        return Encoding.ASCII.GetBytes(Convert.ToBase64String(reply.Encode()));
    }

    private byte[] CreateResponse(byte[] encodedRequest)
    {
        encodedRequest = ToDer(encodedRequest);

        if (!Rfc3161TimestampRequest.TryDecode(encodedRequest, out Rfc3161TimestampRequest? request, out int consumed) || consumed != encodedRequest.Length)
            throw new InvalidDataException("The body is not a TimeStampReq.");

        ReadOnlyMemory<byte>? nonce = request.GetNonce();

        // RFC 3161 section 2.4.2: the policy is the requested one when the TSA accepts it. codesign requests 1.2.3.4.5.6, FastCodeSign and Windows request none.
        Rfc3161TimestampTokenInfo info = new Rfc3161TimestampTokenInfo(request.RequestedPolicyId ?? new Oid(PolicyOid), request.HashAlgorithmId, request.GetMessageHash(), BigInteger.One.ToByteArray(), _time, nonce: nonce);

        // ESS signing-certificate-v2 (RFC 5035) with the default SHA-256 hash algorithm, which RFC 3161 requires in the token
        AsnWriter ess = new AsnWriter(AsnEncodingRules.DER);
        using (ess.PushSequence())
        using (ess.PushSequence())
        using (ess.PushSequence())
            ess.WriteOctetString(SHA256.HashData(Certificate.RawData));

        CmsSigner signer = new CmsSigner(SubjectIdentifierType.IssuerAndSerialNumber, Certificate)
        {
            DigestAlgorithm = new Oid("2.16.840.1.101.3.4.2.1"),

            // RFC 3161 section 2.4.1: the certificate is included only when the request asks for it
            IncludeOption = request.RequestSignerCertificate ? X509IncludeOption.EndCertOnly : X509IncludeOption.None
        };

        signer.SignedAttributes.Add(new AsnEncodedData("1.2.840.113549.1.9.16.2.47", ess.Encode()));

        SignedCms token = new SignedCms(new ContentInfo(new Oid("1.2.840.113549.1.9.16.1.4"), info.Encode()));
        token.ComputeSignature(signer, true);

        AsnWriter writer = new AsnWriter(AsnEncodingRules.DER);

        using (writer.PushSequence())
        {
            using (writer.PushSequence())
                writer.WriteInteger(0); // granted

            writer.WriteEncodedValue(token.Encode());
        }

        return writer.Encode();
    }
}