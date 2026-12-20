using System.Formats.Asn1;
using System.Globalization;
using System.Text;
using Genbox.FastCodeSign.MachObjects.Enums;

namespace Genbox.FastCodeSign.MachObjects;

// Dumper: https://github.com/apple-oss-distributions/Security/blob/3dab46a11f45f2ffdbd70e2127cc5a8ce4a1f222/OSX/libsecurity_codesigning/lib/reqdumper.cpp#L137
// Maker: https://github.com/apple-oss-distributions/Security/blob/3dab46a11f45f2ffdbd70e2127cc5a8ce4a1f222/OSX/libsecurity_codesigning/lib/reqmaker.cpp
public abstract class Expr
{
    private static readonly DateTime Epoc = new DateTime(2001, 1, 1, 0, 0, 0, DateTimeKind.Utc);

    public abstract int Size { get; }

    public static Expr False { get; } = new SimpleExpr(ExprOp.False);
    public static Expr True { get; } = new SimpleExpr(ExprOp.True);
    public static Expr AppleAnchor { get; } = new SimpleExpr(ExprOp.AppleAnchor);
    public static Expr TrustedCerts { get; } = new SimpleExpr(ExprOp.TrustedCerts);
    public static Expr AppleGenericAnchor { get; } = new SimpleExpr(ExprOp.AppleGenericAnchor);
    public static Expr Notarized { get; } = new SimpleExpr(ExprOp.Notarized);
    public static Expr LegacyDevId { get; } = new SimpleExpr(ExprOp.LegacyDevId);
    public abstract void Write(Span<byte> buffer);
    public new abstract string ToString();
    public static Expr Ident(string identifier) => new StringExpr(ExprOp.Ident, identifier);

    public static Expr AnchorHash(int certificateIndex, byte[] anchorHash)
    {
        ArgumentNullException.ThrowIfNull(anchorHash);
        return new AnchorHashExpr(certificateIndex, anchorHash);
    }

    public static Expr InfoKeyValue(string field, string matchValue) => new InfoKeyValueExpr(field, Encoding.ASCII.GetBytes(matchValue));

    public static Expr And(Expr left, Expr right)
    {
        ArgumentNullException.ThrowIfNull(left);
        ArgumentNullException.ThrowIfNull(right);
        return new BinaryOperatorExpr(ExprOp.And, left, right);
    }

    public static Expr Or(Expr left, Expr right)
    {
        ArgumentNullException.ThrowIfNull(left);
        ArgumentNullException.ThrowIfNull(right);
        return new BinaryOperatorExpr(ExprOp.Or, left, right);
    }

    public static Expr CdHash(byte[] codeDirectoryHash)
    {
        ArgumentNullException.ThrowIfNull(codeDirectoryHash);

        // The code directory hash a requirement is matched against is always truncated to CS_CDHASH_LEN (20) bytes
        if (codeDirectoryHash.Length != 20)
            throw new ArgumentException("The code directory hash must be 20 bytes.", nameof(codeDirectoryHash));

        return new CdHashExpr(codeDirectoryHash);
    }

    public static Expr Not(Expr inner)
    {
        ArgumentNullException.ThrowIfNull(inner);
        return new UnaryOperatorExpr(ExprOp.Not, inner);
    }

    public static Expr InfoKeyField(string field, MatchOperation matchOperation, string? matchValue = null) => new FieldMatchExpr(ExprOp.InfoKeyField, field, matchOperation, matchValue != null ? Encoding.ASCII.GetBytes(matchValue) : null);
    public static Expr CertField(int certificateIndex, string certificateField, MatchOperation matchOperation, string? matchValue = null) => new CertExpr(ExprOp.CertField, certificateIndex, Encoding.ASCII.GetBytes(certificateField), matchOperation, matchValue != null ? Encoding.ASCII.GetBytes(matchValue) : null);
    public static Expr TrustedCert(int certificateIndex) => new TrustedCertExpr(certificateIndex);
    public static Expr CertGeneric(int certificateIndex, string certificateFieldOid, MatchOperation matchOperation, string? matchValue = null) => new CertExpr(ExprOp.CertGeneric, certificateIndex, GetOidBytes(certificateFieldOid).ToArray(), matchOperation, matchValue != null ? Encoding.ASCII.GetBytes(matchValue) : null);

    public static Expr CertFieldDate(int certificateIndex, string certificateFieldOid, MatchOperation matchOperation, DateTime? timestamp = null)
    {
        if (matchOperation is MatchOperation.Exists or MatchOperation.Absent)
        {
            if (timestamp != null)
                throw new ArgumentException("A timestamp cannot be used with the " + matchOperation + " match operation.", nameof(timestamp));

            return new CertExpr(ExprOp.CertFieldDate, certificateIndex, GetOidBytes(certificateFieldOid).ToArray(), matchOperation, null);
        }

        if (!IsTimestampMatch(matchOperation))
            throw new ArgumentException("The match operation must be a timestamp comparison, Exists or Absent.", nameof(matchOperation));

        if (timestamp == null)
            throw new ArgumentNullException(nameof(timestamp));

        // Timestamps are stored as an int64 of whole seconds since the CFAbsoluteTime epoch (2001-01-01 00:00:00 UTC).
        // Requirement timestamps are absolute UTC times, so a DateTime without a kind is taken as UTC rather than local time.
        DateTime utc = timestamp.Value.Kind == DateTimeKind.Unspecified ? DateTime.SpecifyKind(timestamp.Value, DateTimeKind.Utc) : timestamp.Value.ToUniversalTime();
        byte[] value = new byte[8];
        WriteInt64BigEndian(value, (long)(utc - Epoc).TotalSeconds);
        return new CertExpr(ExprOp.CertFieldDate, certificateIndex, GetOidBytes(certificateFieldOid).ToArray(), matchOperation, value);
    }

    public static Expr EntitlementField(string field, MatchOperation matchOperation, string? matchValue = null) => new FieldMatchExpr(ExprOp.EntitlementField, field, matchOperation, matchValue != null ? Encoding.ASCII.GetBytes(matchValue) : null);
    public static Expr NamedAnchor(string anchorName) => new NamedExpr(ExprOp.NamedAnchor, Encoding.ASCII.GetBytes(anchorName));
    public static Expr NamedCode(string code) => new NamedExpr(ExprOp.NamedCode, Encoding.ASCII.GetBytes(code));
    public static Expr Platform(MachPlatform platform) => new PlatformExpr(platform);

    internal static Expr Decode(ReadOnlySpan<byte> buffer, out int bytesConsumed)
    {
        if (buffer.Length < 4)
            throw new InvalidDataException("Truncated requirement expression.");

        ExprOp op = (ExprOp)ReadUInt32BigEndian(buffer);

        switch (op)
        {
            case ExprOp.False:
            case ExprOp.True:
            case ExprOp.AppleAnchor:
            case ExprOp.TrustedCerts:
            case ExprOp.AppleGenericAnchor:
            case ExprOp.Notarized:
            case ExprOp.LegacyDevId:
                bytesConsumed = 4;
                return new SimpleExpr(op);
            case ExprOp.Ident:
            {
                byte[] value = ReadData(buffer[4..], out int consumed);
                bytesConsumed = 4 + consumed;
                return new StringExpr(op, Encoding.UTF8.GetString(value));
            }
            case ExprOp.And:
            case ExprOp.Or:
            {
                Expr left = Decode(buffer[4..], out int leftSize);
                Expr right = Decode(buffer[(4 + leftSize)..], out int rightSize);
                bytesConsumed = 4 + leftSize + rightSize;
                return new BinaryOperatorExpr(op, left, right);
            }
            case ExprOp.Not:
            {
                Expr inner = Decode(buffer[4..], out int innerSize);
                bytesConsumed = 4 + innerSize;
                return new UnaryOperatorExpr(op, inner);
            }
            case ExprOp.CdHash:
            {
                byte[] hash = ReadData(buffer[4..], out int consumed);
                bytesConsumed = 4 + consumed;
                return new CdHashExpr(hash);
            }
            case ExprOp.AnchorHash:
            {
                EnsureLength(buffer, 12);
                int certificateIndex = ReadInt32BigEndian(buffer[4..]);
                byte[] hash = ReadData(buffer[8..], out int consumed);
                bytesConsumed = 8 + consumed;
                return new AnchorHashExpr(certificateIndex, hash);
            }
            case ExprOp.InfoKeyValue:
            {
                byte[] field = ReadData(buffer[4..], out int fieldSize);
                byte[] value = ReadData(buffer[(4 + fieldSize)..], out int valueSize);
                bytesConsumed = 4 + fieldSize + valueSize;
                return new InfoKeyValueExpr(Encoding.ASCII.GetString(field), value);
            }
            case ExprOp.InfoKeyField:
            case ExprOp.EntitlementField:
            {
                byte[] field = ReadData(buffer[4..], out int fieldSize);
                ReadMatch(buffer[(4 + fieldSize)..], out MatchOperation match, out byte[]? value, out int matchSize);
                bytesConsumed = 4 + fieldSize + matchSize;
                return new FieldMatchExpr(op, Encoding.ASCII.GetString(field), match, value);
            }
            case ExprOp.CertField:
            case ExprOp.CertGeneric:
            case ExprOp.CertPolicy:
            case ExprOp.CertFieldDate:
            {
                EnsureLength(buffer, 12);
                int certificateIndex = ReadInt32BigEndian(buffer[4..]);
                byte[] field = ReadData(buffer[8..], out int fieldSize);
                ReadMatch(buffer[(8 + fieldSize)..], out MatchOperation match, out byte[]? value, out int matchSize);
                bytesConsumed = 8 + fieldSize + matchSize;
                return new CertExpr(op, certificateIndex, field, match, value);
            }
            case ExprOp.TrustedCert:
                EnsureLength(buffer, 8);
                bytesConsumed = 8;
                return new TrustedCertExpr(ReadInt32BigEndian(buffer[4..]));
            case ExprOp.NamedAnchor:
            case ExprOp.NamedCode:
            {
                byte[] name = ReadData(buffer[4..], out int consumed);
                bytesConsumed = 4 + consumed;
                return new NamedExpr(op, name);
            }
            case ExprOp.Platform:
                EnsureLength(buffer, 8);
                bytesConsumed = 8;
                return new PlatformExpr((MachPlatform)ReadUInt32BigEndian(buffer[4..]));
            default:
                throw new InvalidDataException($"Unsupported requirement expression operation: {op}.");
        }
    }

    private static byte[] ReadData(ReadOnlySpan<byte> buffer, out int bytesConsumed)
    {
        EnsureLength(buffer, 4);
        int length = ReadInt32BigEndian(buffer);
        if (length < 0)
            throw new InvalidDataException("Invalid requirement expression data length.");

        int alignedLength = Align(length, 4);
        EnsureLength(buffer, 4 + alignedLength);
        bytesConsumed = 4 + alignedLength;
        return buffer.Slice(4, length).ToArray();
    }

    private static void ReadMatch(ReadOnlySpan<byte> buffer, out MatchOperation operation, out byte[]? value, out int bytesConsumed)
    {
        EnsureLength(buffer, 4);
        operation = (MatchOperation)ReadUInt32BigEndian(buffer);
        if (!Enum.IsDefined(operation))
            throw new InvalidDataException($"Unsupported requirement match operation: {operation}.");

        if (operation is MatchOperation.Exists or MatchOperation.Absent)
        {
            value = null;
            bytesConsumed = 4;
            return;
        }

        // Timestamp comparisons store a raw int64 instead of length-prefixed data (Reader::getAbsoluteTime)
        if (IsTimestampMatch(operation))
        {
            EnsureLength(buffer, 12);
            value = buffer.Slice(4, 8).ToArray();
            bytesConsumed = 12;
            return;
        }

        value = ReadData(buffer[4..], out int valueSize);
        bytesConsumed = 4 + valueSize;
    }

    private static bool IsTimestampMatch(MatchOperation operation) => operation is MatchOperation.On or MatchOperation.Before or MatchOperation.After or MatchOperation.OnOrBefore or MatchOperation.OnOrAfter;

    private static void EnsureLength(ReadOnlySpan<byte> buffer, int requiredLength)
    {
        if (buffer.Length < requiredLength)
            throw new InvalidDataException("Truncated requirement expression.");
    }

    private static ReadOnlySpan<byte> GetData(ReadOnlySpan<byte> expr)
    {
        if (expr.Length < 8)
            throw new InvalidDataException("Truncated expression.");

        int length = ReadInt32BigEndian(expr[4..]);
        if (length < 0 || expr.Length < 8 + length)
            throw new InvalidDataException("Invalid expression length.");

        return expr.Slice(8, length);
    }

    private static ReadOnlySpan<byte> GetMatchData(ReadOnlySpan<byte> expr, MatchOperation matchOperation)
    {
        if (matchOperation != MatchOperation.Exists && matchOperation != MatchOperation.Absent)
            return GetData(expr);

        return ReadOnlySpan<byte>.Empty;
    }

    private static ReadOnlySpan<byte> GetOidBytes(string oid)
    {
        AsnWriter asnWriter = new AsnWriter(AsnEncodingRules.DER);
        asnWriter.WriteObjectIdentifier(oid);
        return asnWriter.Encode().AsSpan(2);
    }

    private static string BinaryValueToString(byte[] bytes) => $"0x{Convert.ToHexStringLower(bytes)}";

    private static string ValueToString(byte[] bytes)
    {
        bool isPrintable = Array.TrueForAll(bytes, c => !char.IsControl((char)c) && char.IsAscii((char)c));

        if (!isPrintable)
            return BinaryValueToString(bytes);

        bool needQuoting = bytes.Length == 0 || char.IsDigit((char)bytes[0]) || Array.Exists(bytes, c => !char.IsLetterOrDigit((char)c));

        if (!needQuoting)
            return Encoding.ASCII.GetString(bytes);

        StringBuilder sb = new StringBuilder();
        sb.Append('"');

        foreach (byte c in bytes)
        {
            if (c is (byte)'\\' or (byte)'"')
                sb.Append('\\');

            sb.Append((char)c);
        }

        sb.Append('"');
        return sb.ToString();
    }

    private static string CertificateSlotToString(int slot) => slot switch
    {
        0 => "leaf",
        -1 => "root",
        _ => slot.ToString(NumberFormatInfo.InvariantInfo)
    };

    private sealed class SimpleExpr(ExprOp op) : Expr
    {
        public override int Size => 4;

        public override void Write(Span<byte> buffer) => WriteUInt32BigEndian(buffer, (uint)op);

        public override string ToString() => op switch
        {
            ExprOp.False => "never",
            ExprOp.True => "always",
            ExprOp.AppleAnchor => "anchor apple",
            ExprOp.AppleGenericAnchor => "anchor apple generic",
            ExprOp.TrustedCerts => "anchor trusted",
            ExprOp.Notarized => "notarized",
            ExprOp.LegacyDevId => "legacy",
            _ => "unknown"
        };
    }

    private sealed class BinaryOperatorExpr(ExprOp op, Expr left, Expr right) : Expr
    {
        private ExprOp Operation { get; } = op;

        public override int Size => 4 + left.Size + right.Size;

        public override void Write(Span<byte> buffer)
        {
            WriteUInt32BigEndian(buffer, (uint)Operation);
            left.Write(buffer[4..]);
            right.Write(buffer[(4 + left.Size)..]);
        }

        private string WrapInnerExpression(Expr innerExpression)
        {
            if (innerExpression is BinaryOperatorExpr boe && boe.Operation != Operation)
                return $"({boe.ToString()})";

            return innerExpression.ToString();
        }

        public override string ToString() => Operation switch
        {
            ExprOp.And => $"{WrapInnerExpression(left)} and {WrapInnerExpression(right)}",
            ExprOp.Or => $"{WrapInnerExpression(left)} or {WrapInnerExpression(right)}",
            _ => "unknown"
        };
    }

    private sealed class UnaryOperatorExpr(ExprOp op, Expr inner) : Expr
    {
        public override int Size => 4 + inner.Size;

        public override void Write(Span<byte> buffer)
        {
            WriteUInt32BigEndian(buffer, (uint)op);
            inner.Write(buffer[4..]);
        }

        public override string ToString() => op switch
        {
            ExprOp.Not => $"! {inner}",
            _ => "unknown"
        };
    }

    private sealed class StringExpr(ExprOp op, string opString) : Expr
    {
        public override int Size => 8 + Align(Encoding.UTF8.GetByteCount(opString), 4);

        public override void Write(Span<byte> buffer)
        {
            byte[] opStringBytes = Encoding.UTF8.GetBytes(opString);
            WriteUInt32BigEndian(buffer, (uint)op);
            WriteInt32BigEndian(buffer[4..], opStringBytes.Length);
            opStringBytes.CopyTo(buffer.Slice(8, opStringBytes.Length));
            buffer.Slice(8 + opStringBytes.Length, Align(opStringBytes.Length, 4) - opStringBytes.Length).Clear();
        }

        public override string ToString() => op switch
        {
            // Apple's Dumper::data quotes a string only when it is not a plain word, so "helper" prints as identifier helper. The bundle seal stores this text,
            // and the seal verifier compares it with the text of the nested code's requirement.
            ExprOp.Ident => $"identifier {ValueToString(Encoding.UTF8.GetBytes(opString))}",
            _ => "unknown"
        };
    }

    private sealed class CdHashExpr(byte[] codeDirectoryHash) : Expr
    {
        public override int Size => 8 + Align(codeDirectoryHash.Length, 4);

        public override void Write(Span<byte> buffer)
        {
            WriteUInt32BigEndian(buffer, (uint)ExprOp.CdHash);
            WriteInt32BigEndian(buffer[4..], codeDirectoryHash.Length);
            codeDirectoryHash.CopyTo(buffer.Slice(8, codeDirectoryHash.Length));
            buffer.Slice(8 + codeDirectoryHash.Length, Align(codeDirectoryHash.Length, 4) - codeDirectoryHash.Length).Clear();
        }

        public override string ToString() => $"cdhash H\"{Convert.ToHexStringLower(codeDirectoryHash)}\"";
    }

    private sealed class AnchorHashExpr(int certificateIndex, byte[] anchorHash) : Expr
    {
        public override int Size => 12 + anchorHash.Length;

        public override void Write(Span<byte> buffer)
        {
            WriteUInt32BigEndian(buffer[..4], (uint)ExprOp.AnchorHash);
            WriteInt32BigEndian(buffer.Slice(4, 4), certificateIndex);
            WriteInt32BigEndian(buffer.Slice(8, 4), anchorHash.Length);
            anchorHash.CopyTo(buffer.Slice(12, anchorHash.Length));
        }

        public override string ToString() => $"certificate {CertificateSlotToString(certificateIndex)} = H\"{Convert.ToHexStringLower(anchorHash)}\"";
    }

    private abstract class MatchExpr : Expr
    {
        private readonly MatchOperation _matchOperation;
        private readonly byte[]? _matchValue;

        protected MatchExpr(MatchOperation matchOperation, byte[]? matchValue)
        {
            if (IsTimestampMatch(matchOperation) && matchValue?.Length != 8)
                throw new ArgumentException("Timestamp match operations require an 8-byte timestamp value. Use Expr.CertFieldDate to create them.", nameof(matchValue));

            _matchOperation = matchOperation;
            _matchValue = matchValue;
        }

        public override int Size
        {
            get
            {
                if (_matchValue == null)
                    return 4;

                // Timestamps are a raw int64, everything else is length-prefixed data
                return IsTimestampMatch(_matchOperation) ? 12 : 8 + Align(_matchValue.Length, 4);
            }
        }

        public override void Write(Span<byte> buffer)
        {
            WriteUInt32BigEndian(buffer, (uint)_matchOperation);

            if (_matchValue == null)
                return;

            if (IsTimestampMatch(_matchOperation))
            {
                _matchValue.CopyTo(buffer.Slice(4, 8));
                return;
            }

            WriteInt32BigEndian(buffer[4..], _matchValue.Length);
            _matchValue.CopyTo(buffer.Slice(8, _matchValue.Length));
            buffer.Slice(8 + _matchValue.Length, Align(_matchValue.Length, 4) - _matchValue.Length).Clear();
        }

        private static string GetTimestampString(byte[] dateTime)
        {
            long tsSeconds = ReadInt64BigEndian(dateTime);
            return Epoc.AddSeconds(tsSeconds).ToString("yyyyMMddHHmmssZ", DateTimeFormatInfo.InvariantInfo);
        }

        public override string ToString() => _matchOperation switch
        {
            MatchOperation.Exists => "/* exists */",
            MatchOperation.Absent => "absent",
            MatchOperation.Equal => $"= {ValueToString(_matchValue!)}",
            MatchOperation.Contains => $"~ {ValueToString(_matchValue!)}",
            MatchOperation.BeginsWith => $"= {ValueToString(_matchValue!)}*",
            MatchOperation.EndsWith => $"= *{ValueToString(_matchValue!)}",
            MatchOperation.LessThan => $"< {ValueToString(_matchValue!)}",
            MatchOperation.GreaterEqual => $">= {ValueToString(_matchValue!)}",
            MatchOperation.LessEqual => $"<= {ValueToString(_matchValue!)}",
            MatchOperation.GreaterThan => $"> {ValueToString(_matchValue!)}",
            MatchOperation.On => $"= timestamp \"{GetTimestampString(_matchValue!)}\"",
            MatchOperation.Before => $"< timestamp \"{GetTimestampString(_matchValue!)}\"",
            MatchOperation.After => $"> timestamp \"{GetTimestampString(_matchValue!)}\"",
            MatchOperation.OnOrBefore => $"<= timestamp \"{GetTimestampString(_matchValue!)}\"",
            MatchOperation.OnOrAfter => $">= timestamp \"{GetTimestampString(_matchValue!)}\"",
            _ => "unknown"
        };
    }

    private sealed class FieldMatchExpr(ExprOp op, string field, MatchOperation matchOperation, byte[]? matchValue) : MatchExpr(matchOperation, matchValue)
    {
        private readonly object _field = field;
        private readonly byte[] _fieldBytes = Encoding.ASCII.GetBytes(field);

        public override int Size => 8 + Align(_fieldBytes.Length, 4) + base.Size;

        public override void Write(Span<byte> buffer)
        {
            WriteUInt32BigEndian(buffer[..4], (uint)op);
            WriteInt32BigEndian(buffer.Slice(4, 4), _fieldBytes.Length);
            _fieldBytes.CopyTo(buffer.Slice(8, _fieldBytes.Length));
            buffer.Slice(8 + _fieldBytes.Length, Align(_fieldBytes.Length, 4) - _fieldBytes.Length).Clear();
            base.Write(buffer[(8 + Align(_fieldBytes.Length, 4))..]);
        }

        public override string ToString() => op switch
        {
            ExprOp.InfoKeyField => $"info[{_field}] {base.ToString()}",
            ExprOp.EntitlementField => $"entitlement[{_field}] {base.ToString()}",
            _ => "unknown"
        };
    }

    private sealed class CertExpr(ExprOp op, int certificateIndex, byte[] certificateField, MatchOperation matchOperation, byte[]? matchValue) : MatchExpr(matchOperation, matchValue)
    {
        public override int Size => 12 + Align(certificateField.Length, 4) + base.Size;

        private static string GetOidString(byte[] oid)
        {
            byte[] oidBytes = new byte[oid.Length + 2];
            oidBytes[0] = 6;
            oidBytes[1] = (byte)oid.Length;
            oid.CopyTo(oidBytes.AsSpan(2));
            return AsnDecoder.ReadObjectIdentifier(oidBytes, AsnEncodingRules.DER, out _);
        }

        public override void Write(Span<byte> buffer)
        {
            WriteUInt32BigEndian(buffer, (uint)op);
            WriteInt32BigEndian(buffer[4..], certificateIndex);
            WriteInt32BigEndian(buffer[8..], certificateField.Length);
            certificateField.CopyTo(buffer.Slice(12, certificateField.Length));
            buffer.Slice(12 + certificateField.Length, Align(certificateField.Length, 4) - certificateField.Length).Clear();
            base.Write(buffer[(12 + Align(certificateField.Length, 4))..]);
        }

        public override string ToString() => op switch
        {
            ExprOp.CertField => $"certificate {CertificateSlotToString(certificateIndex)}[{Encoding.ASCII.GetString(certificateField)}] {base.ToString()}",
            ExprOp.CertGeneric => $"certificate {CertificateSlotToString(certificateIndex)}[field.{GetOidString(certificateField)}] {base.ToString()}",
            ExprOp.CertPolicy => $"certificate {CertificateSlotToString(certificateIndex)}[policy.{GetOidString(certificateField)}] {base.ToString()}",
            ExprOp.CertFieldDate => $"certificate {CertificateSlotToString(certificateIndex)}[timestamp.{GetOidString(certificateField)}] {base.ToString()}",
            _ => "unknown"
        };
    }

    private sealed class InfoKeyValueExpr(string field, byte[] matchValue) : Expr
    {
        private readonly object _field = field;
        private readonly byte[] _fieldBytes = Encoding.ASCII.GetBytes(field);

        public override int Size => 12 + Align(_fieldBytes.Length, 4) + Align(matchValue.Length, 4);

        public override void Write(Span<byte> buffer)
        {
            WriteUInt32BigEndian(buffer[..4], (uint)ExprOp.InfoKeyValue);
            WriteInt32BigEndian(buffer.Slice(4, 4), _fieldBytes.Length);
            _fieldBytes.CopyTo(buffer.Slice(8, _fieldBytes.Length));
            buffer.Slice(8 + _fieldBytes.Length, Align(_fieldBytes.Length, 4) - _fieldBytes.Length).Clear();

            int offset = 8 + Align(_fieldBytes.Length, 4);
            WriteInt32BigEndian(buffer.Slice(offset, 4), matchValue.Length);
            matchValue.CopyTo(buffer.Slice(offset + 4, matchValue.Length));
            buffer.Slice(4 + offset + matchValue.Length, Align(matchValue.Length, 4) - matchValue.Length).Clear();
        }

        public override string ToString() => $"info[{_field}] = {ValueToString(matchValue)}";
    }

    private sealed class NamedExpr(ExprOp op, byte[] name) : Expr
    {
        public override int Size => 8 + Align(name.Length, 4);

        public override void Write(Span<byte> buffer)
        {
            WriteUInt32BigEndian(buffer[..4], (uint)op);
            WriteInt32BigEndian(buffer.Slice(4, 4), name.Length);
            name.CopyTo(buffer.Slice(8, name.Length));
            buffer.Slice(8 + name.Length, Align(name.Length, 4) - name.Length).Clear();
        }

        public override string ToString() => op switch
        {
            ExprOp.NamedAnchor => $"anchor apple {ValueToString(name)}",
            ExprOp.NamedCode => $"({ValueToString(name)})",
            _ => "unknown"
        };
    }

    private sealed class TrustedCertExpr(int certificateIndex) : Expr
    {
        public override int Size => 8;

        public override void Write(Span<byte> buffer)
        {
            WriteUInt32BigEndian(buffer, (uint)ExprOp.TrustedCert);
            WriteInt32BigEndian(buffer[4..], certificateIndex);
        }

        public override string ToString() => $"certificate {CertificateSlotToString(certificateIndex)} trusted";
    }

    private sealed class PlatformExpr(MachPlatform platform) : Expr
    {
        public override int Size => 8;

        public override void Write(Span<byte> buffer)
        {
            WriteUInt32BigEndian(buffer, (uint)ExprOp.Platform);
            WriteUInt32BigEndian(buffer[4..], (uint)platform);
        }

        public override string ToString() => $"platform = {platform}";
    }
}