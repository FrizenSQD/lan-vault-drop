using System.Globalization;
using System.Text;

namespace LanVaultDrop.Qr;

/// <summary>
/// Immutable square QR code module matrix.
/// <c>true</c> represents a dark module and <c>false</c> represents a light module.
/// </summary>
public sealed class QrMatrix
{
    private readonly bool[,] _modules;

    public int Version { get; }
    public int Size { get; }
    public int MaskPattern { get; }

    internal QrMatrix(int version, int maskPattern, bool[,] modules)
    {
        Version = version;
        MaskPattern = maskPattern;
        Size = modules.GetLength(0);
        _modules = (bool[,])modules.Clone();
    }

    /// <summary>
    /// Returns <c>true</c> if the module at (<paramref name="row"/>, <paramref name="col"/>) is dark.
    /// </summary>
    public bool this[int row, int col] => _modules[row, col];

    /// <summary>
    /// Renders the QR matrix to a compact Unicode half-block string suitable for modern terminals.
    /// </summary>
    /// <param name="quietZone">Quiet zone border thickness in modules (recommended >= 2).</param>
    /// <param name="invertForDarkTerminal">
    /// When <c>true</c> (default), renders light modules as bright block glyphs (<c>█</c>) and dark
    /// modules as spaces so the QR code has maximum contrast and scannability on dark terminal themes.
    /// </param>
    public string RenderTerminal(int quietZone = 2, bool invertForDarkTerminal = true) =>
        QrEncoder.RenderTerminal(this, quietZone, invertForDarkTerminal);

    /// <summary>
    /// Renders the QR matrix as a crisp, scalable standalone SVG image.
    /// </summary>
    public string RenderSvg(
        int quietZone = 4,
        int moduleSize = 8,
        string darkColor = "#0f172a",
        string lightColor = "#ffffff") =>
        QrEncoder.RenderSvg(this, quietZone, moduleSize, darkColor, lightColor);
}

/// <summary>
/// Pure .NET ISO/IEC 18004 QR Code encoder (Byte mode, Error Correction Level L, Versions 1–8)
/// with Reed-Solomon ECC over GF(256), automatic mask optimization, terminal half-block output,
/// and compact SVG path rendering. Zero external dependencies.
/// </summary>
public static class QrEncoder
{
    private readonly record struct VersionSpec(
        int Version,
        int DataCodewords,
        int BlockCount,
        int EcCodewordsPerBlock,
        int[] AlignmentCenters)
    {
        public int Size => 17 + (4 * Version);
        public int MaxBytePayload => DataCodewords - 2; // 4-bit mode + 8-bit char count + 4-bit terminator
    }

    // ISO/IEC 18004 Table 9 & Annex E parameters for Error Correction Level L, Versions 1..8
    private static readonly VersionSpec[] LevelLSpecs =
    [
        new(1,  19, 1,  7, []),
        new(2,  34, 1, 10, [6, 18]),
        new(3,  55, 1, 15, [6, 22]),
        new(4,  80, 1, 20, [6, 26]),
        new(5, 108, 1, 26, [6, 30]),
        new(6, 136, 2, 18, [6, 34]),
        new(7, 156, 2, 20, [6, 22, 38]),
        new(8, 194, 2, 24, [6, 24, 42]),
    ];

    public const int MaxSupportedByteLength = 192;

    /// <summary>
    /// Encodes a UTF-8 text payload into an ISO/IEC 18004 QR code matrix (Error Correction Level L).
    /// </summary>
    public static QrMatrix Encode(string text)
    {
        ArgumentNullException.ThrowIfNull(text);
        byte[] payload = Encoding.UTF8.GetBytes(text);
        return EncodeBytes(payload);
    }

    /// <summary>
    /// Encodes raw bytes in Byte mode into an ISO/IEC 18004 QR code matrix (Error Correction Level L).
    /// </summary>
    public static QrMatrix EncodeBytes(ReadOnlySpan<byte> payload)
    {
        VersionSpec spec = SelectVersion(payload.Length);
        byte[] dataCodewords = BuildDataCodewords(payload, spec);
        byte[] finalCodewords = BuildInterleavedCodewords(dataCodewords, spec);

        int size = spec.Size;
        bool[,] baseModules = new bool[size, size];
        bool[,] isFunction = new bool[size, size];

        DrawFunctionPatterns(spec, baseModules, isFunction);
        PlaceDataBits(finalCodewords, baseModules, isFunction);

        int bestMask = 0;
        int bestPenalty = int.MaxValue;
        bool[,]? bestModules = null;

        for (int mask = 0; mask < 8; mask++)
        {
            bool[,] candidate = (bool[,])baseModules.Clone();
            ApplyMask(candidate, isFunction, mask);
            DrawFormatBits(candidate, isFunction, mask);

            int penalty = ComputePenaltyScore(candidate);
            if (penalty < bestPenalty)
            {
                bestPenalty = penalty;
                bestMask = mask;
                bestModules = candidate;
            }
        }

        return new QrMatrix(spec.Version, bestMask, bestModules!);
    }

    /// <summary>
    /// Renders a <see cref="QrMatrix"/> using Unicode half-block characters (<c>█</c>, <c>▀</c>, <c>▄</c>, space)
    /// so every two matrix rows fit cleanly into one terminal text line.
    /// </summary>
    public static string RenderTerminal(QrMatrix matrix, int quietZone = 2, bool invertForDarkTerminal = true)
    {
        ArgumentNullException.ThrowIfNull(matrix);
        if (quietZone < 0)
        {
            throw new ArgumentOutOfRangeException(nameof(quietZone), "Quiet zone cannot be negative.");
        }

        int totalSize = matrix.Size + (2 * quietZone);
        var sb = new StringBuilder((totalSize + 2) * ((totalSize + 1) / 2));

        bool IsFilledCell(int r, int c)
        {
            bool isDark = r >= quietZone && r < quietZone + matrix.Size
                       && c >= quietZone && c < quietZone + matrix.Size
                       && matrix[r - quietZone, c - quietZone];
            // On dark terminal backgrounds, bright block glyphs represent light modules (inverted).
            return invertForDarkTerminal ? !isDark : isDark;
        }

        for (int r = 0; r < totalSize; r += 2)
        {
            for (int c = 0; c < totalSize; c++)
            {
                bool top = IsFilledCell(r, c);
                bool bottom = (r + 1 < totalSize) ? IsFilledCell(r + 1, c) : invertForDarkTerminal;

                char glyph = (top, bottom) switch
                {
                    (true, true) => '█',
                    (true, false) => '▀',
                    (false, true) => '▄',
                    (false, false) => ' ',
                };
                sb.Append(glyph);
            }

            if (r + 2 < totalSize)
            {
                sb.AppendLine();
            }
        }

        return sb.ToString();
    }

    /// <summary>
    /// Renders a <see cref="QrMatrix"/> as a clean standalone SVG image using a single vector path.
    /// </summary>
    public static string RenderSvg(
        QrMatrix matrix,
        int quietZone = 4,
        int moduleSize = 8,
        string darkColor = "#0f172a",
        string lightColor = "#ffffff")
    {
        ArgumentNullException.ThrowIfNull(matrix);
        if (quietZone < 0)
        {
            throw new ArgumentOutOfRangeException(nameof(quietZone), "Quiet zone cannot be negative.");
        }

        if (moduleSize <= 0)
        {
            throw new ArgumentOutOfRangeException(nameof(moduleSize), "Module size must be positive.");
        }

        int viewUnits = matrix.Size + (2 * quietZone);
        int pixelSize = viewUnits * moduleSize;

        var path = new StringBuilder(matrix.Size * matrix.Size * 4);
        for (int r = 0; r < matrix.Size; r++)
        {
            int y = r + quietZone;
            for (int c = 0; c < matrix.Size; c++)
            {
                if (!matrix[r, c])
                {
                    continue;
                }

                int x = c + quietZone;
                path.Append('M')
                    .Append(x.ToString(CultureInfo.InvariantCulture))
                    .Append(',')
                    .Append(y.ToString(CultureInfo.InvariantCulture))
                    .Append("h1v1h-1z");
            }
        }

        return string.Create(
            CultureInfo.InvariantCulture,
            $"<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 {viewUnits} {viewUnits}\" width=\"{pixelSize}\" height=\"{pixelSize}\" shape-rendering=\"crispEdges\" role=\"img\" aria-label=\"QR Code\"><rect width=\"100%\" height=\"100%\" fill=\"{EscapeXmlAttribute(lightColor)}\"/><path d=\"{path}\" fill=\"{EscapeXmlAttribute(darkColor)}\"/></svg>");
    }

    private static VersionSpec SelectVersion(int byteLength)
    {
        foreach (VersionSpec spec in LevelLSpecs)
        {
            if (byteLength <= spec.MaxBytePayload)
            {
                return spec;
            }
        }

        throw new ArgumentException(
            $"Payload of {byteLength} UTF-8 bytes exceeds the maximum supported QR capacity of {MaxSupportedByteLength} bytes (Version 8-L).",
            nameof(byteLength));
    }

    private static byte[] BuildDataCodewords(ReadOnlySpan<byte> payload, VersionSpec spec)
    {
        int capacityBits = spec.DataCodewords * 8;
        var bits = new List<bool>(capacityBits);

        // Mode indicator: Byte mode = 0100 (4 bits)
        AppendBits(bits, 0b0100, 4);

        // Character count indicator: 8 bits for versions 1..9 in Byte mode
        AppendBits(bits, payload.Length, 8);

        // Payload bytes
        foreach (byte b in payload)
        {
            AppendBits(bits, b, 8);
        }

        // Terminator: up to 4 zero bits
        int terminatorBits = Math.Min(4, capacityBits - bits.Count);
        AppendBits(bits, 0, terminatorBits);

        // Pad to byte boundary
        int remainder = bits.Count % 8;
        if (remainder != 0)
        {
            AppendBits(bits, 0, 8 - remainder);
        }

        // Convert to byte array and pad with alternating 0xEC, 0x11
        byte[] codewords = new byte[spec.DataCodewords];
        int byteCount = bits.Count / 8;
        for (int i = 0; i < byteCount; i++)
        {
            byte val = 0;
            for (int bit = 0; bit < 8; bit++)
            {
                val = (byte)((val << 1) | (bits[(i * 8) + bit] ? 1 : 0));
            }

            codewords[i] = val;
        }

        byte padByte = 0xEC;
        for (int i = byteCount; i < codewords.Length; i++)
        {
            codewords[i] = padByte;
            padByte = padByte == 0xEC ? (byte)0x11 : (byte)0xEC;
        }

        return codewords;
    }

    private static byte[] BuildInterleavedCodewords(byte[] dataCodewords, VersionSpec spec)
    {
        int blocks = spec.BlockCount;
        int dataPerBlock = spec.DataCodewords / blocks;
        int ecPerBlock = spec.EcCodewordsPerBlock;
        byte[] generator = ComputeReedSolomonGenerator(ecPerBlock);

        byte[][] dataBlocks = new byte[blocks][];
        byte[][] ecBlocks = new byte[blocks][];

        for (int b = 0; b < blocks; b++)
        {
            byte[] block = new byte[dataPerBlock];
            Array.Copy(dataCodewords, b * dataPerBlock, block, 0, dataPerBlock);
            dataBlocks[b] = block;
            ecBlocks[b] = ComputeReedSolomonRemainder(block, generator, ecPerBlock);
        }

        byte[] result = new byte[spec.DataCodewords + (blocks * ecPerBlock)];
        int offset = 0;

        // Interleave data codewords across blocks
        for (int i = 0; i < dataPerBlock; i++)
        {
            for (int b = 0; b < blocks; b++)
            {
                result[offset++] = dataBlocks[b][i];
            }
        }

        // Interleave ECC codewords across blocks
        for (int i = 0; i < ecPerBlock; i++)
        {
            for (int b = 0; b < blocks; b++)
            {
                result[offset++] = ecBlocks[b][i];
            }
        }

        return result;
    }

    private static byte[] ComputeReedSolomonGenerator(int degree)
    {
        byte[] poly = [1];
        byte root = 1;

        for (int i = 0; i < degree; i++)
        {
            byte[] next = new byte[poly.Length + 1];
            next[0] = poly[0];
            for (int j = 1; j < poly.Length; j++)
            {
                next[j] = (byte)(poly[j] ^ GfMultiply(poly[j - 1], root));
            }

            next[poly.Length] = GfMultiply(poly[^1], root);
            poly = next;
            root = GfMultiply(root, 2);
        }

        return poly;
    }

    private static byte[] ComputeReedSolomonRemainder(byte[] data, byte[] generator, int ecLength)
    {
        byte[] remainder = new byte[ecLength];
        foreach (byte codeword in data)
        {
            byte factor = (byte)(codeword ^ remainder[0]);
            Array.Copy(remainder, 1, remainder, 0, ecLength - 1);
            remainder[ecLength - 1] = 0;

            for (int j = 0; j < ecLength; j++)
            {
                remainder[j] ^= GfMultiply(generator[j + 1], factor);
            }
        }

        return remainder;
    }

    private static byte GfMultiply(byte a, byte b)
    {
        int result = 0;
        int x = a;
        int y = b;

        for (int i = 0; i < 8; i++)
        {
            if ((y & 1) != 0)
            {
                result ^= x;
            }

            bool highBit = (x & 0x80) != 0;
            x = (x << 1) & 0xFF;
            if (highBit)
            {
                x ^= 0x1D; // Primitive polynomial x^8 + x^4 + x^3 + x^2 + 1 (0x11D)
            }

            y >>= 1;
        }

        return (byte)result;
    }

    private static void DrawFunctionPatterns(VersionSpec spec, bool[,] modules, bool[,] isFunction)
    {
        int size = spec.Size;

        // 1. Timing patterns (row 6 and column 6)
        for (int i = 0; i < size; i++)
        {
            bool dark = (i % 2) == 0;
            SetFunctionModule(modules, isFunction, 6, i, dark);
            SetFunctionModule(modules, isFunction, i, 6, dark);
        }

        // 2. Three 7x7 finder patterns + 1-module light separators
        DrawFinderPattern(modules, isFunction, 0, 0);
        DrawFinderPattern(modules, isFunction, 0, size - 7);
        DrawFinderPattern(modules, isFunction, size - 7, 0);

        // 3. Alignment patterns (for versions >= 2)
        int[] centers = spec.AlignmentCenters;
        for (int i = 0; i < centers.Length; i++)
        {
            for (int j = 0; j < centers.Length; j++)
            {
                // Skip the three corners occupied by finder patterns
                if ((i == 0 && j == 0) ||
                    (i == 0 && j == centers.Length - 1) ||
                    (i == centers.Length - 1 && j == 0))
                {
                    continue;
                }

                DrawAlignmentPattern(modules, isFunction, centers[i], centers[j]);
            }
        }

        // 4. Reserve Format Information regions (filled after mask evaluation)
        DrawFormatBits(modules, isFunction, mask: 0);

        // 5. Fixed dark module at (4*version + 9, 8)
        SetFunctionModule(modules, isFunction, (4 * spec.Version) + 9, 8, true);

        // 6. Version Information blocks (for versions >= 7)
        if (spec.Version >= 7)
        {
            DrawVersionBits(modules, isFunction, spec.Version);
        }
    }

    private static void DrawFinderPattern(bool[,] modules, bool[,] isFunction, int topRow, int leftCol)
    {
        int size = modules.GetLength(0);
        for (int dr = -1; dr <= 7; dr++)
        {
            int r = topRow + dr;
            if (r < 0 || r >= size)
            {
                continue;
            }

            for (int dc = -1; dc <= 7; dc++)
            {
                int c = leftCol + dc;
                if (c < 0 || c >= size)
                {
                    continue;
                }

                bool isBorder = dr == -1 || dr == 7 || dc == -1 || dc == 7;
                bool isDark = !isBorder && (
                    dr == 0 || dr == 6 || dc == 0 || dc == 6 ||
                    (dr >= 2 && dr <= 4 && dc >= 2 && dc <= 4));

                SetFunctionModule(modules, isFunction, r, c, isDark);
            }
        }
    }

    private static void DrawAlignmentPattern(bool[,] modules, bool[,] isFunction, int centerRow, int centerCol)
    {
        for (int dr = -2; dr <= 2; dr++)
        {
            for (int dc = -2; dc <= 2; dc++)
            {
                int dist = Math.Max(Math.Abs(dr), Math.Abs(dc));
                bool isDark = dist != 1;
                SetFunctionModule(modules, isFunction, centerRow + dr, centerCol + dc, isDark);
            }
        }
    }

    private static void DrawFormatBits(bool[,] modules, bool[,] isFunction, int mask)
    {
        int size = modules.GetLength(0);
        // Error Correction Level L format indicator = 0b01
        int data = (0b01 << 3) | (mask & 0b111);
        int remainder = data << 10;
        for (int i = 14; i >= 10; i--)
        {
            if (((remainder >> i) & 1) != 0)
            {
                remainder ^= 0x537 << (i - 10);
            }
        }

        int bits = ((data << 10) | remainder) ^ 0x5412;

        // Copy 1: around top-left finder
        for (int i = 0; i <= 5; i++)
        {
            SetFunctionModule(modules, isFunction, 8, i, ((bits >> (14 - i)) & 1) != 0);
        }

        SetFunctionModule(modules, isFunction, 8, 7, ((bits >> 8) & 1) != 0);
        SetFunctionModule(modules, isFunction, 8, 8, ((bits >> 7) & 1) != 0);
        SetFunctionModule(modules, isFunction, 7, 8, ((bits >> 6) & 1) != 0);

        for (int i = 0; i <= 5; i++)
        {
            SetFunctionModule(modules, isFunction, 5 - i, 8, ((bits >> (5 - i)) & 1) != 0);
        }

        // Copy 2: bottom-left and top-right
        for (int i = 0; i <= 6; i++)
        {
            SetFunctionModule(modules, isFunction, size - 1 - i, 8, ((bits >> (14 - i)) & 1) != 0);
        }

        for (int i = 0; i <= 7; i++)
        {
            SetFunctionModule(modules, isFunction, 8, size - 8 + i, ((bits >> (7 - i)) & 1) != 0);
        }
    }

    private static void DrawVersionBits(bool[,] modules, bool[,] isFunction, int version)
    {
        int size = modules.GetLength(0);
        int remainder = version << 12;
        for (int i = 17; i >= 12; i--)
        {
            if (((remainder >> i) & 1) != 0)
            {
                remainder ^= 0x1F25 << (i - 12);
            }
        }

        int bits = (version << 12) | remainder;

        for (int i = 0; i < 18; i++)
        {
            bool dark = ((bits >> i) & 1) != 0;
            int a = size - 11 + (i % 3);
            int b = i / 3;
            SetFunctionModule(modules, isFunction, b, a, dark);
            SetFunctionModule(modules, isFunction, a, b, dark);
        }
    }

    private static void PlaceDataBits(byte[] codewords, bool[,] modules, bool[,] isFunction)
    {
        int size = modules.GetLength(0);
        int totalBits = codewords.Length * 8;
        int bitIndex = 0;
        bool upward = true;

        for (int right = size - 1; right >= 1; right -= 2)
        {
            if (right == 6)
            {
                right = 5; // Skip vertical timing column
            }

            for (int vert = 0; vert < size; vert++)
            {
                int row = upward ? (size - 1 - vert) : vert;
                for (int dx = 0; dx < 2; dx++)
                {
                    int col = right - dx;
                    if (isFunction[row, col])
                    {
                        continue;
                    }

                    bool dark = false;
                    if (bitIndex < totalBits)
                    {
                        dark = ((codewords[bitIndex >> 3] >> (7 - (bitIndex & 7))) & 1) != 0;
                        bitIndex++;
                    }

                    modules[row, col] = dark;
                }
            }

            upward = !upward;
        }
    }

    private static void ApplyMask(bool[,] modules, bool[,] isFunction, int mask)
    {
        int size = modules.GetLength(0);
        for (int r = 0; r < size; r++)
        {
            for (int c = 0; c < size; c++)
            {
                if (isFunction[r, c])
                {
                    continue;
                }

                bool invert = mask switch
                {
                    0 => ((r + c) % 2) == 0,
                    1 => (r % 2) == 0,
                    2 => (c % 3) == 0,
                    3 => ((r + c) % 3) == 0,
                    4 => (((r / 2) + (c / 3)) % 2) == 0,
                    5 => (((r * c) % 2) + ((r * c) % 3)) == 0,
                    6 => ((((r * c) % 2) + ((r * c) % 3)) % 2) == 0,
                    7 => ((((r + c) % 2) + ((r * c) % 3)) % 2) == 0,
                    _ => false,
                };

                if (invert)
                {
                    modules[r, c] = !modules[r, c];
                }
            }
        }
    }

    private static int ComputePenaltyScore(bool[,] modules)
    {
        int size = modules.GetLength(0);
        int penalty = 0;

        // N1: Adjacent modules in row/column with same color (>= 5)
        for (int r = 0; r < size; r++)
        {
            int runLen = 1;
            for (int c = 1; c < size; c++)
            {
                if (modules[r, c] == modules[r, c - 1])
                {
                    runLen++;
                }
                else
                {
                    if (runLen >= 5)
                    {
                        penalty += 3 + (runLen - 5);
                    }

                    runLen = 1;
                }
            }

            if (runLen >= 5)
            {
                penalty += 3 + (runLen - 5);
            }
        }

        for (int c = 0; c < size; c++)
        {
            int runLen = 1;
            for (int r = 1; r < size; r++)
            {
                if (modules[r, c] == modules[r - 1, c])
                {
                    runLen++;
                }
                else
                {
                    if (runLen >= 5)
                    {
                        penalty += 3 + (runLen - 5);
                    }

                    runLen = 1;
                }
            }

            if (runLen >= 5)
            {
                penalty += 3 + (runLen - 5);
            }
        }

        // N2: 2x2 blocks of same color (+3 each)
        for (int r = 0; r < size - 1; r++)
        {
            for (int c = 0; c < size - 1; c++)
            {
                bool color = modules[r, c];
                if (modules[r, c + 1] == color &&
                    modules[r + 1, c] == color &&
                    modules[r + 1, c + 1] == color)
                {
                    penalty += 3;
                }
            }
        }

        // N3: Finder-like 1:1:3:1:1 patterns preceded or followed by 4 light modules (+40 each)
        for (int r = 0; r < size; r++)
        {
            for (int c = 0; c <= size - 11; c++)
            {
                if (MatchesFinderLikeRow(modules, r, c))
                {
                    penalty += 40;
                }
            }
        }

        for (int c = 0; c < size; c++)
        {
            for (int r = 0; r <= size - 11; r++)
            {
                if (MatchesFinderLikeCol(modules, r, c))
                {
                    penalty += 40;
                }
            }
        }

        // N4: Balance of dark and light modules
        int darkCount = 0;
        for (int r = 0; r < size; r++)
        {
            for (int c = 0; c < size; c++)
            {
                if (modules[r, c])
                {
                    darkCount++;
                }
            }
        }

        int totalModules = size * size;
        int percentDeviation = Math.Abs((darkCount * 20) - (totalModules * 10)) / totalModules;
        penalty += percentDeviation * 10;

        return penalty;
    }

    private static bool MatchesFinderLikeRow(bool[,] m, int r, int c)
    {
        bool a = m[r, c] && !m[r, c + 1] && m[r, c + 2] && m[r, c + 3] && m[r, c + 4] && !m[r, c + 5] && m[r, c + 6]
              && !m[r, c + 7] && !m[r, c + 8] && !m[r, c + 9] && !m[r, c + 10];
        bool b = !m[r, c] && !m[r, c + 1] && !m[r, c + 2] && !m[r, c + 3]
              && m[r, c + 4] && !m[r, c + 5] && m[r, c + 6] && m[r, c + 7] && m[r, c + 8] && !m[r, c + 9] && m[r, c + 10];
        return a || b;
    }

    private static bool MatchesFinderLikeCol(bool[,] m, int r, int c)
    {
        bool a = m[r, c] && !m[r + 1, c] && m[r + 2, c] && m[r + 3, c] && m[r + 4, c] && !m[r + 5, c] && m[r + 6, c]
              && !m[r + 7, c] && !m[r + 8, c] && !m[r + 9, c] && !m[r + 10, c];
        bool b = !m[r, c] && !m[r + 1, c] && !m[r + 2, c] && !m[r + 3, c]
              && m[r + 4, c] && !m[r + 5, c] && m[r + 6, c] && m[r + 7, c] && m[r + 8, c] && !m[r + 9, c] && m[r + 10, c];
        return a || b;
    }

    private static void SetFunctionModule(bool[,] modules, bool[,] isFunction, int row, int col, bool dark)
    {
        modules[row, col] = dark;
        isFunction[row, col] = true;
    }

    private static void AppendBits(List<bool> bits, int value, int bitCount)
    {
        for (int i = bitCount - 1; i >= 0; i--)
        {
            bits.Add(((value >> i) & 1) != 0);
        }
    }

    private static string EscapeXmlAttribute(string value) =>
        value.Replace("&", "&amp;", StringComparison.Ordinal)
             .Replace("\"", "&quot;", StringComparison.Ordinal)
             .Replace("<", "&lt;", StringComparison.Ordinal)
             .Replace(">", "&gt;", StringComparison.Ordinal);
}
