using LanVaultDrop.Qr;

namespace LanVaultDrop.Tests;

internal static class QrEncoderTests
{
    public static void Register(TestRunner runner)
    {
        const string suite = nameof(QrEncoderTests);

        runner.Add(suite, nameof(Encode_ShortPayload_ProducesVersion1Matrix21x21), Encode_ShortPayload_ProducesVersion1Matrix21x21);
        runner.Add(suite, nameof(Encode_PayloadsAcrossCapacities_ScalesVersions1Through8), Encode_PayloadsAcrossCapacities_ScalesVersions1Through8);
        runner.Add(suite, nameof(Encode_FinderTimingDarkModuleAndAlignmentPatterns_MatchIso18004), Encode_FinderTimingDarkModuleAndAlignmentPatterns_MatchIso18004);
        runner.Add(suite, nameof(Encode_FormatInfoBits_MatchIsoBchAndAreMirrored), Encode_FormatInfoBits_MatchIsoBchAndAreMirrored);
        runner.Add(suite, nameof(RenderTerminal_ProducesExpectedHalfBlockDimensions), RenderTerminal_ProducesExpectedHalfBlockDimensions);
        runner.Add(suite, nameof(RenderSvg_ProducesValidScalableVectorDocument), RenderSvg_ProducesValidScalableVectorDocument);
    }

    private static void Encode_ShortPayload_ProducesVersion1Matrix21x21()
    {
        QrMatrix qr = QrEncoder.Encode("http://10.0.0.5");
        Assert.Equal(1, qr.Version);
        Assert.Equal(21, qr.Size);
        Assert.True(qr.MaskPattern is >= 0 and <= 7, "Mask pattern must be in 0..7.");
    }

    private static void Encode_PayloadsAcrossCapacities_ScalesVersions1Through8()
    {
        (int ByteLen, int ExpectedVersion, int ExpectedSize)[] cases =
        [
            (17,  1, 21),
            (18,  2, 25),
            (32,  2, 25),
            (45,  3, 29),
            (70,  4, 33),
            (100, 5, 37),
            (130, 6, 41),
            (150, 7, 45),
            (192, 8, 49),
        ];

        foreach ((int len, int expectedVersion, int expectedSize) in cases)
        {
            QrMatrix qr = QrEncoder.Encode(new string('A', len));
            Assert.Equal(expectedVersion, qr.Version, $"Payload length {len} expected version {expectedVersion}.");
            Assert.Equal(expectedSize, qr.Size, $"Payload length {len} expected size {expectedSize}.");
        }

        Assert.Throws<ArgumentException>(() => QrEncoder.Encode(new string('A', 193)));
    }

    private static void Encode_FinderTimingDarkModuleAndAlignmentPatterns_MatchIso18004()
    {
        // Version 2 URL (~30 bytes) has finder, timing, dark module, and 1 alignment pattern at (18, 18)
        QrMatrix qr = QrEncoder.Encode("http://192.168.1.42:8765/d/abc");
        Assert.Equal(2, qr.Version);
        Assert.Equal(25, qr.Size);

        VerifyFinderPattern(qr, 0, 0);
        VerifyFinderPattern(qr, 0, qr.Size - 7);
        VerifyFinderPattern(qr, qr.Size - 7, 0);

        // Separators around top-left finder
        for (int i = 0; i <= 7; i++)
        {
            Assert.False(qr[7, i], $"Expected light separator at (7, {i}).");
            Assert.False(qr[i, 7], $"Expected light separator at ({i}, 7).");
        }

        // Timing patterns along row 6 and col 6 between separators
        for (int i = 8; i < qr.Size - 8; i++)
        {
            bool expectedDark = (i % 2) == 0;
            Assert.Equal(expectedDark, qr[6, i], $"Horizontal timing mismatch at (6, {i}).");
            Assert.Equal(expectedDark, qr[i, 6], $"Vertical timing mismatch at ({i}, 6).");
        }

        // Fixed dark module at (4*version + 9, 8)
        Assert.True(qr[(4 * qr.Version) + 9, 8], "Fixed dark module must be dark.");

        // 5x5 Alignment pattern centered at (18, 18)
        VerifyAlignmentPattern(qr, 18, 18);

        // Also check Version 7 alignment grid [6, 22, 38] -> (22, 22), (38, 38), (22, 38)
        QrMatrix v7 = QrEncoder.Encode(new string('Z', 150));
        Assert.Equal(7, v7.Version);
        VerifyAlignmentPattern(v7, 22, 22);
        VerifyAlignmentPattern(v7, 38, 38);
        VerifyAlignmentPattern(v7, 22, 38);
    }

    private static void Encode_FormatInfoBits_MatchIsoBchAndAreMirrored()
    {
        QrMatrix qr = QrEncoder.Encode("http://192.168.0.10:8765/d/a1b2c3d4e5f6");
        int n = qr.Size;

        // Compute expected 15-bit format word for ECC Level L (01) + chosen mask
        int data = (0b01 << 3) | qr.MaskPattern;
        int rem = data << 10;
        for (int i = 14; i >= 10; i--)
        {
            if (((rem >> i) & 1) != 0)
            {
                rem ^= 0x537 << (i - 10);
            }
        }

        int expectedBits = ((data << 10) | rem) ^ 0x5412;

        // Verify Copy 1 (top-left) and Copy 2 (bottom-left / top-right) both match expectedBits
        for (int i = 0; i <= 5; i++)
        {
            bool bit = ((expectedBits >> (14 - i)) & 1) != 0;
            Assert.Equal(bit, qr[8, i], $"Format copy 1 mismatch at (8, {i}).");
            Assert.Equal(bit, qr[n - 1 - i, 8], $"Format copy 2 mismatch at ({n - 1 - i}, 8).");
        }

        Assert.Equal(((expectedBits >> 8) & 1) != 0, qr[8, 7]);
        Assert.Equal(((expectedBits >> 8) & 1) != 0, qr[n - 7, 8]);

        Assert.Equal(((expectedBits >> 7) & 1) != 0, qr[8, 8]);
        Assert.Equal(((expectedBits >> 7) & 1) != 0, qr[8, n - 8]);

        Assert.Equal(((expectedBits >> 6) & 1) != 0, qr[7, 8]);
        Assert.Equal(((expectedBits >> 6) & 1) != 0, qr[8, n - 7]);

        for (int i = 0; i <= 5; i++)
        {
            bool bit = ((expectedBits >> (5 - i)) & 1) != 0;
            Assert.Equal(bit, qr[5 - i, 8], $"Format copy 1 vertical mismatch at ({5 - i}, 8).");
            Assert.Equal(bit, qr[8, n - 6 + i], $"Format copy 2 horizontal mismatch at (8, {n - 6 + i}).");
        }
    }

    private static void RenderTerminal_ProducesExpectedHalfBlockDimensions()
    {
        QrMatrix qr = QrEncoder.Encode("LAN-VAULT-DROP");
        const int quietZone = 2;
        string rendered = qr.RenderTerminal(quietZone: quietZone, invertForDarkTerminal: true);

        string[] lines = rendered.Replace("\r\n", "\n", StringComparison.Ordinal).Split('\n');
        int totalModules = qr.Size + (2 * quietZone); // 21 + 4 = 25
        int expectedLines = (totalModules + 1) / 2;   // 13 lines

        Assert.Equal(expectedLines, lines.Length);
        foreach (string line in lines)
        {
            Assert.Equal(totalModules, line.Length);
            foreach (char ch in line)
            {
                Assert.True(ch is '█' or '▀' or '▄' or ' ', $"Unexpected terminal QR character '{ch}'.");
            }
        }
    }

    private static void RenderSvg_ProducesValidScalableVectorDocument()
    {
        QrMatrix qr = QrEncoder.Encode("http://192.168.1.50:8765/receive");
        string svg = qr.RenderSvg(quietZone: 4, moduleSize: 8, darkColor: "#111827", lightColor: "#ffffff");

        int expectedUnits = qr.Size + 8;
        int expectedPixels = expectedUnits * 8;

        Assert.Contains("<svg xmlns=\"http://www.w3.org/2000/svg\"", svg);
        Assert.Contains($"viewBox=\"0 0 {expectedUnits} {expectedUnits}\"", svg);
        Assert.Contains($"width=\"{expectedPixels}\" height=\"{expectedPixels}\"", svg);
        Assert.Contains("fill=\"#ffffff\"", svg);
        Assert.Contains("fill=\"#111827\"", svg);
        Assert.Contains("h1v1h-1z", svg);
        Assert.Contains("</svg>", svg);
    }

    private static void VerifyFinderPattern(QrMatrix qr, int top, int left)
    {
        for (int dr = 0; dr < 7; dr++)
        {
            for (int dc = 0; dc < 7; dc++)
            {
                bool expectedDark =
                    dr == 0 || dr == 6 || dc == 0 || dc == 6 ||
                    (dr >= 2 && dr <= 4 && dc >= 2 && dc <= 4);
                Assert.Equal(expectedDark, qr[top + dr, left + dc],
                    $"Finder mismatch at ({top + dr}, {left + dc}).");
            }
        }
    }

    private static void VerifyAlignmentPattern(QrMatrix qr, int centerRow, int centerCol)
    {
        for (int dr = -2; dr <= 2; dr++)
        {
            for (int dc = -2; dc <= 2; dc++)
            {
                bool expectedDark = Math.Max(Math.Abs(dr), Math.Abs(dc)) != 1;
                Assert.Equal(expectedDark, qr[centerRow + dr, centerCol + dc],
                    $"Alignment mismatch at ({centerRow + dr}, {centerCol + dc}).");
            }
        }
    }
}
