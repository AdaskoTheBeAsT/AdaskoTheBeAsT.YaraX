using System;
using System.Threading;
using AwesomeAssertions;
using Xunit;

namespace AdaskoTheBeAsT.YaraX.Interop.Test;

public sealed class YaraXScannerSessionTests
{
    private const string SampleRule = """
                                      rule session_affinity_rule : affinity
                                      {
                                          strings:
                                              $marker = "SESSION-AFFINITY-MARKER"
                                          condition:
                                              $marker
                                      }
                                      """;

    [Fact]
    public void YaraXScannerSession_EnforcesThreadAffinity()
    {
        using var rules = YaraXRules.Compile(SampleRule);
        var config = new YaraXConfiguration
        {
            AllowEmptyRules = true,
        };
        using var session = new YaraXScannerSession(rules, config);

        session.ScanBytes("SESSION-AFFINITY-MARKER"u8, cancellationToken: TestContext.Current.CancellationToken)
            .IsMatch.Should()
            .BeTrue();

        Exception? captured = null;
        var otherThread = new Thread(() =>
        {
            try
            {
                _ = session.ScanBytes("SESSION-AFFINITY-MARKER"u8, cancellationToken: CancellationToken.None);
            }
            catch (Exception ex)
            {
                captured = ex;
            }
        });
        otherThread.Start();
        otherThread.Join();

        captured.Should().BeOfType<InvalidOperationException>();
    }
}
