using System;
using AdaskoTheBeAsT.YaraX.Contracts;
using AdaskoTheBeAsT.YaraX.Interop;

namespace AdaskoTheBeAsT.YaraX.WebApi.Endpoints;

internal static class YaraXScanOptionsValidator
{
    private const int DefaultMaxMatchesCeiling = 10_000;

    public static string? Validate(
        YaraXScanOptions? options,
        YaraXConfiguration config)
    {
        ArgumentNullException.ThrowIfNull(config);

        if (options is null)
        {
            return null;
        }

        if (options.TimeoutSeconds.HasValue)
        {
            var maxTimeout = config.ScanTimeoutSeconds > 0
                ? config.ScanTimeoutSeconds
                : config.DefaultExecutionTimeoutSeconds;
            if (options.TimeoutSeconds.Value <= 0
                || options.TimeoutSeconds.Value > maxTimeout)
            {
                return
                    "Requested timeoutSeconds must be positive and within the server-configured scan timeout ceiling.";
            }
        }

        if (options.MaxMatchesPerPattern.HasValue)
        {
            var maxMatchesCeiling = config.MaxMatchesPerPattern > 0
                ? config.MaxMatchesPerPattern
                : DefaultMaxMatchesCeiling;
            if (options.MaxMatchesPerPattern.Value <= 0
                || options.MaxMatchesPerPattern.Value > maxMatchesCeiling)
            {
                return
                    "Requested maxMatchesPerPattern must be positive and within the server-configured match ceiling.";
            }
        }

        return null;
    }
}
