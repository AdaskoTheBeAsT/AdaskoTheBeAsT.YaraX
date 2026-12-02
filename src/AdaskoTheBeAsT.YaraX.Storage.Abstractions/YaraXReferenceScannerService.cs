using System;
using System.Globalization;
using System.IO;
using System.Threading;
using System.Threading.Tasks;
using AdaskoTheBeAsT.YaraX.Contracts;
using AdaskoTheBeAsT.YaraX.Interop;

namespace AdaskoTheBeAsT.YaraX.Storage.Abstractions;

public sealed class YaraXReferenceScannerService(
    IYaraXPayloadStoreResolver storeResolver,
    IYaraXScannerService scannerService)
    : IYaraXReferenceScannerService
{
    private readonly IYaraXPayloadStoreResolver _storeResolver =
        storeResolver ?? throw new ArgumentNullException(nameof(storeResolver));

    private readonly IYaraXScannerService _scannerService =
        scannerService ?? throw new ArgumentNullException(nameof(scannerService));

    public async Task<YaraXReferenceScanResult> ScanReferenceAsync(
        YaraXScanReferenceRequest request,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        cancellationToken.ThrowIfCancellationRequested();

        if (string.IsNullOrWhiteSpace(request.StoreName))
        {
            throw new YaraXStoreNotFoundException(string.Empty);
        }

        if (string.IsNullOrWhiteSpace(request.ObjectKey))
        {
            throw new YaraXInvalidObjectKeyException(
                request.StoreName.Trim(),
                request.ObjectKey ?? string.Empty,
                "ObjectKey cannot be empty.");
        }

        ValidateOptions(request.Options);
        var maxFileBytes = _scannerService.MaximumFileBytes;
        ValidateDeclaredExpectedLength(request.ExpectedLength, maxFileBytes);

        var store = _storeResolver.GetRequiredStore(request.StoreName);
        var metadata = await store.GetMetadataAsync(request.ObjectKey, cancellationToken).ConfigureAwait(false);
        ValidateMetadataAgainstRequest(store.StoreName, request, metadata, maxFileBytes);

        var (scanResult, effectiveMetadata) = await ExecuteStoreScanAsync(
                store,
                request,
                metadata,
                maxFileBytes,
                cancellationToken)
            .ConfigureAwait(false);

        VerifyScannedLength(scanResult.ScannedBytes, effectiveMetadata.Length, request.ExpectedLength);

        var rulesVersion = _scannerService.GetRulesStatus().Version;
        return new YaraXReferenceScanResult
        {
            StoreName = store.StoreName,
            ObjectKey = request.ObjectKey,
            ScannedVersion = effectiveMetadata.Version,
            RulesVersion = rulesVersion,
            ScanResult = scanResult,
        };
    }

    private static void ValidateOptions(YaraXScanOptions? options)
    {
        if (options is null)
        {
            return;
        }

        if (options.TimeoutSeconds is <= 0)
        {
            throw new ArgumentOutOfRangeException(
                nameof(options),
                "TimeoutSeconds must be positive when specified.");
        }

        if (options.MaxMatchesPerPattern is <= 0)
        {
            throw new ArgumentOutOfRangeException(
                nameof(options),
                "MaxMatchesPerPattern must be positive when specified.");
        }
    }

    private static void ValidateDeclaredExpectedLength(
        long? expectedLength,
        long maxFileBytes)
    {
        if (!expectedLength.HasValue)
        {
            return;
        }

        if (expectedLength.Value < 0)
        {
            throw new InvalidDataException("ExpectedLength cannot be negative.");
        }

        if (expectedLength.Value > maxFileBytes)
        {
            throw new YaraXPayloadTooLargeException(maxFileBytes, expectedLength.Value);
        }
    }

    private static void ValidateMetadataAgainstRequest(
        string storeName,
        YaraXScanReferenceRequest request,
        YaraXPayloadMetadata metadata,
        long maxFileBytes)
    {
        ArgumentNullException.ThrowIfNull(metadata);

        if (metadata.Length < 0)
        {
            throw new InvalidDataException("Payload store reported a negative object length.");
        }

        if (!string.IsNullOrEmpty(request.ExpectedVersion)
            && !string.Equals(metadata.Version, request.ExpectedVersion, StringComparison.Ordinal))
        {
            throw new YaraXPayloadVersionMismatchException(
                storeName,
                request.ObjectKey,
                request.ExpectedVersion,
                metadata.Version);
        }

        if (request.ExpectedLength.HasValue
            && metadata.Length != request.ExpectedLength.Value)
        {
            throw new InvalidDataException(
                string.Create(
                    CultureInfo.InvariantCulture,
                    $"Payload length {metadata.Length} bytes did not match expected length {request.ExpectedLength.Value} bytes."));
        }

        if (metadata.Length > maxFileBytes)
        {
            throw new YaraXPayloadTooLargeException(maxFileBytes, metadata.Length);
        }
    }

    private static void VerifyScannedLength(
        long scannedBytes,
        long metadataLength,
        long? expectedLength)
    {
        if (scannedBytes != metadataLength
            || (expectedLength.HasValue && scannedBytes != expectedLength.Value))
        {
            throw new InvalidDataException(
                string.Create(
                    CultureInfo.InvariantCulture,
                    $"YARA-X scanned {scannedBytes} bytes, which did not match payload length {metadataLength} bytes."));
        }
    }

    private async Task<(YaraXScanResult Result, YaraXPayloadMetadata Metadata)> ExecuteStoreScanAsync(
        IYaraXPayloadStore store,
        YaraXScanReferenceRequest request,
        YaraXPayloadMetadata initialMetadata,
        long maxFileBytes,
        CancellationToken cancellationToken)
    {
        if (store.ReadMode == YaraXPayloadReadMode.DirectLocalFileMmap
            && store.TryResolveTrustedLocalPath(request.ObjectKey, out var trustedLocalPath))
        {
            var localResult = await _scannerService
                .ScanFileAsync(trustedLocalPath, request.Options, cancellationToken)
                .ConfigureAwait(false);

            // Re-check object metadata after direct mmap scanning when version pinning is requested
            // to guard against concurrent mutation on the local volume.
            if (!string.IsNullOrEmpty(request.ExpectedVersion))
            {
                var postMetadata = await store.GetMetadataAsync(request.ObjectKey, cancellationToken)
                    .ConfigureAwait(false);
                if (!string.Equals(postMetadata.Version, request.ExpectedVersion, StringComparison.Ordinal))
                {
                    throw new YaraXPayloadVersionMismatchException(
                        store.StoreName,
                        request.ObjectKey,
                        request.ExpectedVersion,
                        postMetadata.Version);
                }
            }

            return (localResult, initialMetadata);
        }

        var (stream, openedMetadata) = await store
            .OpenReadAsync(request.ObjectKey, request.ExpectedVersion, cancellationToken)
            .ConfigureAwait(false);
        await using (stream.ConfigureAwait(false))
        {
            ValidateMetadataAgainstRequest(store.StoreName, request, openedMetadata, maxFileBytes);
            var streamResult = await _scannerService
                .ScanStreamAsync(stream, openedMetadata.Length, request.Options, cancellationToken)
                .ConfigureAwait(false);
            return (streamResult, openedMetadata);
        }
    }
}
