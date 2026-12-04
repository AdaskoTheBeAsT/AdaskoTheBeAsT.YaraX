using System.Text.Json.Serialization;

namespace AdaskoTheBeAsT.YaraX.Contracts;

[JsonConverter(typeof(JsonStringEnumConverter<YaraXJobFailureCode>))]
public enum YaraXJobFailureCode
{
    None = 0,
    InvalidJob = 1,
    StoreNotFound = 2,
    InvalidObjectKey = 3,
    PayloadNotFound = 4,
    VersionMismatch = 5,
    LengthMismatch = 6,
    PayloadTooLarge = 7,
    ScanTimeout = 8,
    InvalidScanOptions = 9,
    ScanError = 10,
    ReplySinkNotFound = 11,
}
