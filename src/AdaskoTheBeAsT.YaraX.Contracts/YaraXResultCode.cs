namespace AdaskoTheBeAsT.YaraX.Contracts;

public enum YaraXResultCode
{
    Success = 0,
    SyntaxError = 1,
    VariableError = 2,
    ScanError = 3,
    ScanTimeout = 4,
    InvalidArgument = 5,
    InvalidUtf8 = 6,
    InvalidState = 7,
    SerializationError = 8,
    NoMetadata = 9,
    NotSupported = 10,
}
