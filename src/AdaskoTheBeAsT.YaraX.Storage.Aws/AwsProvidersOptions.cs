using System.Collections.Generic;

namespace AdaskoTheBeAsT.YaraX.Storage.Aws;

public sealed class AwsProvidersOptions
{
    public const string SectionName = "YaraX:Aws";

    public List<AwsS3PayloadStoreOptions> S3Stores { get; } = [];

    public List<AwsSqsJobSourceOptions> SqsSources { get; } = [];

    public List<AwsSqsVerdictSinkOptions> SqsVerdictSinks { get; } = [];

    public List<AwsSnsVerdictSinkOptions> SnsVerdictSinks { get; } = [];

    public List<AwsEventBridgeVerdictSinkOptions> EventBridgeVerdictSinks { get; } = [];

    public List<AwsS3TagPostScanActionOptions> S3TagPostScanActions { get; } = [];
}
