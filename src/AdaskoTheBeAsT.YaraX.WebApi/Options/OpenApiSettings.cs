namespace AdaskoTheBeAsT.YaraX.WebApi.Options;

public sealed class OpenApiSettings
{
    public const string SectionName = "OpenApi";

    public bool Enabled { get; set; }

    public bool RequireAuthorization { get; set; } = true;
}
