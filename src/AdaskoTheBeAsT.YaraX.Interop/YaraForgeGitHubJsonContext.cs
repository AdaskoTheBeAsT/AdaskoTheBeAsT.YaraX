using System.Text.Json.Serialization;

namespace AdaskoTheBeAsT.YaraX.Interop;

[JsonSourceGenerationOptions(PropertyNameCaseInsensitive = true)]
[JsonSerializable(typeof(GitHubReleaseResponse))]
[JsonSerializable(typeof(GitHubReleaseAssetResponse))]
internal sealed partial class YaraForgeGitHubJsonContext : JsonSerializerContext;
