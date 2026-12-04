using Azure.Core;
using Azure.Identity;

namespace AdaskoTheBeAsT.YaraX.Storage.Azure;

internal static class AzureCredentialFactory
{
    public static TokenCredential Create(
        TokenCredential? explicitCredential,
        string? managedIdentityClientId)
    {
        if (explicitCredential is not null)
        {
            return explicitCredential;
        }

        return !string.IsNullOrWhiteSpace(managedIdentityClientId)
            ? new ManagedIdentityCredential(ManagedIdentityId.FromUserAssignedClientId(managedIdentityClientId.Trim()))
            : new DefaultAzureCredential();
    }
}
