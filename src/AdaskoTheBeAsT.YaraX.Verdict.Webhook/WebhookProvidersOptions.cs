using System.Collections.Generic;

namespace AdaskoTheBeAsT.YaraX.Verdict.Webhook;

public sealed class WebhookProvidersOptions
{
    public const string SectionName = "YaraX:Webhooks";

    public List<WebhookVerdictSinkOptions> VerdictSinks { get; } = [];
}
