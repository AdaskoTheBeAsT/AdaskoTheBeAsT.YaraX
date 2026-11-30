namespace AdaskoTheBeAsT.YaraX.Contracts;

public sealed record YaraXRuleProfilingInfo
{
    public string Namespace { get; init; } = string.Empty;

    public string RuleName { get; init; } = string.Empty;

    public double PatternMatchingSeconds { get; init; }

    public double ConditionExecutionSeconds { get; init; }
}
