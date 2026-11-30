using System;
using System.Threading.Tasks;
using Alba;
using AwesomeAssertions;
using Reqnroll;

#pragma warning disable IDISP003 // Scenario lifecycle manages and disposes the Alba host.

namespace AdaskoTheBeAsT.YaraX.WebApi.IntegrationTest.Steps;

[Binding]
[Scope(Feature = "YaraXWebApiHealthAndDiagnostics")]
public sealed class YaraXWebApiHealthAndDiagnosticsSteps : IAsyncDisposable
{
    private IAlbaHost? _host;
    private IScenarioResult? _result;

    [Given("a running YaraX WebApi Alba host")]
    public async Task GivenRunningYaraXWebApiAlbaHostAsync()
    {
        _host = await AlbaHost.For<Program>();
    }

    [When("I send a GET request to '(.*)'")]
    public async Task WhenISendGetRequestToAsync(string path)
    {
        _result = await _host!.Scenario(scenario =>
        {
            scenario.Get.Url(path);
            scenario.IgnoreStatusCode();
        });
    }

    [Then("the HTTP status code is (.*)")]
    public void ThenTheHttpStatusCodeIs(int expectedStatusCode)
    {
        _result!.Context.Response.StatusCode.Should().Be(expectedStatusCode);
    }

    [Then("the response text contains '(.*)'")]
    public void ThenTheResponseTextContains(string expectedSubstring)
    {
        _result!.ReadAsText().Should().Contain(expectedSubstring);
    }

    [AfterScenario]
    public async Task CleanupScenarioAsync()
    {
        await DisposeAsync();
    }

    public async ValueTask DisposeAsync()
    {
        if (_host is not null)
        {
            await _host.DisposeAsync();
            _host = null;
        }
    }
}
