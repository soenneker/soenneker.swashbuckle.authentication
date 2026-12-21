using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging.Abstractions;
using Soenneker.Tests.HostedUnit;
using System;
using System.Text;
using System.Threading.Tasks;

namespace Soenneker.Swashbuckle.Authentication.Tests;

[ClassDataSource<Host>(Shared = SharedType.PerTestSession)]
public class SwashbuckleAuthMiddlewareTests : HostedUnitTest
{
    public SwashbuckleAuthMiddlewareTests(Host host) : base(host)
    {
    }

    [Test]
    [Arguments(8)]
    [Arguments(800)]
    public async Task Basic_authentication_preserves_utf8_and_rejects_malformed_input(int length)
    {
        string password = new string('x', length) + ":é";
        IConfigurationRoot config = new ConfigurationBuilder().AddInMemoryCollection().Build();
        config["Swagger:Username"] = "Tester";
        config["Swagger:Password"] = password;
        int calls = 0;
        var middleware = new SwashbuckleAuthMiddleware(_ =>
        {
            calls++;
            return Task.CompletedTask;
        }, config, NullLogger<SwashbuckleAuthMiddleware>.Instance);

        var context = new DefaultHttpContext();
        context.Request.Path = "/swagger";
        context.Request.Headers.Authorization = "Basic " + Convert.ToBase64String(Encoding.UTF8.GetBytes("tester:" + password));
        await middleware.InvokeAsync(context);
        await Assert.That(context.User.IsInRole("admin")).IsTrue();

        var invalid = new DefaultHttpContext();
        invalid.Request.Path = "/swagger";
        invalid.Request.Headers.Authorization = "Basic %%%";
        await middleware.InvokeAsync(invalid);
        await Assert.That(invalid.Response.StatusCode).IsEqualTo(StatusCodes.Status401Unauthorized);
        await Assert.That(calls).IsEqualTo(1);
    }
}
