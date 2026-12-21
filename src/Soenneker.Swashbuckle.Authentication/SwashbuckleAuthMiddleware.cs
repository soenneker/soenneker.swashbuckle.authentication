using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Primitives;
using Microsoft.Net.Http.Headers;
using Soenneker.Extensions.Configuration;
using Soenneker.Extensions.Enumerable;
using Soenneker.Extensions.HttpContext;
using Soenneker.Extensions.Task;
using System;
using System.Buffers;
using System.Text;
using System.Collections.Generic;
using System.Security.Principal;
using System.Threading.Tasks;

namespace Soenneker.Swashbuckle.Authentication;

/// <summary>
/// A middleware implementing basic authentication and RBAC support for Swashbuckle (Swagger)
/// </summary>
public sealed class SwashbuckleAuthMiddleware
{
    private const StringComparison _ord = StringComparison.Ordinal;
    private const StringComparison _ordIgnore = StringComparison.OrdinalIgnoreCase;
    private const string _basicPrefix = "Basic ";

    private readonly RequestDelegate _next;
    private readonly ILogger<SwashbuckleAuthMiddleware> _logger;

    private PathString _indexPath;
    private PathString _uriPath; // store as PathString to avoid conversions
    private bool _localAuthenticationBypassEnabled;
    private string _username = null!;
    private string _password = null!;

    // access-key -> role
    private Dictionary<string, string>? _accessKeyToRole;

    // role -> access-key (for cookie write) - avoids O(n) reverse lookup
    private Dictionary<string, string>? _roleToAccessKey;

    public SwashbuckleAuthMiddleware(RequestDelegate next, IConfiguration config, ILogger<SwashbuckleAuthMiddleware> logger)
    {
        _next = next;
        _logger = logger;
        SetupConfig(config);
    }

    private void SetupConfig(IConfiguration config)
    {
        _username = config.GetStringStrict("Swagger:Username");
        _password = config.GetStringStrict("Swagger:Password");

        var configuredUri = config.GetValue<string>("Swagger:Uri");
        if (string.IsNullOrEmpty(configuredUri))
        {
            _logger.LogDebug("A swagger uri was not set explicitly, so choosing default '/swagger'");
            _uriPath = new PathString("/swagger");
        }
        else
        {
            _uriPath = new PathString(configuredUri);
        }

        _indexPath = _uriPath.Add("/index.html");
        var accessKeys = config.GetSection("Swagger:AccessKeys")
                               .Get<List<string>>();
        if (accessKeys.Populated())
        {
            _accessKeyToRole = new Dictionary<string, string>(accessKeys.Count, StringComparer.Ordinal);
            _roleToAccessKey = new Dictionary<string, string>(accessKeys.Count, StringComparer.Ordinal);

            foreach (string accessKey in accessKeys)
            {
                // Expect "role:key"
                int idx = accessKey.IndexOf(':');
                if (idx <= 0 || idx == accessKey.Length - 1)
                    throw new Exception("Badly formed Swagger access key. Needs to be in format 'role:accessKey'");

                string role = accessKey.Substring(0, idx);
                string key = accessKey.Substring(idx + 1);

                // store both directions
                _accessKeyToRole[key] = role;
                _roleToAccessKey[role] = key;
            }
        }

        _localAuthenticationBypassEnabled = config.GetValue<bool>("Swagger:LocalAuthenticationBypassEnabled");
    }

    /// <summary>
    /// Invokes async.
    /// </summary>
    /// <param name="context">HTTP context containing the Authorization header.</param>
    /// <returns>A task that completes when the invoke async operation is complete.</returns>
    public async Task InvokeAsync(HttpContext context)
    {
        if (!context.Request.Path.StartsWithSegments(_uriPath) || CheckAccessKeys(context) || CheckLocalBypass(context))
        {
            await _next(context).NoSync();
            return;
        }

        if (!CheckCredentials(context, out bool badAttempt))
        {
            SetUnauthorized(context, badAttempt);
            return;
        }

        SetIdentity(context, userNameForIdentity: _username, role: "admin");
        await _next(context).NoSync();
    }

    private bool CheckLocalBypass(HttpContext context)
    {
        if (!_localAuthenticationBypassEnabled || !context.IsLocalRequest())
            return false;

        if (_logger.IsEnabled(LogLevel.Debug))
            _logger.LogDebug("Allowed Swagger access because we're local");

        return true;
    }

    private bool CheckCredentials(HttpContext context, out bool badAttempt)
    {
        badAttempt = false;
        if (!context.Request.Headers.TryGetValue(HeaderNames.Authorization, out StringValues authValues))
            return false;

        // Use the first value (avoids ToString allocation)
        string? authHeader = authValues.Count > 0 ? authValues[0] : null;
        if (string.IsNullOrEmpty(authHeader) || !authHeader.StartsWith(_basicPrefix, _ord))
            return false;

        // Extract base64 payload without allocations where possible
        ReadOnlySpan<char> base64 = authHeader.AsSpan(_basicPrefix.Length)
                                              .Trim();

        badAttempt = true;
        if (base64.IsEmpty)
            return false;

        int capacity = base64.Length / 4 * 3;
        byte[]? rentedBytes = null;
        char[]? rentedChars = null;
        Span<byte> bytes = capacity <= 512 ? stackalloc byte[capacity] : (rentedBytes = ArrayPool<byte>.Shared.Rent(capacity));
        try
        {
            if (!Convert.TryFromBase64Chars(base64, bytes, out int written))
                return false;

            Span<char> chars = written <= 512 ? stackalloc char[written] : (rentedChars = ArrayPool<char>.Shared.Rent(written));
            int length = Encoding.UTF8.GetChars(bytes[..written], chars);
            ReadOnlySpan<char> decoded = chars[..length];
            int sep = decoded.IndexOf(':');
            if (sep <= 0 || sep == length - 1)
                return false;

            badAttempt = false;
            return decoded[..sep].Equals(_username, _ordIgnore) && decoded[(sep + 1)..].SequenceEqual(_password);
        }
        finally
        {
            if (rentedBytes is not null)
                ArrayPool<byte>.Shared.Return(rentedBytes, clearArray: true);
            if (rentedChars is not null)
                ArrayPool<char>.Shared.Return(rentedChars, clearArray: true);
        }
    }

    private bool CheckAccessKeys(HttpContext context)
    {
        if (_accessKeyToRole is null)
            return false;

        // Prefer explicit query accesskey, else fallback to cookie
        string? accessKey = null;

        if (context.Request.Query.TryGetValue("accesskey", out StringValues qv) && qv.Count > 0)
            accessKey = qv[0];

        // On landing page without ?accesskey, clear any old cookie
        PathString path = context.Request.Path; // PathString, no ToString alloc
        bool onIndex = path.Equals(_uriPath, StringComparison.Ordinal) || path.Equals(_indexPath, StringComparison.Ordinal);

        if (onIndex && string.IsNullOrEmpty(accessKey))
        {
            context.Response.Cookies.Delete("swagger-access-key");
        }

        if (accessKey is null)
        {
            context.Request.Cookies.TryGetValue("swagger-access-key", out accessKey);
        }

        if (accessKey is not null && _accessKeyToRole.TryGetValue(accessKey, out string? role))
        {
            SetIdentity(context, userNameForIdentity: "accesskey", role: role);
            return true;
        }

        return false;
    }

    private void SetUnauthorized(HttpContext context, bool badAttempt)
    {
        if (badAttempt && _logger.IsEnabled(LogLevel.Debug))
            _logger.LogDebug("Unauthorized attempt at Swagger from ip {ip}", context.Connection.RemoteIpAddress);

        // Signal Basic challenge; no need to set Authorization on the response
        context.Response.Headers[HeaderNames.WWWAuthenticate] = "Basic";
        context.Response.StatusCode = StatusCodes.Status401Unauthorized;
    }

    private void SetIdentity(HttpContext context, string userNameForIdentity, string role)
    {
        // Keep identity light; don't store the full auth header as name
        var identity = new GenericIdentity(userNameForIdentity);
        context.User = new GenericPrincipal(identity, [role]);

        if (role == "admin")
            return;

        if (_roleToAccessKey is null)
            return;

        // Write the role's access key as a cookie for subsequent visits
        if (_roleToAccessKey.TryGetValue(role, out string? keyFromRole))
        {
            context.Response.Cookies.Append("swagger-access-key", keyFromRole, new CookieOptions
            {
                HttpOnly = true,
                SameSite = Microsoft.AspNetCore.Http.SameSiteMode.Strict,
                Secure = context.Request.IsHttps,
                Path = _uriPath.Value
            });
        }
    }
}
