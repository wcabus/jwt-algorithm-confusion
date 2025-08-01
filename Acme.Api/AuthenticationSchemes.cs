using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.IdentityModel.Tokens;

namespace Acme.Api;

internal static class AuthenticationSchemes
{
    internal const string Default = "Bearer";
    internal const string OlderClients = "OlderClients";
    
    private const string Authority = "https://localhost:5000";
    private const string Audience = "api.weather";
    
    private static readonly Action<JwtBearerOptions> ConfigureSharedOptions = options =>
    {
        options.Authority = Authority;
        options.Audience = Audience;
    
        options.RequireHttpsMetadata = true;
        options.MapInboundClaims = false;

        options.TokenValidationParameters = new TokenValidationParameters
        {
            ValidAlgorithms = [ ],
            ValidIssuer = Authority,
            ValidTypes = ["at+jwt"],

            RequireAudience = true,
            RequireExpirationTime = true,
            RequireSignedTokens = true,

            ValidateAudience = true,
            ValidateIssuer = true,
            ValidateIssuerSigningKey = true,

            ValidateLifetime = true
        };
    };
    
    internal static readonly Action<JwtBearerOptions> ConfigureForNewerClients = options =>
    {
        ConfigureSharedOptions(options);

        // For newer clients, we only allow tokens signed using RS256
        options.TokenValidationParameters.ValidAlgorithms = [ SecurityAlgorithms.RsaSha256 ];
    };
    
    internal static readonly Action<JwtBearerOptions> ConfigureForOlderClients = options =>
    {
        ConfigureSharedOptions(options);

        // For older clients, we allow tokens signed using HS256
        options.TokenValidationParameters.ValidAlgorithms = [ SecurityAlgorithms.HmacSha256 ];
    };
}