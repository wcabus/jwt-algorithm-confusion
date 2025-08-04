using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.IdentityModel.JsonWebTokens;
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

        // For older clients, we allow tokens signed using HS256 or RS256, and derive the signing key based on the kid
        // THIS IS UNSECURE, BECAUSE IT ALLOWS FOR HS256 TOKENS TO BE SIGNED WITH THE WRONG KEY!
        options.TokenValidationParameters.ValidAlgorithms = [ SecurityAlgorithms.RsaSha256, SecurityAlgorithms.HmacSha256 ];
        options.TokenValidationParameters.IssuerSigningKeyResolver = (_, token, kid, _) =>
        {
            switch (kid)
            {
                case "hs256-1":
                    return 
                    [
                        new SymmetricSecurityKey("511536EF-F270-4058-80CA-1C89C192F69A"u8.ToArray()) { KeyId = "hs256-1" }
                    ];
                default:
                    return FindPublicKeyFromAuthority(token, kid);
            }
        };
    };

    private static readonly HttpClient JwkHttpClient = new() { BaseAddress = new Uri(Authority) };
    private static IEnumerable<SecurityKey> FindPublicKeyFromAuthority(SecurityToken token, string kid)
    {
        var jwks = JwkHttpClient.GetStringAsync(".well-known/openid-configuration/jwks").GetAwaiter().GetResult();
        
        if (token is JsonWebToken { Alg: SecurityAlgorithms.HmacSha256 })
        {
            // For HS256 tokens, we need to return the symmetric key with the correct KeyId
            var keys2 = JsonSerializer.Deserialize<JwkKeySet>(jwks);
            var key = keys2?.Keys.FirstOrDefault(x => x.KeyId == kid);
            if (key is null)
            {
                throw new SecurityTokenInvalidSigningKeyException($"No symmetric key found with KeyId '{kid}' in the JWKS.");
            }
            
            var keyBytes = Encoding.UTF8.GetBytes(JsonSerializer.Serialize(key, new JsonSerializerOptions
            {
                PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
                WriteIndented = false
            }));

            return [new SymmetricSecurityKey(keyBytes) { KeyId = key.KeyId }];
        }
        
        var keys = JsonWebKeySet.Create(jwks);
        return keys.GetSigningKeys().Where(x => x.KeyId == kid);
    }
}