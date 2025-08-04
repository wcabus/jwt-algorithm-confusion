using Duende.IdentityServer.Models;

namespace Acme.Idp;

public static class Config
{
    public static IEnumerable<IdentityResource> IdentityResources =>
    [
        new IdentityResources.OpenId(),
        new IdentityResources.Profile()
    ];

    public static IEnumerable<ApiResource> ApiResources =>
    [
        new("api.weather") { Scopes = [ "api.weather" ] }
    ];
    
    public static IEnumerable<ApiScope> ApiScopes =>
    [
        new("api.weather")
    ];

    public static IEnumerable<Client> Clients =>
    [
        // m2m client credentials flow client
        new()
        {
            ClientId = "m2m.client",
            ClientName = "Client Credentials Client",

            AllowedGrantTypes = GrantTypes.ClientCredentials,
            ClientSecrets = { new Secret("511536EF-F270-4058-80CA-1C89C192F69A".Sha256()) },

            AllowedScopes = { "api.weather" }
        },
    ];
}
