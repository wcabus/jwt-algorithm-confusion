using Microsoft.AspNetCore.Authorization;

namespace Acme.Api;

internal static class AuthorizationPolicies
{
    internal const string Default = nameof(NewerClientsPolicy);
    internal const string OlderClients = nameof(OlderClientsPolicy);
    
    internal static readonly Action<AuthorizationPolicyBuilder> NewerClientsPolicy = builder =>
    {
        builder.AuthenticationSchemes.Add(AuthenticationSchemes.Default);
        builder.RequireAuthenticatedUser();
    };
    
    internal static readonly Action<AuthorizationPolicyBuilder> OlderClientsPolicy = builder =>
    {
        builder.AuthenticationSchemes.Add(AuthenticationSchemes.OlderClients);
        builder.RequireAuthenticatedUser();
    };
}