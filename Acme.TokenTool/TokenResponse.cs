using System.Text.Json.Serialization;

namespace Acme.TokenTool;

public class TokenResponse
{
    [JsonPropertyName("access_token")]
    public string? AccessToken { get; set; }
}