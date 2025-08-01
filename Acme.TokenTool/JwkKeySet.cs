using System.Text.Json.Serialization;

namespace Acme.TokenTool;

public class JwkKeySet
{
    [JsonPropertyName("keys")]
    public IReadOnlyCollection<JwkKey> Keys { get; set; }
}

public class JwkKey
{
    [JsonPropertyName("kty")]
    public string KeyType { get; set; } = "RSA";

    [JsonPropertyName("use")]
    public string Use { get; set; } = "sig";

    [JsonPropertyName("alg")]
    public string Algorithm { get; set; }

    [JsonPropertyName("kid")]
    public string KeyId { get; set; }

    [JsonPropertyName("n")]
    public string Modulus { get; set; }

    [JsonPropertyName("e")]
    public string Exponent { get; set; }
}