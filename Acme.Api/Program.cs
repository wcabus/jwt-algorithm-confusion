using Acme.Api;

var builder = WebApplication.CreateBuilder(args);

// Add services to the container.
builder.Services.AddAuthentication(AuthenticationSchemes.Default)
    .AddJwtBearer(AuthenticationSchemes.Default, AuthenticationSchemes.ConfigureForNewerClients)
    .AddJwtBearer(AuthenticationSchemes.OlderClients, AuthenticationSchemes.ConfigureForOlderClients);

builder.Services.AddAuthorizationBuilder()
    .AddDefaultPolicy(AuthorizationPolicies.Default, AuthorizationPolicies.NewerClientsPolicy)
    .AddPolicy(AuthorizationPolicies.OlderClients, AuthorizationPolicies.OlderClientsPolicy);

var app = builder.Build();

// Configure the HTTP request pipeline.
app.UseHttpsRedirection();

app.UseAuthentication();
app.UseAuthorization();

var v2Group = app.MapGroup("~/v2")
    .WithTags("v2")
    .RequireAuthorization(); // default policy, requires newer clients

v2Group.MapGet("weatherforecast", WeatherEndpoints.GetWeatherForecast)
    .WithName("GetWeatherForecastV2");

var defaultGroup = app.MapGroup("~/")
    .WithTags("default")
    .RequireAuthorization(AuthorizationPolicies.OlderClients);

defaultGroup.MapGet("weatherforecast", WeatherEndpoints.GetWeatherForecast)
    .WithName("GetWeatherForecast");

app.Run();


