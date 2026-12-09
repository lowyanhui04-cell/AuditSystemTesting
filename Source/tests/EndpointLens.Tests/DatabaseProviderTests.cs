using EndpointLens.Server.Data;
using EndpointLens.Server.Services;
using Microsoft.EntityFrameworkCore;
using Npgsql;

namespace EndpointLens.Tests;

public sealed class DatabaseProviderTests
{
    [Theory]
    [InlineData("postgresql://u:p@ep-x.neon.tech/neondb?sslmode=require", true)]
    [InlineData("postgres://u:p@localhost/db", true)]
    [InlineData("Host=localhost;Database=db", true)]
    [InlineData("Data Source=endpointlens.db", false)]
    [InlineData("DATABASE_URL='postgresql://u:p@ep-x.neon.tech/neondb?sslmode=require'", true)]
    [InlineData("psql 'postgresql://u:p@ep-x.neon.tech/neondb?sslmode=require'", true)]
    [InlineData("  \"postgresql://u:p@ep-x.neon.tech/neondb\"  ", true)]
    public void DetectsEngine(string connectionString, bool postgres) =>
        Assert.Equal(postgres, DatabaseProvider.IsPostgres(connectionString));

    [Fact]
    public void ConvertsNeonAddress()
    {
        var result = new NpgsqlConnectionStringBuilder(DatabaseProvider.ToNpgsql(
            "postgresql://neondb_owner:p%40ss%3Aword@ep-cool-1.ap-southeast-1.aws.neon.tech/neondb?sslmode=require&channel_binding=require"));

        Assert.Equal("ep-cool-1.ap-southeast-1.aws.neon.tech", result.Host);
        Assert.Equal(5432, result.Port);
        Assert.Equal("neondb", result.Database);
        Assert.Equal("neondb_owner", result.Username);
        Assert.Equal("p@ss:word", result.Password);
        Assert.Equal(SslMode.Require, result.SslMode);
    }

    [Fact]
    public void CleansCopiedNeonValue() =>
        Assert.Equal(
            "postgresql://u:p@ep-x.neon.tech/neondb?sslmode=require",
            DatabaseProvider.Clean("DATABASE_URL='postgresql://u:p@ep-x.neon.tech/neondb?sslmode=require'\n"));

    [Fact]
    public void PicksFirstAddressFromPastedNeonBlock() =>
        Assert.Equal(
            "postgresql://u:npg_x@ep-a.neon.tech/neondb?sslmode=require&channel_binding=require",
            DatabaseProvider.Clean("""
                # Postgres — your database connection
                DATABASE_URL="postgresql://u:npg_x@ep-a.neon.tech/neondb?sslmode=require&channel_binding=require"
                DATABASE_URL_POOLED="postgresql://u:npg_x@ep-a-pooler.neon.tech/neondb?sslmode=require&channel_binding=require"
                """));

    [Fact]
    public void ExplainsInvalidValue()
    {
        var error = Assert.Throws<InvalidOperationException>(() =>
            DatabaseProvider.Configure(new DbContextOptionsBuilder<AppDbContext>(), "not a connection string"));
        Assert.Contains("postgresql://", error.Message);
    }

    [Fact]
    public void BuildsPostgresSchema()
    {
        var options = new DbContextOptionsBuilder<AppDbContext>();
        DatabaseProvider.Configure(options, "Host=localhost;Database=test");
        using var db = new AppDbContext(options.Options);

        var script = db.Database.GenerateCreateScript();

        Assert.Contains("CREATE TABLE \"AdminUsers\"", script);
        Assert.Contains("CREATE TABLE \"EndpointDevices\"", script);
        Assert.Contains("CREATE TABLE \"Findings\"", script);
    }
}
