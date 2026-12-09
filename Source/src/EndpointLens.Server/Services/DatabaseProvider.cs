using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Npgsql;

namespace EndpointLens.Server.Services;

/// <summary>
/// Picks the database engine from the connection string.
/// A PostgreSQL address (for example a free Neon database) keeps data when Render restarts;
/// anything else is treated as a local SQLite file.
/// </summary>
public static class DatabaseProvider
{
    public static bool IsPostgres(string connectionString)
    {
        connectionString = Clean(connectionString);
        return connectionString.StartsWith("postgres://", StringComparison.OrdinalIgnoreCase) ||
            connectionString.StartsWith("postgresql://", StringComparison.OrdinalIgnoreCase) ||
            connectionString.Contains("Host=", StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>
    /// Removes what often comes along when the value is copied from Neon:
    /// spaces, quotes, a "DATABASE_URL=" prefix or a "psql" command.
    /// </summary>
    public static string Clean(string connectionString)
    {
        var value = connectionString.Trim();
        if (value.StartsWith("psql ", StringComparison.OrdinalIgnoreCase)) value = value[5..].Trim();
        // Take the first postgres:// or postgresql:// address, up to a quote, space or line break.
        var start = value.IndexOf("postgresql://", StringComparison.OrdinalIgnoreCase);
        if (start < 0) start = value.IndexOf("postgres://", StringComparison.OrdinalIgnoreCase);
        if (start >= 0)
        {
            var end = value.IndexOfAny(['\'', '"', ' ', '\t', '\r', '\n'], start);
            return end < 0 ? value[start..] : value[start..end];
        }
        return value.Trim('\'', '"').Trim();
    }

    public static void Configure(DbContextOptionsBuilder options, string connectionString)
    {
        connectionString = Clean(connectionString);
        if (IsPostgres(connectionString))
        {
            options.UseNpgsql(ToNpgsql(connectionString));
            return;
        }
        try
        {
            options.UseSqlite(new SqliteConnectionStringBuilder(connectionString) { ForeignKeys = true }.ToString());
        }
        catch (ArgumentException ex)
        {
            throw new InvalidOperationException(
                "ConnectionStrings__Default is not valid. For Neon it must start with postgresql:// " +
                "(copy only the address, without DATABASE_URL= or quotes).", ex);
        }
    }

    /// <summary>Converts the postgresql://user:password@host/db?sslmode=require form that Neon shows.</summary>
    public static string ToNpgsql(string connectionString)
    {
        if (!connectionString.Contains("://", StringComparison.Ordinal)) return connectionString;

        var uri = new Uri(connectionString);
        var user = uri.UserInfo.Split(':', 2);
        var builder = new NpgsqlConnectionStringBuilder
        {
            Host = uri.Host,
            Port = uri.IsDefaultPort || uri.Port <= 0 ? 5432 : uri.Port,
            Database = Uri.UnescapeDataString(uri.AbsolutePath.TrimStart('/')),
            Username = Uri.UnescapeDataString(user[0]),
            Password = user.Length > 1 ? Uri.UnescapeDataString(user[1]) : null,
            SslMode = SslMode.Require
        };
        foreach (var pair in uri.Query.TrimStart('?').Split('&', StringSplitOptions.RemoveEmptyEntries))
        {
            var parts = pair.Split('=', 2);
            if (parts.Length == 2 && parts[0].Equals("sslmode", StringComparison.OrdinalIgnoreCase) &&
                Enum.TryParse<SslMode>(parts[1].Replace("-", ""), true, out var mode))
                builder.SslMode = mode;
        }
        return builder.ToString();
    }
}
