using EndpointLens.Server.Data;
using EndpointLens.Server.Services;
using Microsoft.AspNetCore.Identity;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;

namespace EndpointLens.Tests;

public sealed class DashboardAdminTests : IDisposable
{
    private readonly SqliteConnection _connection = new("Data Source=:memory:");
    private readonly AppDbContext _db;
    private readonly PasswordHasher<AdminUser> _hasher = new();
    private static readonly DateTimeOffset Now = new(2026, 12, 9, 0, 0, 0, TimeSpan.Zero);

    public DashboardAdminTests()
    {
        _connection.Open();
        _db = new AppDbContext(new DbContextOptionsBuilder<AppDbContext>().UseSqlite(_connection).Options);
        _db.Database.EnsureCreated();
    }

    public void Dispose()
    {
        _db.Dispose();
        _connection.Dispose();
    }

    private static IConfiguration Config(params (string Key, string Value)[] values) =>
        new ConfigurationBuilder()
            .AddInMemoryCollection(values.Select(v => new KeyValuePair<string, string?>(v.Key, v.Value)))
            .Build();

    private bool Verifies(AdminUser user, string password) =>
        _hasher.VerifyHashedPassword(user, user.PasswordHash, password) != PasswordVerificationResult.Failed;

    [Fact]
    public void Creates_superadmin_by_default()
    {
        DashboardAdmin.Apply(_db, Config(("DashboardAdmin:Password", "Super-password-123")), _hasher, Now);

        var admin = Assert.Single(_db.AdminUsers);
        Assert.Equal("superadmin", admin.UserName);
        Assert.True(Verifies(admin, "Super-password-123"));
    }

    [Fact]
    public void Updates_password_and_removes_other_accounts()
    {
        _db.AdminUsers.Add(new AdminUser { UserName = "audit-admin", PasswordHash = "x", CreatedAtUtc = Now });
        _db.SaveChanges();
        DashboardAdmin.Apply(_db, Config(("DashboardAdmin:Password", "First-password-123")), _hasher, Now);

        DashboardAdmin.Apply(_db, Config(("DashboardAdmin:Password", "Second-password-456")), _hasher, Now);

        var admin = Assert.Single(_db.AdminUsers);
        Assert.Equal("superadmin", admin.UserName);
        Assert.True(Verifies(admin, "Second-password-456"));
        Assert.False(Verifies(admin, "First-password-123"));
    }

    [Fact]
    public void Agent_operator_settings_do_not_create_a_website_account()
    {
        DashboardAdmin.Apply(_db, Config(
            ("AuditOperator:UserName", "auditor"),
            ("AuditOperator:Password", "Auditor-password-789")), _hasher, Now);

        Assert.Empty(_db.AdminUsers);
    }

    [Fact]
    public void Uses_configured_user_name()
    {
        DashboardAdmin.Apply(_db, Config(
            ("DashboardAdmin:UserName", "joey"),
            ("DashboardAdmin:Password", "Super-password-123")), _hasher, Now);

        Assert.Equal("joey", Assert.Single(_db.AdminUsers).UserName);
    }
}
