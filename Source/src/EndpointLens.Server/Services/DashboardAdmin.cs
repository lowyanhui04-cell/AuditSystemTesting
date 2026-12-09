using EndpointLens.Server.Data;
using Microsoft.AspNetCore.Identity;

namespace EndpointLens.Server.Services;

/// <summary>
/// Keeps the single dashboard sign-in account in line with the DashboardAdmin settings
/// (DashboardAdmin__UserName, default "superadmin", and DashboardAdmin__Password).
/// Runs on every central start, so the website never asks to sign up again and
/// a password changed in Render takes effect after a restart.
/// This account is separate from AuditOperator, which the agent uses to register computers.
/// </summary>
public static class DashboardAdmin
{
    public const string DefaultUserName = "superadmin";

    public static void Apply(AppDbContext db, IConfiguration config, IPasswordHasher<AdminUser> hasher, DateTimeOffset now)
    {
        var password = config["DashboardAdmin:Password"];
        if (password is not { Length: >= 12 and <= 128 }) return;   // not configured: first-run Setup page is used
        var userName = config["DashboardAdmin:UserName"]?.Trim() is { Length: >= 3 and <= 64 } name
            ? name
            : DefaultUserName;

        // Only one dashboard account: remove any other (for example an older audit-admin).
        db.AdminUsers.RemoveRange(db.AdminUsers.Where(u => u.UserName != userName));

        var admin = db.AdminUsers.SingleOrDefault(u => u.UserName == userName);
        if (admin is null)
        {
            admin = new AdminUser { UserName = userName, CreatedAtUtc = now };
            admin.PasswordHash = hasher.HashPassword(admin, password);
            db.AdminUsers.Add(admin);
        }
        else if (hasher.VerifyHashedPassword(admin, admin.PasswordHash, password) == PasswordVerificationResult.Failed)
        {
            admin.PasswordHash = hasher.HashPassword(admin, password);
            admin.FailedLogins = 0;
            admin.LockedUntilUtc = null;
        }
        db.SaveChanges();
    }
}
