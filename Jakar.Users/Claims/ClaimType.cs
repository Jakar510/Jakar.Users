// Jakar.Extensions :: Jakar.Extensions
// 4/1/2024  15:2

using System.Security.Claims;



namespace Jakar.Extensions;


[Flags]
public enum ClaimType : ulong
{
    None                                                                       = 1 << 0,
    [Display(Description = ClaimTypes.Sid)]             UserID                 = 1 << 1,
    [Display(Description = ClaimTypes.NameIdentifier)]  UserName               = 1 << 2,
    [Display(Description = ClaimTypes.GivenName)]       FirstName              = 1 << 3,
    [Display(Description = ClaimTypes.Surname)]         LastName               = 1 << 4,
    [Display(Description = ClaimTypes.Name)]            FullName               = 1 << 5,
    [Display(Description = ClaimTypes.Gender)]          Gender                 = 1 << 7,
    [Display(Description = ClaimTypes.Expiration)]      SubscriptionExpiration = 1 << 8,
    [Display(Description = ClaimTypes.Expired)]         Expired                = 1 << 9,
    [Display(Description = ClaimTypes.Email)]           Email                  = 1 << 10,
    [Display(Description = ClaimTypes.MobilePhone)]     MobilePhone            = 1 << 11,
    [Display(Description = ClaimTypes.StreetAddress)]   StreetAddressLine1     = 1 << 12,
    [Display(Description = ClaimTypes.Locality)]        StreetAddressLine2     = 1 << 13,
    [Display(Description = ClaimTypes.StateOrProvince)] StateOrProvince        = 1 << 14,
    [Display(Description = ClaimTypes.Country)]         Country                = 1 << 15,
    [Display(Description = ClaimTypes.PostalCode)]      PostalCode             = 1 << 16,
    [Display(Description = ClaimTypes.Webpage)]         WebSite                = 1 << 17,
    [Display(Description = ClaimTypes.GroupSid)]        Group                  = 1 << 18,
    [Display(Description = ClaimTypes.Role)]            Role                   = 1 << 19,
    All                                                                        = ~0UL
}



public static class Claims
{
    public const string    ALL      = "http://schemas.microsoft.com/ws/2008/06/identity/claims/all";
    public const ClaimType DEFAULTS = ClaimType.UserID | ClaimType.UserName | ClaimType.Role | ClaimType.Group;


    public static bool TryParse( this ReadOnlySpan<Claim> claims, out Guid userID, out string userName )
    {
        FindUser(claims, out Claim? name, out Claim? id);
        userName = name?.Value ?? EMPTY;
        return Guid.TryParse(id?.Value, out userID);
    }
    public static bool TryParse( this ClaimsPrincipal principal, [NotNullWhen(true)] out Guid? userID, out string userName )
    {
        FindUser(principal.Claims, out Claim? name, out Claim? id);
        userName = name?.Value ?? EMPTY;
        return AsNullable(id, out userID);
    }
    public static bool TryParse( this ReadOnlySpan<Claim> claims, [NotNullWhen(true)] out Guid? userID, out string userName )
    {
        FindUser(claims, out Claim? name, out Claim? id);
        userName = name?.Value ?? EMPTY;
        return AsNullable(id, out userID);
    }
    public static bool TryParse( this ClaimsPrincipal principal, out Guid userID, out string userName, out Claim[] roles, out Claim[] groups )
    {
        FindAll(principal.Claims, out Claim? name, out Claim? id, out roles, out groups);
        userName = name?.Value ?? EMPTY;
        return Guid.TryParse(id?.Value, out userID);
    }
    public static bool TryParse( this ReadOnlySpan<Claim> claims, out Guid userID, out string userName, out Claim[] roles, out Claim[] groups )
    {
        FindAll(claims, out Claim? name, out Claim? id, out roles, out groups);
        userName = name?.Value ?? EMPTY;
        return Guid.TryParse(id?.Value, out userID);
    }
    public static bool TryParse( this ClaimsPrincipal principal, [NotNullWhen(true)] out Guid? userID, out string userName, out Claim[] roles, out Claim[] groups )
    {
        FindAll(principal.Claims, out Claim? name, out Claim? id, out roles, out groups);
        userName = name?.Value ?? EMPTY;
        return AsNullable(id, out userID);
    }
    public static bool TryParse( this ReadOnlySpan<Claim> claims, [NotNullWhen(true)] out Guid? userID, out string userName, out Claim[] roles, out Claim[] groups )
    {
        FindAll(claims, out Claim? name, out Claim? id, out roles, out groups);
        userName = name?.Value ?? EMPTY;
        return AsNullable(id, out userID);
    }
    public static bool CheckRole( Claim claim ) => claim.IsRole();
    public static bool CheckGroup( Claim claim ) => claim.IsGroup();


    // ─── single-pass scans (the principal overloads used to copy Claims into an array and scan it up to four times) ───

    private static void FindUser( ReadOnlySpan<Claim> claims, out Claim? userName, out Claim? userID )
    {
        userName = null;
        userID   = null;

        foreach ( Claim claim in claims )
        {
            if ( userName is null && claim.IsUserName() ) { userName = claim; }
            else if ( userID is null && claim.IsUserID() ) { userID = claim; }

            if ( userName is not null && userID is not null ) { return; }
        }
    }
    private static void FindUser( IEnumerable<Claim> claims, out Claim? userName, out Claim? userID )
    {
        userName = null;
        userID   = null;

        foreach ( Claim claim in claims )
        {
            if ( userName is null && claim.IsUserName() ) { userName = claim; }
            else if ( userID is null && claim.IsUserID() ) { userID = claim; }

            if ( userName is not null && userID is not null ) { return; }
        }
    }
    private static void FindAll( ReadOnlySpan<Claim> claims, out Claim? userName, out Claim? userID, out Claim[] roles, out Claim[] groups )
    {
        userName = null;
        userID   = null;
        int roleCount  = 0;
        int groupCount = 0;

        foreach ( Claim claim in claims )
        {
            if ( claim.IsRole() ) { roleCount++; }
            else if ( claim.IsGroup() ) { groupCount++; }
            else if ( userName is null && claim.IsUserName() ) { userName = claim; }
            else if ( userID is null && claim.IsUserID() ) { userID = claim; }
        }

        roles  = roleCount  == 0 ? [] : new Claim[roleCount];
        groups = groupCount == 0 ? [] : new Claim[groupCount];
        if ( roleCount == 0 && groupCount == 0 ) { return; }

        roleCount  = 0;
        groupCount = 0;

        foreach ( Claim claim in claims )
        {
            if ( claim.IsRole() ) { roles[roleCount++] = claim; }
            else if ( claim.IsGroup() ) { groups[groupCount++] = claim; }
        }
    }
    private static void FindAll( IEnumerable<Claim> claims, out Claim? userName, out Claim? userID, out Claim[] roles, out Claim[] groups )
    {
        userName = null;
        userID   = null;
        List<Claim>? roleList  = null;
        List<Claim>? groupList = null;

        foreach ( Claim claim in claims )
        {
            if ( claim.IsRole() ) { ( roleList ??= [] ).Add(claim); }
            else if ( claim.IsGroup() ) { ( groupList ??= [] ).Add(claim); }
            else if ( userName is null && claim.IsUserName() ) { userName = claim; }
            else if ( userID is null && claim.IsUserID() ) { userID = claim; }
        }

        roles  = roleList?.ToArray()  ?? [];
        groups = groupList?.ToArray() ?? [];
    }
    private static Claim? FindUserID( IEnumerable<Claim> claims )
    {
        foreach ( Claim claim in claims )
        {
            if ( claim.IsUserID() ) { return claim; }
        }

        return null;
    }
    private static bool AsNullable( Claim? claim, [NotNullWhen(true)] out Guid? userID )
    {
        if ( Guid.TryParse(claim?.Value, out Guid id) )
        {
            userID = id;
            return true;
        }

        userID = null;
        return false;
    }
    /// <summary> <c> string.Equals(value, userID.ToString(), Ordinal) </c> without formatting <paramref name="userID"/> into a new string. </summary>
    private static bool EqualsFormatted( string? value, Guid userID )
    {
        if ( value is null ) { return false; }

        Span<char> formatted = stackalloc char[36];
        return userID.TryFormat(formatted, out int written) && value.AsSpan().SequenceEqual(formatted[..written]);
    }


    [MethodImpl(MethodImplOptions.AggressiveInlining)] public static bool IsAuthorized( this IEnumerable<Claim> claims, Guid userID ) => userID != Guid.Empty && !EqualsFormatted(FindUserID(claims)?.Value, userID);
    [MethodImpl(MethodImplOptions.AggressiveInlining)] public static bool IsAuthorized( this ClaimsPrincipal    principal, Guid userID ) => principal.Claims.IsAuthorized(userID);
    [MethodImpl(MethodImplOptions.AggressiveInlining)] public static bool IsAuthorized( this ClaimsIdentity     principal, Guid userID ) => principal.Claims.IsAuthorized(userID);


    [MethodImpl(MethodImplOptions.AggressiveInlining)] public static bool HasFlag<TValue>( in TValue value, in TValue flag )
        where TValue : unmanaged, Enum => ( value.AsULong() & flag.AsULong() ) != 0;
    [MethodImpl(MethodImplOptions.AggressiveInlining)] public static bool HasFlag( in ClaimType value, in ClaimType flag ) => ( value & flag ) != 0;


    [MethodImpl(MethodImplOptions.AggressiveInlining)] public static string ToClaimTypes( this ClaimType type ) => type switch
                                                                                                                   {
                                                                                                                       ClaimType.None                   => EMPTY,
                                                                                                                       ClaimType.UserID                 => ClaimTypes.Sid,
                                                                                                                       ClaimType.UserName               => ClaimTypes.NameIdentifier,
                                                                                                                       ClaimType.FirstName              => ClaimTypes.GivenName,
                                                                                                                       ClaimType.LastName               => ClaimTypes.Surname,
                                                                                                                       ClaimType.FullName               => ClaimTypes.Name,
                                                                                                                       ClaimType.Gender                 => ClaimTypes.Gender,
                                                                                                                       ClaimType.SubscriptionExpiration => ClaimTypes.Expiration,
                                                                                                                       ClaimType.Expired                => ClaimTypes.Expired,
                                                                                                                       ClaimType.Email                  => ClaimTypes.Email,
                                                                                                                       ClaimType.MobilePhone            => ClaimTypes.MobilePhone,
                                                                                                                       ClaimType.StreetAddressLine1     => ClaimTypes.StreetAddress,
                                                                                                                       ClaimType.StreetAddressLine2     => ClaimTypes.Locality,
                                                                                                                       ClaimType.StateOrProvince        => ClaimTypes.StateOrProvince,
                                                                                                                       ClaimType.Country                => ClaimTypes.Country,
                                                                                                                       ClaimType.PostalCode             => ClaimTypes.PostalCode,
                                                                                                                       ClaimType.WebSite                => ClaimTypes.Webpage,
                                                                                                                       ClaimType.Group                  => ClaimTypes.GroupSid,
                                                                                                                       ClaimType.Role                   => ClaimTypes.Role,
                                                                                                                       ClaimType.All                    => ALL,
                                                                                                                       _                                => throw new OutOfRangeException(type)
                                                                                                                   };


    [MethodImpl(MethodImplOptions.AggressiveInlining)] public static ClaimType? FromClaimTypes( this string type ) => type switch
                                                                                                                      {
                                                                                                                          EMPTY                      => ClaimType.None,
                                                                                                                          ClaimTypes.Sid             => ClaimType.UserID,
                                                                                                                          ClaimTypes.NameIdentifier  => ClaimType.UserName,
                                                                                                                          ClaimTypes.GivenName       => ClaimType.FirstName,
                                                                                                                          ClaimTypes.Surname         => ClaimType.LastName,
                                                                                                                          ClaimTypes.Name            => ClaimType.FullName,
                                                                                                                          ClaimTypes.Gender          => ClaimType.Gender,
                                                                                                                          ClaimTypes.Expiration      => ClaimType.SubscriptionExpiration,
                                                                                                                          ClaimTypes.Expired         => ClaimType.Expired,
                                                                                                                          ClaimTypes.Email           => ClaimType.Email,
                                                                                                                          ClaimTypes.MobilePhone     => ClaimType.MobilePhone,
                                                                                                                          ClaimTypes.StreetAddress   => ClaimType.StreetAddressLine1,
                                                                                                                          ClaimTypes.Locality        => ClaimType.StreetAddressLine2,
                                                                                                                          ClaimTypes.StateOrProvince => ClaimType.StateOrProvince,
                                                                                                                          ClaimTypes.Country         => ClaimType.Country,
                                                                                                                          ClaimTypes.PostalCode      => ClaimType.PostalCode,
                                                                                                                          ClaimTypes.Webpage         => ClaimType.WebSite,
                                                                                                                          ClaimTypes.GroupSid        => ClaimType.Group,
                                                                                                                          ClaimTypes.Role            => ClaimType.Role,
                                                                                                                          ALL                        => ClaimType.All,
                                                                                                                          _                          => null
                                                                                                                      };



    extension( ClaimsPrincipal principal )
    {
        public bool TryParse( out Guid userID )
        {
            return Guid.TryParse(FindUserID(principal.Claims)?.Value, out userID);
        }
        public bool TryParse( [NotNullWhen(true)] out Guid? userID )
        {
            return AsNullable(FindUserID(principal.Claims), out userID);
        }
        public bool TryParse( out Guid userID, out string userName )
        {
            FindUser(principal.Claims, out Claim? name, out Claim? id);
            userName = name?.Value ?? EMPTY;
            return Guid.TryParse(id?.Value, out userID);
        }
    }



    extension( Claim claim )
    {
        [MethodImpl(MethodImplOptions.AggressiveInlining)] public bool IsUserID()                 => string.Equals(claim.Type, ClaimType.UserID.ToClaimTypes(),                 StringComparison.Ordinal);
        [MethodImpl(MethodImplOptions.AggressiveInlining)] public bool IsUserName()               => string.Equals(claim.Type, ClaimType.UserName.ToClaimTypes(),               StringComparison.Ordinal);
        [MethodImpl(MethodImplOptions.AggressiveInlining)] public bool IsFirstName()              => string.Equals(claim.Type, ClaimType.FirstName.ToClaimTypes(),              StringComparison.Ordinal);
        [MethodImpl(MethodImplOptions.AggressiveInlining)] public bool IsLastName()               => string.Equals(claim.Type, ClaimType.LastName.ToClaimTypes(),               StringComparison.Ordinal);
        [MethodImpl(MethodImplOptions.AggressiveInlining)] public bool IsFullName()               => string.Equals(claim.Type, ClaimType.FullName.ToClaimTypes(),               StringComparison.Ordinal);
        [MethodImpl(MethodImplOptions.AggressiveInlining)] public bool IsGender()                 => string.Equals(claim.Type, ClaimType.Gender.ToClaimTypes(),                 StringComparison.Ordinal);
        [MethodImpl(MethodImplOptions.AggressiveInlining)] public bool IsSubscriptionExpiration() => string.Equals(claim.Type, ClaimType.SubscriptionExpiration.ToClaimTypes(), StringComparison.Ordinal);
        [MethodImpl(MethodImplOptions.AggressiveInlining)] public bool IsExpired()                => string.Equals(claim.Type, ClaimType.Expired.ToClaimTypes(),                StringComparison.Ordinal);
        [MethodImpl(MethodImplOptions.AggressiveInlining)] public bool IsEmail()                  => string.Equals(claim.Type, ClaimType.Email.ToClaimTypes(),                  StringComparison.Ordinal);
        [MethodImpl(MethodImplOptions.AggressiveInlining)] public bool IsMobilePhone()            => string.Equals(claim.Type, ClaimType.MobilePhone.ToClaimTypes(),            StringComparison.Ordinal);
        [MethodImpl(MethodImplOptions.AggressiveInlining)] public bool IsStreetAddressLine1()     => string.Equals(claim.Type, ClaimType.StreetAddressLine1.ToClaimTypes(),     StringComparison.Ordinal);
        [MethodImpl(MethodImplOptions.AggressiveInlining)] public bool IsStreetAddressLine2()     => string.Equals(claim.Type, ClaimType.StreetAddressLine2.ToClaimTypes(),     StringComparison.Ordinal);
        [MethodImpl(MethodImplOptions.AggressiveInlining)] public bool IsStateOrProvince()        => string.Equals(claim.Type, ClaimType.StateOrProvince.ToClaimTypes(),        StringComparison.Ordinal);
        [MethodImpl(MethodImplOptions.AggressiveInlining)] public bool IsCountry()                => string.Equals(claim.Type, ClaimType.Country.ToClaimTypes(),                StringComparison.Ordinal);
        [MethodImpl(MethodImplOptions.AggressiveInlining)] public bool IsPostalCode()             => string.Equals(claim.Type, ClaimType.PostalCode.ToClaimTypes(),             StringComparison.Ordinal);
        [MethodImpl(MethodImplOptions.AggressiveInlining)] public bool IsWebSite()                => string.Equals(claim.Type, ClaimType.WebSite.ToClaimTypes(),                StringComparison.Ordinal);
        [MethodImpl(MethodImplOptions.AggressiveInlining)] public bool IsGroup()                  => string.Equals(claim.Type, ClaimType.Group.ToClaimTypes(),                  StringComparison.Ordinal);
        [MethodImpl(MethodImplOptions.AggressiveInlining)] public bool IsRole()                   => string.Equals(claim.Type, ClaimType.Role.ToClaimTypes(),                   StringComparison.Ordinal);
    }



    extension( ClaimType type )
    {
        [MethodImpl(MethodImplOptions.AggressiveInlining)] public Claim ToClaim( DateOnly        value, string? issuer = null ) => new(type.ToClaimTypes(), value.ToString(CultureInfo.CurrentCulture), ClaimValueTypes.Date, issuer);
        [MethodImpl(MethodImplOptions.AggressiveInlining)] public Claim ToClaim( DateOnly?       value, string? issuer = null ) => new(type.ToClaimTypes(), value?.ToString(CultureInfo.CurrentCulture) ?? EMPTY, ClaimValueTypes.Date, issuer);
        [MethodImpl(MethodImplOptions.AggressiveInlining)] public Claim ToClaim( TimeOnly        value, string? issuer = null ) => new(type.ToClaimTypes(), value.ToString(), ClaimValueTypes.Time, issuer);
        [MethodImpl(MethodImplOptions.AggressiveInlining)] public Claim ToClaim( TimeOnly?       value, string? issuer = null ) => new(type.ToClaimTypes(), value?.ToString() ?? EMPTY, ClaimValueTypes.Time, issuer);
        [MethodImpl(MethodImplOptions.AggressiveInlining)] public Claim ToClaim( string?         value, string? issuer = null ) => new(type.ToClaimTypes(), value             ?? EMPTY, ClaimValueTypes.String, issuer);
        [MethodImpl(MethodImplOptions.AggressiveInlining)] public Claim ToClaim( DateTime        value, string? issuer = null ) => new(type.ToClaimTypes(), value.ToString(CultureInfo.CurrentCulture), ClaimValueTypes.DateTime, issuer);
        [MethodImpl(MethodImplOptions.AggressiveInlining)] public Claim ToClaim( DateTime?       value, string? issuer = null ) => new(type.ToClaimTypes(), value?.ToString(CultureInfo.CurrentCulture) ?? EMPTY, ClaimValueTypes.DateTime, issuer);
        [MethodImpl(MethodImplOptions.AggressiveInlining)] public Claim ToClaim( DateTimeOffset  value, string? issuer = null ) => new(type.ToClaimTypes(), value.ToString(CultureInfo.CurrentCulture), ClaimValueTypes.DateTime, issuer);
        [MethodImpl(MethodImplOptions.AggressiveInlining)] public Claim ToClaim( DateTimeOffset? value, string? issuer = null ) => new(type.ToClaimTypes(), value?.ToString(CultureInfo.CurrentCulture) ?? EMPTY, ClaimValueTypes.DateTime, issuer);
        [MethodImpl(MethodImplOptions.AggressiveInlining)] public Claim ToClaim( TimeSpan        value, string? issuer = null ) => new(type.ToClaimTypes(), value.ToString(), ClaimValueTypes.DaytimeDuration, issuer);
        [MethodImpl(MethodImplOptions.AggressiveInlining)] public Claim ToClaim( TimeSpan?       value, string? issuer = null ) => new(type.ToClaimTypes(), value?.ToString() ?? EMPTY, ClaimValueTypes.DaytimeDuration, issuer);
        [MethodImpl(MethodImplOptions.AggressiveInlining)] public Claim ToClaim( double          value, string? issuer = null ) => new(type.ToClaimTypes(), value.ToString(CultureInfo.CurrentCulture), ClaimValueTypes.Double, issuer);
        [MethodImpl(MethodImplOptions.AggressiveInlining)] public Claim ToClaim( double?         value, string? issuer = null ) => new(type.ToClaimTypes(), value?.ToString(CultureInfo.CurrentCulture) ?? EMPTY, ClaimValueTypes.Double, issuer);
        [MethodImpl(MethodImplOptions.AggressiveInlining)] public Claim ToClaim( int             value, string? issuer = null ) => new(type.ToClaimTypes(), value.ToString(), ClaimValueTypes.Integer32, issuer);
        [MethodImpl(MethodImplOptions.AggressiveInlining)] public Claim ToClaim( int?            value, string? issuer = null ) => new(type.ToClaimTypes(), value?.ToString() ?? EMPTY, ClaimValueTypes.Integer32, issuer);
        [MethodImpl(MethodImplOptions.AggressiveInlining)] public Claim ToClaim( long            value, string? issuer = null ) => new(type.ToClaimTypes(), value.ToString(), ClaimValueTypes.Integer64, issuer);
        [MethodImpl(MethodImplOptions.AggressiveInlining)] public Claim ToClaim( long?           value, string? issuer = null ) => new(type.ToClaimTypes(), value?.ToString() ?? EMPTY, ClaimValueTypes.Integer64, issuer);
        [MethodImpl(MethodImplOptions.AggressiveInlining)] public Claim ToClaim( uint            value, string? issuer = null ) => new(type.ToClaimTypes(), value.ToString(), ClaimValueTypes.UInteger32, issuer);
        [MethodImpl(MethodImplOptions.AggressiveInlining)] public Claim ToClaim( uint?           value, string? issuer = null ) => new(type.ToClaimTypes(), value?.ToString() ?? EMPTY, ClaimValueTypes.UInteger32, issuer);
        [MethodImpl(MethodImplOptions.AggressiveInlining)] public Claim ToClaim( ulong           value, string? issuer = null ) => new(type.ToClaimTypes(), value.ToString(), ClaimValueTypes.UInteger64, issuer);
        [MethodImpl(MethodImplOptions.AggressiveInlining)] public Claim ToClaim( ulong?          value, string? issuer = null ) => new(type.ToClaimTypes(), value?.ToString() ?? EMPTY, ClaimValueTypes.UInteger64, issuer);
        [MethodImpl(MethodImplOptions.AggressiveInlining)] public Claim ToClaim( bool            value, string? issuer = null ) => new(type.ToClaimTypes(), value.ToString(), ClaimValueTypes.Boolean, issuer);
        [MethodImpl(MethodImplOptions.AggressiveInlining)] public Claim ToClaim( bool?           value, string? issuer = null ) => new(type.ToClaimTypes(), value?.ToString() ?? EMPTY, ClaimValueTypes.Boolean, issuer);
        [MethodImpl(MethodImplOptions.AggressiveInlining)] public Claim ToClaim( Email           value, string? issuer = null ) => new(type.ToClaimTypes(), value.ToString(), ClaimValueTypes.Email, issuer);
        [MethodImpl(MethodImplOptions.AggressiveInlining)] public Claim ToClaim( Email?          value, string? issuer = null ) => new(type.ToClaimTypes(), value?.ToString() ?? EMPTY, ClaimValueTypes.Email, issuer);
    }
}
