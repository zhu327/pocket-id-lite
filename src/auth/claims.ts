/**
 * OIDC claims construction. Kept intentionally tiny: openid, profile and
 * email are the only scopes, mirroring Pocket ID's core claim surface.
 */

export interface UserClaimsSource {
  id: string;
  username: string;
  email: string | null;
  firstName: string | null;
  lastName: string | null;
  displayName: string | null;
}

export function displayNameOf(user: UserClaimsSource): string {
  return user.displayName ?? ([user.firstName, user.lastName].filter(Boolean).join(' ') || user.username);
}

/** Claims added to an ID token (never `sub`, which callers always add). */
export function idTokenClaims(user: UserClaimsSource, scope: string): Record<string, unknown> {
  const scopes = scope.split(' ').filter(Boolean);
  const claims: Record<string, unknown> = {};

  if (scopes.includes('profile')) {
    claims.preferred_username = user.username;
    claims.name = displayNameOf(user);
    if (user.firstName) claims.given_name = user.firstName;
    if (user.lastName) claims.family_name = user.lastName;
  }

  if (scopes.includes('email')) {
    if (user.email) {
      claims.email = user.email;
      // Pocket ID Lite has no SMTP / email-ownership verification pipeline.
      // The address is an administrator-entered value, so it must NOT be
      // presented to relying parties as a verified address.
      claims.email_verified = false;
    }
  }

  return claims;
}

/** Claims returned by the UserInfo endpoint. */
export function userInfoClaims(user: UserClaimsSource, scope: string): Record<string, unknown> {
  return { sub: user.id, ...idTokenClaims(user, scope) };
}
