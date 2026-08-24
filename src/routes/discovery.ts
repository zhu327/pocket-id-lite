import type { AuthApp } from './index';

export function mountDiscoveryRoutes(app: AuthApp): void {
  app.get('/.well-known/openid-configuration', (c) => {
    const authDO = c.get('do');
    const issuer = authDO.issuer(c.req.raw);
    const metadata = {
      issuer,
      authorization_endpoint: `${issuer}/oauth/authorize`,
      token_endpoint: `${issuer}/oauth/token`,
      userinfo_endpoint: `${issuer}/oauth/userinfo`,
      jwks_uri: `${issuer}/.well-known/jwks.json`,
      revocation_endpoint: `${issuer}/oauth/revoke`,
      end_session_endpoint: `${issuer}/oauth/logout`,
      response_types_supported: ['code'],
      subject_types_supported: ['public'],
      id_token_signing_alg_values_supported: ['RS256'],
      scopes_supported: ['openid', 'profile', 'email'],
      claims_supported: [
        'iss',
        'sub',
        'aud',
        'exp',
        'iat',
        'auth_time',
        'nonce',
        'email',
        'email_verified',
        'preferred_username',
        'name',
        'given_name',
        'family_name',
      ],
      token_endpoint_auth_methods_supported: ['client_secret_basic', 'client_secret_post', 'none'],
      grant_types_supported: ['authorization_code', 'refresh_token'],
      response_modes_supported: ['query'],
      code_challenge_methods_supported: ['S256'],
      request_parameter_supported: false,
      claims_parameter_supported: false,
      request_uri_parameter_supported: false,
    };
    return c.json(metadata, 200, {
      'Cache-Control': 'public, max-age=300',
      'Access-Control-Allow-Origin': '*',
    });
  });

  app.get('/.well-known/jwks.json', async (c) => {
    const authDO = c.get('do');
    const jwks = await authDO.getPublicJwks();
    return c.json(jwks, 200, {
      'Cache-Control': 'public, max-age=300',
      'Access-Control-Allow-Origin': '*',
    });
  });

  app.get('/.well-known/oauth-authorization-server', (c) => {
    const authDO = c.get('do');
    return c.json({ issuer: authDO.issuer(c.req.raw) }, 200, {
      'Cache-Control': 'public, max-age=300',
    });
  });
}
