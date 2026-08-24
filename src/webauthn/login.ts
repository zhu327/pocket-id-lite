import {
  generateAuthenticationOptions,
  verifyAuthenticationResponse,
  type AuthenticationResponseJSON,
  type AuthenticatorTransportFuture,
  type PublicKeyCredentialRequestOptionsJSON,
  type WebAuthnCredential,
} from '@simplewebauthn/server';
import { WebAuthnVerificationError, type WebAuthnRelyingParty } from './register';

export async function buildAuthenticationOptions(options: {
  rp: WebAuthnRelyingParty;
  allowCredentials?: { id: string; transports?: string[] }[];
}): Promise<PublicKeyCredentialRequestOptionsJSON> {
  return generateAuthenticationOptions({
    rpID: options.rp.rpID,
    allowCredentials: options.allowCredentials?.map((credential) => ({
      id: credential.id,
      transports: (credential.transports ?? []) as AuthenticatorTransportFuture[],
    })),
    userVerification: 'required',
  });
}

export interface VerifiedAuthentication {
  credentialId: string;
  newCounter: number;
}

export async function verifyAuthentication(options: {
  rp: WebAuthnRelyingParty;
  response: AuthenticationResponseJSON;
  expectedChallenge: string;
  credential: WebAuthnCredential;
}): Promise<VerifiedAuthentication> {
  const verification = await verifyAuthenticationResponse({
    response: options.response,
    expectedChallenge: options.expectedChallenge,
    expectedOrigin: options.rp.origin,
    expectedRPID: options.rp.rpID,
    credential: options.credential,
    requireUserVerification: true,
  });

  if (!verification.verified || !verification.authenticationInfo) {
    throw new WebAuthnVerificationError('authentication_verification_failed');
  }

  return {
    credentialId: verification.authenticationInfo.credentialID,
    newCounter: verification.authenticationInfo.newCounter,
  };
}
