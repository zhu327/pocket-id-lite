import {
  generateRegistrationOptions,
  verifyRegistrationResponse,
  type AuthenticatorTransportFuture,
  type PublicKeyCredentialCreationOptionsJSON,
  type RegistrationResponseJSON,
} from '@simplewebauthn/server';

export interface WebAuthnRelyingParty {
  rpName: string;
  rpID: string;
  origin: string;
}

export interface RegistrationUser {
  id: string;
  username: string;
  displayName: string;
}

export interface RegistrationCredential {
  id: string;
  transports?: string[];
}

export async function buildRegistrationOptions(options: {
  rp: WebAuthnRelyingParty;
  user: RegistrationUser;
  excludeCredentials: RegistrationCredential[];
}): Promise<PublicKeyCredentialCreationOptionsJSON> {
  return generateRegistrationOptions({
    rpName: options.rp.rpName,
    rpID: options.rp.rpID,
    userID: new TextEncoder().encode(options.user.id),
    userName: options.user.username,
    userDisplayName: options.user.displayName,
    attestationType: 'none',
    authenticatorSelection: {
      residentKey: 'required',
      userVerification: 'required',
    },
    excludeCredentials: options.excludeCredentials.map((credential) => ({
      id: credential.id,
      transports: (credential.transports ?? []) as AuthenticatorTransportFuture[],
    })),
  });
}

export interface VerifiedRegistration {
  credentialId: string;
  publicKey: Uint8Array;
  counter: number;
  transports: string[];
}

export async function verifyRegistration(options: {
  rp: WebAuthnRelyingParty;
  response: RegistrationResponseJSON;
  expectedChallenge: string;
}): Promise<VerifiedRegistration> {
  const verification = await verifyRegistrationResponse({
    response: options.response,
    expectedChallenge: options.expectedChallenge,
    expectedOrigin: options.rp.origin,
    expectedRPID: options.rp.rpID,
    requireUserVerification: true,
  });

  if (!verification.verified || !verification.registrationInfo) {
    throw new WebAuthnVerificationError('registration_verification_failed');
  }

  const info = verification.registrationInfo;
  return {
    credentialId: info.credential.id,
    publicKey: info.credential.publicKey,
    counter: info.credential.counter,
    transports: info.credential.transports ?? [],
  };
}

export class WebAuthnVerificationError extends Error {
  readonly code: string;
  constructor(code: string, message?: string) {
    super(message ?? code);
    this.code = code;
  }
}
