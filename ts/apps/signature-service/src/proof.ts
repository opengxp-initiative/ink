import { codeChallenge, verifier } from './oidc.ts';
import { createPublicKey, verify, type KeyObject } from 'node:crypto';
import { canonicalJson, sha256Hex } from '@opengxp/kit';
import type { z } from 'zod';
import type { signatureCreate } from './api.ts';
import { requireThat } from './db.ts';

export interface IdentityProvider {
  authorizationEndpoint: string;
  issuer: string;
  clientId: string;
  redirectUri: string;
  signingKey: KeyObject;
  kid: string;
  pkceKey: KeyObject;
  exchange(code: string, codeVerifier: string): Promise<string>;
}
type Response = z.infer<typeof signatureCreate>;
export function passkey(proof: Response['webauthn'], digest: string, rpId: string, key: Buffer, previous: number) {
  const { credentialId, ...assertion } = proof;
  const data = Buffer.from(assertion.authenticatorData, 'base64');
  const client = Buffer.from(assertion.clientDataJSON, 'base64');
  const c = JSON.parse(new TextDecoder('utf8', { fatal: true }).decode(client));
  const publicKey = createPublicKey({ key, format: 'der', type: 'spki' });
  requireThat(
    data.length === 37 &&
      data.subarray(0, 32).toString('hex') === sha256Hex(rpId) &&
      (data[32] & 5) === 5 &&
      (data[32] & 0xc0) === 0 &&
      c.type === 'webauthn.get' &&
      c.challenge === Buffer.from(digest).toString('base64url') &&
      c.origin === 'https://' + rpId &&
      (c.crossOrigin === undefined || c.crossOrigin === false) &&
      publicKey.asymmetricKeyType === 'ed25519' &&
      verify(
        null,
        Buffer.concat([data, Buffer.from(sha256Hex(client), 'hex')]),
        publicKey,
        Buffer.from(assertion.signature, 'base64'),
      ),
    'Invalid passkey assertion',
  );
  const count = data.readUInt32BE(33);
  requireThat((count === 0 && previous === 0) || count > previous, 'Authenticator counter did not advance');
  return { credentialId, count, bytes: Buffer.from(canonicalJson(assertion)) };
}

export function authorization(idp: IdentityProvider, nonce: string, state: string) {
  const url = new URL(idp.authorizationEndpoint);
  requireThat(url.protocol === 'https:' && new URL(idp.redirectUri).protocol === 'https:', 'HTTPS is required');
  for (const [key, value] of Object.entries({
    code_challenge_method: 'S256',
    code_challenge: codeChallenge(verifier(idp, nonce, state)),
    prompt: 'login',
    max_age: '0',
    nonce,
    state,
    client_id: idp.clientId,
    redirect_uri: idp.redirectUri,
    response_type: 'code',
    scope: 'openid',
  }))
    url.searchParams.set(key, value);
  return url.href;
}

export async function identity(
  idp: IdentityProvider,
  proof: Response['oidc'],
  state: string,
  digest: string,
  user: string,
  issued: number,
  freshness: number,
) {
  requireThat(proof && proof.state === state && proof.code, 'Invalid identity state');
  const raw = await idp.exchange(proof.code, verifier(idp, digest, state));
  const parts = raw.split('.');
  requireThat(
    parts.length === 3 && raw.length <= 65536 && parts.every(x => /^[\w-]+$/.test(x)),
    'Invalid identity response',
  );
  const [h, b, s] = parts;
  const decode = (part: string) =>
    JSON.parse(new TextDecoder('utf8', { fatal: true }).decode(Buffer.from(part, 'base64url')));
  const header = decode(h);
  requireThat(
    header.alg === 'EdDSA' &&
      header.kid === idp.kid &&
      header.crit === undefined &&
      header.b64 === undefined &&
      idp.signingKey.asymmetricKeyType === 'ed25519' &&
      verify(null, Buffer.from(h + '.' + b), idp.signingKey, Buffer.from(s, 'base64url')),
    'Invalid identity signature',
  );
  const claims = decode(b);
  const now = Date.now();
  requireThat(
    claims.iss === idp.issuer &&
      claims.aud === idp.clientId &&
      claims.sub === user &&
      claims.nonce === digest &&
      [claims.exp, claims.iat, claims.auth_time].every(Number.isSafeInteger) &&
      claims.exp * 1000 > now &&
      claims.iat * 1000 <= now &&
      claims.iat >= claims.auth_time &&
      (claims.nbf === undefined || (Number.isSafeInteger(claims.nbf) && claims.nbf * 1000 <= now)) &&
      claims.auth_time * 1000 >= issued - freshness &&
      claims.auth_time * 1000 >= now - freshness &&
      Array.isArray(claims.amr) &&
      claims.amr.includes('pwd'),
    'Identity, freshness or knowledge factor mismatch',
  );
  return { raw, amr: claims.amr as string[], authTime: new Date(claims.auth_time * 1000).toISOString() };
}
