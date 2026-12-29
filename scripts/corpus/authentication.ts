import { canonicalJson, sha256Hex } from '@opengxp/kit';
import type { Signer } from '@opengxp/ink-format';

export type Fault =
  | 'origin'
  | 'uv'
  | 'nonce'
  | 'knowledge'
  | 'role'
  | 'requester'
  | 'signature'
  | 'expired'
  | 'audience'
  | 'subject'
  | 'alg'
  | 'challenge'
  | 'counter'
  | 'stale'
  | 'token-signature';
export const rpId = 'signer.example';
export const issuer = 'https://identity.example';
export const audience = 'ink-synthetic';
export const userId = 'qa-approver-1';
export const kid = 'synthetic-key-1';
export const credentialId = 'Kx9-synthetic';

export function artifacts(digest: string, time: string, passkey: Signer, idp: Signer, fault?: Fault, counter = 1) {
  const client = Buffer.from(
    canonicalJson({
      type: 'webauthn.get',
      origin: fault === 'origin' ? 'https://other.example' : 'https://' + rpId,
      challenge: Buffer.from(fault === 'challenge' ? 'unrelated' : digest).toString('base64url'),
    }),
  );
  const data = Buffer.concat([Buffer.from(sha256Hex(rpId), 'hex'), Buffer.from([fault === 'uv' ? 1 : 5, 0, 0, 0, 0])]);
  data.writeUInt32BE(counter, 33);
  const signature = Buffer.from(passkey.sign(Buffer.concat([data, Buffer.from(sha256Hex(client), 'hex')])));
  if (fault === 'signature') signature[0] ^= 1;
  const assertion = Buffer.from(
    canonicalJson({
      authenticatorData: data.toString('base64'),
      clientDataJSON: client.toString('base64'),
      signature: signature.toString('base64'),
    }),
  );
  const iat = Math.floor(Date.parse(time) / 1000);
  const amr = [fault === 'knowledge' ? 'otp' : 'pwd'];
  const auth_time = iat - (fault === 'stale' ? 121 : 9);
  const part = (x: unknown) => Buffer.from(canonicalJson(x)).toString('base64url');
  const msg =
    part({ alg: fault === 'alg' ? 'none' : 'EdDSA', kid, typ: 'JWT' }) +
    '.' +
    part({
      iss: issuer,
      aud: fault === 'audience' ? 'another' : audience,
      sub: fault === 'subject' ? 'another' : userId,
      nonce: fault === 'nonce' ? 'other' : digest,
      iat,
      exp: iat + (fault === 'expired' ? 0 : 120),
      auth_time,
      amr,
    });
  const sig = Buffer.from(idp.sign(Buffer.from(msg)));
  if (fault === 'token-signature') sig[0] ^= 1;
  return {
    assertion,
    idToken: Buffer.from(msg + '.' + sig.toString('base64url')),
    amr,
    authTime: new Date(auth_time * 1000).toISOString(),
  };
}
