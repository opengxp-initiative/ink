import { createHash, createHmac, type KeyObject } from 'node:crypto';
import { requireThat } from './db.ts';
import type { IdentityProvider } from './proof.ts';

/** Derive from server-only material so no verifier is stored with the immutable manifest. */
export function verifier(idp: IdentityProvider, digest: string, state: string) {
  requireThat(
    state.startsWith('pkce.') && idp.pkceKey.type === 'secret' && (idp.pkceKey.symmetricKeySize ?? 0) >= 32,
    'Fresh PKCE ceremony required',
  );
  return createHmac('sha256', idp.pkceKey)
    .update(JSON.stringify(['ink-ceremony-v1', idp.issuer, idp.clientId, idp.redirectUri, digest, state]))
    .digest('base64url');
}

export function codeChallenge(secret: string) {
  return createHash('sha256').update(secret).digest('base64url');
}

function endpoint(value: string) {
  const url = new URL(value);
  requireThat(
    url.protocol === 'https:' && !url.username && !url.password && !url.search && !url.hash,
    'Expected a pinned HTTPS endpoint without credentials, query or fragment',
  );
  return url;
}

export function checkProvider(provider: Omit<IdentityProvider, 'exchange'>) {
  const issuer = endpoint(provider.issuer);
  requireThat(
    endpoint(provider.authorizationEndpoint).origin === issuer.origin,
    'Authorization endpoint outside issuer origin',
  );
  endpoint(provider.redirectUri);
  requireThat(
    provider.signingKey.type === 'public' &&
      provider.signingKey.asymmetricKeyType === 'ed25519' &&
      provider.kid &&
      provider.clientId &&
      provider.pkceKey.type === 'secret' &&
      (provider.pkceKey.symmetricKeySize ?? 0) >= 32,
    'Invalid identity provider keys or identifiers',
  );
}

/** Fixed issuer, pinned Ed25519 key and a public authorization-code client with mandatory S256. */
export function oidcProvider(
  options: Omit<IdentityProvider, 'exchange'> & { tokenEndpoint: string },
  send: typeof fetch = fetch,
): IdentityProvider {
  checkProvider(options);
  const target = endpoint(options.tokenEndpoint);
  requireThat(target.origin === endpoint(options.issuer).origin, 'Token endpoint outside issuer origin');
  const { clientId, redirectUri } = options;
  return Object.freeze({
    ...options,
    async exchange(code: string, secret: string) {
      requireThat(code.length > 0 && code.length <= 8192 && /^[\w-]{43}$/.test(secret), 'Invalid exchange parameters');
      const response = await send(target, {
        method: 'POST',
        redirect: 'error',
        credentials: 'omit',
        cache: 'no-store',
        signal: AbortSignal.timeout(10000),
        headers: { accept: 'application/json' },
        body: new URLSearchParams({
          grant_type: 'authorization_code',
          code,
          code_verifier: secret,
          client_id: clientId,
          redirect_uri: redirectUri,
        }),
      });
      return readIdentityToken(response);
    },
  });
}

async function readIdentityToken(response: Response) {
  const body = response.body;
  requireThat(
    body &&
      response.status === 200 &&
      !response.redirected &&
      response.headers.get('content-type')?.split(';')[0].trim().toLowerCase() === 'application/json',
    'Identity exchange failed',
  );
  const parts: Uint8Array[] = [];
  let size = 0;
  for await (const part of body) {
    size += part.byteLength;
    requireThat(size <= 131072, 'Oversized identity response');
    parts.push(part);
  }
  const reply = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(Buffer.concat(parts)));
  requireThat(
    reply &&
      !('error' in reply) &&
      typeof reply.id_token === 'string' &&
      reply.id_token.length > 0 &&
      reply.id_token.length <= 65536,
    'Invalid identity response',
  );
  return reply.id_token as string;
}
