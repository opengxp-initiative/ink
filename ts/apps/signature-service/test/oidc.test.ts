import { test } from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync, generateKeySync } from 'node:crypto';
import { oidcProvider, loadCeremonyConfig } from '../src/index.ts';
import { verifier } from '../src/oidc.ts';

const settings = {
  issuer: 'https://login.example',
  authorizationEndpoint: 'https://login.example/authorize',
  tokenEndpoint: 'https://login.example/token',
  redirectUri: 'https://sign.example/callback',
  signingKey: generateKeyPairSync('ed25519').publicKey,
  clientId: 'ink',
  kid: 'operator',
  pkceKey: generateKeySync('hmac', { length: 256 }),
};

// @req INK-FR-33
test('S256 exchange binds each ceremony and pins the destination, redirect URI and client', async () => {
  const idp = oidcProvider(settings, async (url, init) => {
    assert.equal(String(url), settings.tokenEndpoint);
    assert.equal(init?.redirect, 'error');
    assert.equal(init?.method, 'POST');
    assert.ok(init?.signal);
    const form = init?.body as URLSearchParams;
    assert.equal(form.get('code_verifier'), first);
    assert.equal(form.get('client_id'), 'ink');
    assert.equal(form.get('redirect_uri'), settings.redirectUri);
    assert.equal(form.get('code'), 'fixed-code');
    return Response.json({ id_token: 'synthetic', access_token: 'unused' });
  });
  const first = verifier(idp, 'm1', 'pkce.first');
  assert.notEqual(first, verifier(idp, 'm2', 'pkce.first'));
  assert.notEqual(first, verifier(idp, 'm1', 'pkce.second'));
  assert.throws(() => verifier(idp, 'm1', 'legacy'));
  assert.equal(await idp.exchange('fixed-code', first), 'synthetic');
  for (const tokenEndpoint of [
    'http://login.example/token',
    'https://other.example/token',
    'https://login.example/token?x=y',
  ])
    assert.throws(() => oidcProvider({ ...settings, tokenEndpoint }));
});

// @req INK-FR-33
test('unexpected identity responses and unsupported authenticator settings fail closed', async () => {
  for (const response of [
    new Response('text'),
    Response.json({ error: 'refused' }),
    Response.json({ id_token: 'x'.repeat(140000) }),
    Response.json({ id_token: 'x' }, { status: 403 }),
  ]) {
    const provider = oidcProvider(settings, async () => response);
    await assert.rejects(provider.exchange('code', verifier(provider, 'digest', 'pkce.state')));
  }
  const webauthn = { rpId: 'sign.example', origins: ['https://sign.example'] };
  const oidc = { issuer: settings.issuer, clientId: 'ink' };
  for (const patch of [
    { webauthn: { ...webauthn, origins: ['https://other.example'] } },
    { webauthn: { ...webauthn, allowedAaguids: ['unused'] } },
    { oidc: { ...oidc, knowledgeAmr: ['otp'] } },
  ])
    assert.throws(() => loadCeremonyConfig({ classes: [{ class: 'approval' }], oidc, webauthn, ...patch }));
});
