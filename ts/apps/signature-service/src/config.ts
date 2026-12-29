import { z } from 'zod';
import { digest, name } from '@opengxp/ink-format/schemas';

/**
 * Ceremony configuration (whitepaper 3 v0.2 section 4.7; spec/signature-service.md section 3). Two modes exist:
 * `passkey+idp` (default: forced fresh identity-provider login with a knowledge factor plus a user-verified passkey
 * assertion, both over the manifest digest) and `passkey` (passkey only), which a class may use only with a documented
 * rationale carried by the signed policy. There is no identity-provider-only mode.
 */
export const MODES = ['passkey+idp', 'passkey'] as const;
export const DEFAULT_MODE = 'passkey+idp';

const classConfig = z
  .strictObject({
    class: name,
    modes: z.array(z.enum(MODES)).min(1).default([DEFAULT_MODE]),
    passkeyOnlyRationale: digest.optional(),
  })
  .refine(c => !c.modes.includes('passkey') || c.passkeyOnlyRationale !== undefined, {
    message: 'passkey-only needs a documented rationale (passkeyOnlyRationale) carried by the signed policy',
  });

export const ceremonyConfig = z.strictObject({
  /** Freshness window for the assertion and the token's auth_time, from manifest issue (Pin's freshAuthWindowMs). */
  freshnessMs: z.number().int().min(1000).max(120_000).default(120_000),
  /** Failed step-ups before lockout and alert (11.300). */
  lockoutAfter: z.number().int().min(1).max(10).default(5),
  webauthn: z
    .strictObject({
      rpId: name,
      origins: z.array(z.url()).length(1),
    })
    .refine(
      c => c.origins[0] === 'https://' + c.rpId && new URL(c.origins[0]).hostname === c.rpId,
      'Expected the exact HTTPS RP origin',
    ),
  oidc: z.strictObject({
    issuer: z.url({ protocol: /^https$/ }),
    clientId: name,
    /** amr values that count as a knowledge factor (RFC 8176), for example pwd. */
    knowledgeAmr: z.array(z.literal('pwd')).length(1).default(['pwd']),
  }),
  classes: z.array(classConfig).min(1),
});

export type CeremonyConfig = z.infer<typeof ceremonyConfig>;

/** Parses a configuration; refuses unknown modes, passkey-only without rationale and windows over 120 s. */
export const loadCeremonyConfig = (value: unknown): CeremonyConfig => ceremonyConfig.parse(value);

export function modesFor(config: CeremonyConfig, signatureClass: string): readonly (typeof MODES)[number][] {
  return config.classes.find(c => c.class === signatureClass)?.modes ?? [DEFAULT_MODE];
}
