import { z } from 'zod';
import { predicateSchemas } from '@opengxp/ink-format';
import { digest, manifestSubject, name, timestamp } from '@opengxp/ink-format/schemas';

/**
 * REST contract of the signature service (plan Section 8.1; spec/signature-service.md). These schemas are
 * the contract Pin and Jig code against and the source of openapi.json.
 *
 * Two rules are encoded in the shapes. A request names a signature class and subjects and never a meaning: the signer
 * chooses the meaning at the ceremony. And the only call that yields a signature carries the step-up evidence over the
 * manifest digest; there is no endpoint that signs without it.
 */
export const signatureRequestCreate = z.strictObject({
  class: name,
  subjects: z.array(manifestSubject).min(1),
  requester: z.strictObject({ system: name, userId: name.optional() }),
  callback: z.url().optional(),
  /** Human-readable presentation: change link and evidence summary, shown on the signing page. */
  presentation: z.strictObject({
    title: name,
    changeUrl: z.url().optional(),
    summary: z.string().max(4096).optional(),
  }),
});

export const signatureRequest = z.strictObject({
  id: name,
  class: name,
  subjects: z.array(manifestSubject).min(1),
  status: z.enum(['open', 'partially-signed', 'complete', 'cancelled', 'expired']),
  required: z.strictObject({ distinctSigners: z.number().int().min(1), roles: z.array(name) }),
  signatures: z.array(digest),
  createdAt: timestamp,
});

export const ceremony = z.strictObject({
  requestId: name,
  presentation: signatureRequestCreate.shape.presentation,
  subjects: z.array(manifestSubject).min(1),
  /** Meanings the policy allows this signer for this class. */
  meanings: z.array(name).min(1),
  modes: z.array(z.enum(['passkey+idp', 'passkey'])).min(1),
});

export const manifestCreate = z.strictObject({
  meaning: name,
  /** Optional comment, stored as a separate content file so text typed after authentication cannot change the manifest. */
  comment: z.string().max(4096).optional(),
});

export const manifestIssued = z.strictObject({
  manifest: predicateSchemas['approval-signature'].shape.manifest,
  manifestDigest: digest,
  /** WebAuthn request options whose challenge is the manifest digest. */
  webauthn: z.strictObject({
    challenge: z.string(),
    rpId: name,
    userVerification: z.literal('required'),
    timeoutMs: z.number().int(),
  }),
  /** OIDC step-up for the default mode: prompt=login, max_age=0, nonce = manifest digest. */
  oidc: z.strictObject({ authorizationUrl: z.url(), nonce: digest }).optional(),
  expiresAt: timestamp,
});

/** Completing the ceremony: the evidence for every component of the mode, each over the manifest digest. */
export const signatureCreate = z.strictObject({
  manifestDigest: digest,
  webauthn: z.strictObject({
    credentialId: z.string().min(1),
    authenticatorData: z.base64(),
    clientDataJSON: z.base64(),
    signature: z.base64(),
  }),
  oidc: z.strictObject({ code: z.string().min(1), state: z.string().min(1) }).optional(),
});

export const signatureRecord = z.strictObject({
  record: z.string().meta({ description: 'The stored approval-signature envelope (canonical JSON)' }),
  digest,
  rendering: z.url().optional(),
});

export const chainExport = z.strictObject({
  records: z.array(z.string()),
  anchors: z.array(z.string()),
  contents: z.array(z.strictObject({ digest, mediaType: z.string(), base64: z.string() })),
});

export const enrollmentCreate = z.strictObject({
  userId: name,
  printedName: name,
  /** Reference to the deployer's identity-proofing record (11.100(b)); required. */
  proofing: digest,
  credential: z.strictObject({ id: z.string().min(1), publicKey: z.base64(), aaguid: z.string().optional() }),
});

export const enrollmentApprove = z.strictObject({ approver: name });

export const credentialRevoke = z.strictObject({ reason: z.string().min(1).max(1024) });

export const credentialHistory = z.strictObject({
  id: name,
  userId: name,
  publicKeyDigest: digest,
  enrolledAt: timestamp,
  enrolledBy: name,
  approvedBy: name,
  proofing: digest,
  revocation: z
    .strictObject({ at: timestamp, by: name, reason: credentialRevoke.shape.reason, event: digest })
    .nullable(),
});

export const auditEvent = z.strictObject({
  prev: digest,
  hash: digest,
  kind: name,
  payload: z.strictObject({ actor: z.string().min(1), object: z.string().min(1), at: timestamp }),
});
export const auditPageSize = 250;
export const auditPage = z.strictObject({
  events: z.array(auditEvent).max(auditPageSize),
  more: z.boolean(),
});

export const problem = z.strictObject({
  type: z.string(),
  title: z.string(),
  status: z.number().int(),
  detail: z.string().optional(),
});

type Route = { method: 'get' | 'post'; path: string; summary: string; body?: z.ZodType; response: z.ZodType };

/** Plan Section 8.1, one row per route. */
export const routes: Route[] = [
  {
    method: 'post',
    path: '/v1/signature-requests',
    summary: 'A tool creates a request: class, subjects, requester, callback',
    body: signatureRequestCreate,
    response: signatureRequest,
  },
  {
    method: 'get',
    path: '/v1/signature-requests/{id}',
    summary: 'Status, required signatures, signatures so far',
    response: signatureRequest,
  },
  {
    method: 'get',
    path: '/v1/signature-requests/{id}/ceremony',
    summary: 'Signing page data: presentation, digests, allowed meanings and modes for this signer',
    response: ceremony,
  },
  {
    method: 'post',
    path: '/v1/signature-requests/{id}/manifest',
    summary:
      'The signer picks a meaning; the service returns the canonical manifest, its digest and the step-up options',
    body: manifestCreate,
    response: manifestIssued,
  },
  {
    method: 'post',
    path: '/v1/signature-requests/{id}/signatures',
    summary:
      'Completes the step-up; the service verifies, seals, chains and anchors, and returns the approval-signature record',
    body: signatureCreate,
    response: signatureRecord,
  },
  {
    method: 'get',
    path: '/v1/signatures/{id}',
    summary: 'Signed record as JSON or a printable decision for authorized auditors',
    response: signatureRecord,
  },
  {
    method: 'get',
    path: '/v1/chains/{name}/export',
    summary: 'Records, anchors and referenced authentication bytes for an authorized auditor',
    response: chainExport,
  },
  {
    method: 'get',
    path: '/v1/credentials/{id}/history',
    summary: 'Auditor lookup of an enrolled credential and any recorded revocation',
    response: credentialHistory,
  },
  {
    method: 'get',
    path: '/v1/events/{after}',
    summary: 'Auditor replay of events following the given event digest, starting with the genesis digest',
    response: auditPage,
  },
  {
    method: 'post',
    path: '/v1/enrollments',
    summary: 'Credential enrollment with a proofing reference; a second administrator must approve',
    body: enrollmentCreate,
    response: z.strictObject({ id: name, status: z.literal('pending-approval') }),
  },
  {
    method: 'post',
    path: '/v1/enrollments/{id}/approve',
    summary: 'Second administrator approves an enrollment (not the enrolling one)',
    body: enrollmentApprove,
    response: z.strictObject({ id: name, status: z.literal('active') }),
  },
  {
    method: 'post',
    path: '/v1/credentials/{id}/revoke',
    summary: 'Revocation with reason',
    body: credentialRevoke,
    response: z.strictObject({ id: name, revokedAt: timestamp }),
  },
];
