import { type KeyObject } from 'node:crypto';
import { canonicalDigest, canonicalJson, digestOf } from '@opengxp/kit';
import { keyIdOf, PAYLOAD_TYPE, payloadOf, predicateType, verifyEnvelope } from '@opengxp/ink-format';
import { approvalSignature, statement } from '@opengxp/ink-format/schemas';
import { signatureRecord } from './api.ts';
import { Refusal } from './db.ts';

/** This checks the service seal only. Human proofs and the wider evidence belong to the offline verifier. */
export function checkedApproval(input: unknown, digest: string, key: KeyObject) {
  try {
    const record = signatureRecord.parse(input);
    const envelope = JSON.parse(record.record);
    const keyId = keyIdOf(key);
    const payload = new TextDecoder('utf-8', { fatal: true }).decode(payloadOf(envelope));
    const signed = statement.parse(JSON.parse(payload));
    const approval = approvalSignature.parse(signed.predicate);
    if (
      digest === record.digest &&
      digestOf(record.record) === digest &&
      canonicalJson(envelope) === record.record &&
      canonicalJson(signed) === payload &&
      envelope.payloadType === PAYLOAD_TYPE &&
      envelope.signatures.length === 1 &&
      signed.predicateType === predicateType('approval-signature') &&
      approval.header.issuer.kind === 'service' &&
      approval.header.issuer.keyId === keyId &&
      canonicalJson(approval.manifest.policy) === canonicalJson(approval.header.policy) &&
      canonicalDigest(approval.manifest) === approval.manifestDigest &&
      approval.authentication.every(
        item => (item.method === 'webauthn' ? item.challenge : item.nonce) === approval.manifestDigest,
      ) &&
      verifyEnvelope(envelope, new Map([[keyId, key]]))
    )
      return { approval, subject: signed.subject };
  } catch {
    // Error responses must not echo any fragment of a stored signature.
  }
  throw new Refusal(500, 'Cannot verify the signature record');
}
