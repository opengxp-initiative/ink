export type Json = null | boolean | number | string | Json[] | { [key: string]: Json };

export interface Report {
  result: 'PASS' | 'FAIL' | 'INDETERMINATE';
  asOf: string;
  bundle: string;
  specVersion: string;
  verifier: { name: string; version: string };
  trustRoots: string[];
  summary: {
    system: string | null;
    subjects: string[];
    records: number;
    contents: number;
    anchors: number;
    keys: number;
    established: number;
    claimed: number;
  };
  checks: { id: string; result: string; findings: { code: string; message: string; path?: string }[] }[];
  limits: string[];
}

export interface EvidenceRecord {
  digest: string;
  kind: string;
  statement: Json;
}

export interface Evidence {
  manifestDigest: string;
  manifest: Json;
  records: EvidenceRecord[];
  previews: Record<string, { text: string; truncated: boolean }>;
}

export interface Inspection {
  report?: Report;
  receipt?: string;
  fileDigest?: string;
  error?: string;
  evidence?: Evidence;
}

export interface Expectations {
  policy: string;
  commit: string;
  signature: string;
}

export function at(value: Json | undefined, ...path: string[]): Json | undefined {
  for (const key of path) {
    if (!object(value) || !Object.hasOwn(value, key)) return undefined;
    value = value[key];
  }
  return value;
}

export function object(value: Json | undefined): value is Record<string, Json> {
  return value !== undefined && value !== null && typeof value === 'object' && !Array.isArray(value);
}

export function array(value: Json | undefined): Json[] {
  return Array.isArray(value) ? value : [];
}

export function scalar(value: Json | undefined): string {
  return typeof value === 'number' || typeof value === 'string' ? String(value) : '';
}
