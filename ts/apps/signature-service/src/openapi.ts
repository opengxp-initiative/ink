import { z } from 'zod';
import { problem, routes } from './api.ts';

/** OpenAPI 3.1 from the zod contract (plan Section 8.1: "OpenAPI generated from zod schemas"). */
export function openApi() {
  const paths: Record<string, Record<string, unknown>> = {};
  const schema = (s: z.ZodType) => {
    const json = z.toJSONSchema(s, { target: 'draft-2020-12', io: 'input' }) as Record<string, unknown>;
    delete json.$schema;
    return json;
  };
  for (const route of routes) {
    const parameters: Record<string, unknown>[] = [...route.path.matchAll(/\{(\w+)\}/g)].map(m => ({
      name: m[1],
      in: 'path',
      required: true,
      schema: { type: 'string' },
    }));
    const content: Record<string, unknown> = { 'application/json': { schema: schema(route.response) } };
    if (route.method === 'get' && route.path === '/v1/signatures/{id}') {
      parameters.push({
        name: 'format',
        in: 'query',
        required: false,
        schema: { type: 'string', enum: ['json', 'html'], default: 'json' },
        description:
          'Printable HTML preserves the signed instant and time zone. The response includes a Content-Digest header.',
      });
      content['text/html'] = { schema: { type: 'string' } };
    }
    paths[route.path] ??= {};
    paths[route.path][route.method] = {
      summary: route.summary,
      ...(parameters.length ? { parameters } : {}),
      ...(route.body
        ? { requestBody: { required: true, content: { 'application/json': { schema: schema(route.body) } } } }
        : {}),
      responses: {
        '200': { description: 'OK', content },
        default: {
          description: 'Problem (RFC 9457)',
          content: { 'application/problem+json': { schema: schema(problem) } },
        },
      },
    };
  }
  return {
    openapi: '3.1.0',
    info: {
      title: 'Ink signature service',
      version: '0.1.0',
      description:
        'PostgreSQL signing service with an injected authentication adapter. spec/signature-service.md states the ceremony rules.',
      license: { name: 'Apache-2.0', identifier: 'Apache-2.0' },
    },
    paths,
  };
}
