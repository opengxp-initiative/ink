# Private signing rehearsal

Use a Docker host with Compose v2 or later. Run from the repository root in a fresh project. The image build needs registry access. The containers have no external network, no published ports and no host directory mounts. No credentials or external accounts are required.

```sh
docker compose -p ink-rehearsal build ink
docker compose -p ink-rehearsal up -d --wait --wait-timeout 180
docker compose -p ink-rehearsal ps -a
docker compose -p ink-rehearsal exec -T ink node --import tsx ts/apps/signature-service/src/host.ts probe
docker compose -p ink-rehearsal exec -T ink node --import tsx ts/apps/signature-service/src/host.ts exercise
docker compose -p ink-rehearsal exec -T ink node --import tsx ts/apps/signature-service/src/host.ts probe
```

The first probe of a fresh installation reports zero decisions. Each explicit exercise creates one synthetic request, signs a fixed test subject through the HTTP API and checks that the signed record in the auditor export matches that request, subject and issued manifest digest. The next probe reports the increased count. All three commands must return successfully with `mode` equal to `synthetic-rehearsal` and `timestamped` equal to `false`.

## What runs

- The one-shot `initialize` job generates independent database passwords and a rehearsal seed in dedicated named volumes. The one-shot `migrate` job checks migration digests, applies pending migrations, grants a restricted database role and provisions the synthetic reviewer. Both jobs should exit successfully.
- PostgreSQL accepts local socket connections only. The API runs as the Node user with a read-only filesystem, a private temporary directory and read-only mounts for the runtime credentials and database socket. It cannot read the database owner's credentials.
- The [HTTP API](../ts/apps/signature-service/openapi.json) listens on `127.0.0.1:8080` **inside** the application container. Separate bearer credentials select the synthetic requester, reviewer and auditor. There is no administrative bearer credential. Anyone able to run commands in the container can act as these synthetic identities.
- The health probe checks the enrolled credential and its zero counter, role, policy and writable database state. It requires the API to reject an anonymous export and return a valid response to the auditor. It does not submit a signature. Run the exercise after changes to check the write path as well.

## Boundaries and recovery

Keep the explicit `INK_MODE=synthetic-rehearsal` and network isolation. Use invented data only. The signing key, test passkey, policy signer and bearer credentials derive from the same disposable installation seed. The two enrollment administrators are simulated. The signed policy permits a passkey-only rehearsal. It has no identity provider, human approval page, hardware authenticator, independent timestamp, external witness or independently retained checkpoint. Never grant the rehearsal keys operational authority or connect this image to a live workflow. See [the host integration guide](../spec/signature-service.md) for a separate implementation.

Use `docker compose -p ink-rehearsal down` to stop the stack while preserving the database and credentials. Rebuild and repeat the startup sequence after updates. If startup fails, check job exit codes and migration state. Keep the data and both credential volumes together across restores. Never print the credentials, copy volumes into a public build context or replace individual keys to bypass a failed check.
