# Portable contract rules generated from the OpenAPI specification

This directory turns `openapi.yaml` into a Lekalo rules package: the spec is
not just documentation, it is the executable API contract that the `api`
subdomain is checked against.

## Contents

- `generate.mjs` — bundles `openapi.yaml` (same `swagger-cli` version as CI)
  and emits the rules document and package manifest.
- `contracts/http.json` — `lekalo/contract-rules/v1` document. One shape check
  plus one check per spec operation (`op-<method>-<path>`): the runtime-extracted
  `http.routes/v1` fact must contain every declared `(method, path)` pair.
- `lekalo.package.json` — package manifest (`kind: rules`).

## Regenerate after changing the spec

```sh
node lekalo-rules/generate.mjs
```

## How it is consumed

`api/lekalo.yaml` references this directory as a local rules package:

```yaml
rules:
  - path:../openapi/lekalo-rules
```

Then inside `api`: `lekalo runtime lock` pins the package bytes by digest,
`lekalo runtime check` enforces every spec operation against the routes
extracted from `routes/api.php`. A failing check names the exact
unimplemented operation — the spec-first workflow is enforced by construction:
declare in `openapi.yaml` first, regenerate, and `api` stays red until the
route exists.

The certified routes fact is exported to consumers: `api/lekalo.workspace.yaml`
declares the `api-routes` export, and `web` pins the reviewed bundle
(`web/contracts/api-routes.json`) by SHA-256 in `web/lekalo.workspace.yaml`.
The parent `lekalo workspace check` fails with `workspace-pin-mismatch` when
the producer's fact drifts from the consumer's pinned digest; updating the pin
is an explicit consumer action.

## Validator constraints learned the hard way

- `contains` accepts a single schema (draft-07 style), not an array.
- `const` works at the property level; object-level `const` is rejected.
- Check ids must not contain `{`/`}` — hence the sanitized `op-*-` ids.
