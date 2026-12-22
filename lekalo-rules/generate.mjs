// Generates the portable contract-rules package from the OpenAPI specification.
//
// The spec is the single source of truth (see README.md): this script reads the
// bundled spec and emits contracts/http.json — a lekalo/contract-rules/v1
// document whose checks require every declared operation to be present in the
// `http.routes/v1` fact emitted by a language runtime (PHP static router and
// PHP attribute router bindings).
//
// Usage:
//   node lekalo-rules/generate.mjs [--permissive]
//
// `--permissive` emits only the shape check (used to inspect runtime facts);
// without it the generated document also pins every spec operation.
// The bundle step uses the same swagger-cli version as CI (.github/workflows).
import { execFileSync } from 'node:child_process'
import { mkdtempSync, readFileSync, rmSync, writeFileSync, mkdirSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, dirname } from 'node:path'
import { fileURLToPath } from 'node:url'

const scriptDir = dirname(fileURLToPath(import.meta.url))
const repoRoot = join(scriptDir, '..')
const permissive = process.argv.includes('--permissive')

const HTTP_METHODS = new Set(['get', 'put', 'post', 'delete', 'options', 'head', 'patch', 'trace'])

function bundleSpec() {
  const out = mkdtempSync(join(tmpdir(), 'lekalo-rules-bundle-'))
  const bundlePath = join(out, 'openapi.json')
  try {
    execFileSync('npx', [
      '-y', '@apidevtools/swagger-cli@4.0.4',
      'bundle', 'openapi.yaml', '--type', 'json', '--outfile', bundlePath,
    ], { cwd: repoRoot, stdio: 'inherit' })
    return JSON.parse(readFileSync(bundlePath, 'utf8'))
  } finally {
    rmSync(out, { recursive: true, force: true })
  }
}

function specOperations(spec) {
  const operations = []
  for (const [path, pathItem] of Object.entries(spec.paths ?? {})) {
    for (const method of Object.keys(pathItem ?? {})) {
      if (!HTTP_METHODS.has(method)) continue
      operations.push({ method: method.toUpperCase(), path })
    }
  }
  operations.sort((a, b) => (a.path === b.path ? (a.method < b.method ? -1 : 1) : a.path < b.path ? -1 : 1))
  return operations
}

function routeItemSchema() {
  return {
    type: 'object',
    additionalProperties: false,
    required: ['method', 'path'],
    properties: {
      method: { type: 'string', pattern: '^[A-Z]+$' },
      path: { type: 'string', pattern: '^/[^\\s]*$' },
    },
  }
}

function routesArraySchema(extra) {
  return {
    type: 'array',
    items: routeItemSchema(),
    ...extra,
  }
}

const checks = [
  {
    id: 'spec-routes-shape',
    schema: {
      type: 'object',
      additionalProperties: false,
      required: ['routes'],
      properties: { routes: routesArraySchema({ minItems: 1 }) },
    },
  },
]

if (!permissive) {
  const operations = specOperations(bundleSpec())
  if (operations.length === 0) throw new Error('no operations found in the bundled spec')
  // One check per spec operation: the rules validator accepts a single
  // `contains` schema per check (draft-07 style), and per-operation checks
  // make a failing check name the exact unimplemented operation.
  const seen = new Map()
  for (const op of operations) {
    let id = `op-${op.method.toLowerCase()}-${op.path}`.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '')
    const hits = seen.get(id) ?? 0
    seen.set(id, hits + 1)
    if (hits > 0) id = `${id}-${hits}`
    checks.push({
      id,
      schema: {
        type: 'object',
        additionalProperties: false,
        required: ['routes'],
        properties: {
          routes: routesArraySchema({
            contains: {
              type: 'object',
              required: ['method', 'path'],
              properties: {
                method: { const: op.method },
                path: { const: op.path },
              },
            },
          }),
        },
      },
    })
  }
}

const document = {
  schema: 'lekalo/contract-rules/v1',
  requires: ['http.routes/v1'],
  bindings: {
    // Same static-router binding contract as gh/ichinya/lekalo-php-laravel:
    // the PHP runtime scans these files for Route::<method>('/literal') calls.
    'php.static-router/v1': {
      files: ['api.php', 'routes/api.php', 'web.php', 'routes/web.php'],
      class: 'Illuminate\\Support\\Facades\\Route',
      methods: {
        get: 'GET',
        post: 'POST',
        put: 'PUT',
        patch: 'PATCH',
        delete: 'DELETE',
        options: 'OPTIONS',
      },
    },
    'php.attribute-router/v1': {
      files: ['Api/', 'Controller/Api/', 'src/Controller/Api/'],
      class: 'Symfony\\Component\\Routing\\Attribute\\Route',
    },
  },
  checks,
}

const manifest = {
  schema: 'lekalo/package/v1',
  id: 'pushhard-openapi-rules',
  version: '0.1.0',
  kind: 'rules',
  files: ['contracts/http.json'],
  rules: 'contracts/http.json',
  compatibility: {
    runtimes: [{ id: 'lekalo-php', version: '>=0.3.0, <1.0.0' }],
    bindings: ['php.static-router/v1', 'php.attribute-router/v1'],
  },
}

const outDir = join(scriptDir, 'contracts')
mkdirSync(outDir, { recursive: true })
const outPath = join(outDir, 'http.json')
writeFileSync(outPath, JSON.stringify(document, null, 2) + '\n')
writeFileSync(join(scriptDir, 'lekalo.package.json'), JSON.stringify(manifest, null, 2) + '\n')
console.log(`wrote ${outPath} (${checks.length} check${checks.length > 1 ? 's' : ''})`)
