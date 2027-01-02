import { readFileSync } from 'node:fs'

const [, , bundlePath] = process.argv
const logLevel = process.env.LOG_LEVEL ?? 'info'

function log(level, event, context = {}) {
  const ranks = { debug: 10, info: 20, warning: 30, error: 40 }
  if ((ranks[level] ?? 20) < (ranks[logLevel] ?? 20)) return

  const target = level === 'error' ? console.error : console.log
  target(JSON.stringify({ level, event, ...context }))
}

function invariant(condition, message) {
  if (!condition) {
    log('error', 'semantic_contract_failed', { rule: message })
    throw new Error(message)
  }
}

function equal(actual, expected, message) {
  invariant(JSON.stringify(actual) === JSON.stringify(expected), message)
}

function schema(spec, name) {
  const value = spec.components?.schemas?.[name]
  invariant(value && typeof value === 'object', `missing schema: ${name}`)
  return value
}

function assertClosedObject(value, name) {
  invariant(value.type === 'object', `${name} must be an object`)
  invariant(value.additionalProperties === false, `${name} must reject additional properties`)
}

function propertyNames(value) {
  return Object.keys(value.properties ?? {}).sort()
}

invariant(bundlePath, 'bundle path argument is required')
log('info', 'semantic_contract_started', { bundle: 'openapi.json' })

const spec = JSON.parse(readFileSync(bundlePath, 'utf8'))
// D3 account deletion is self-service, password confirmed and guarded by
// last-admin/personal-workspace lifecycle policy. It never accepts a selector.
const deleteAccount = spec.paths?.['/profile']?.delete
invariant(deleteAccount?.operationId === 'deleteAccount', 'guarded DELETE /profile is required')
invariant(deleteAccount['x-required-ability'] === 'admin', 'account deletion requires the admin PAT ceiling')
equal(deleteAccount['x-required-roles'], [], 'account deletion must not require a selected workspace role')
invariant(deleteAccount['x-self-service'] === true, 'account deletion must be self-service')
invariant(!deleteAccount.parameters?.length, 'account deletion must not accept a workspace selector')
invariant(deleteAccount.requestBody?.required === true, 'account deletion requires password confirmation')
const deleteAccountBody = deleteAccount.requestBody?.content?.['application/json']?.schema
assertClosedObject(deleteAccountBody, 'DeleteAccountRequest')
equal(propertyNames(deleteAccountBody), ['current_password'], 'account deletion body must contain only current_password')
equal(deleteAccountBody.required, ['current_password'], 'account deletion password is required')
invariant(deleteAccountBody.properties.current_password.format === 'password', 'account deletion password must be marked sensitive')
for (const status of ['204', '401', '403', '409', '422', '429']) {
  invariant(deleteAccount.responses?.[status], `account deletion response ${status} is required`)
}
invariant(!deleteAccount.responses['204'].content, 'deleted accounts must return no response body')

const verifyEmail = spec.paths?.['/email/verify/{user}/{hash}']?.get
invariant(verifyEmail?.operationId === 'verifyEmail', 'verifyEmail operation is required')
for (const name of ['expires', 'signature']) {
  const parameter = verifyEmail.parameters?.find((value) => value.name === name)
  invariant(parameter?.in === 'query' && parameter.required === true, `verifyEmail must declare required ${name} query input`)
  if (name === 'expires') {
    invariant(parameter.schema.type === 'integer' && parameter.schema.minimum > 0, 'signed expiry must be a positive integer')
  } else {
    invariant(parameter.schema.type === 'string' && parameter.schema.minLength === 64 && parameter.schema.maxLength === 64,
      'signed verification signature must be exactly64 characters')
  }
}

const capabilityIds = schema(spec, 'ServerCapabilityId')
equal(
  capabilityIds.enum,
  ['git', 'docker_engine', 'docker_compose_v2', 'rsync', 'php', 'composer', 'node'],
  'capability catalog must stay fixed and ordered',
)

const context = schema(spec, 'ServerCapabilityCheckContext')
assertClosedObject(context, 'ServerCapabilityCheckContext')
equal(
  propertyNames(context),
  ['binding_id', 'build_server_id', 'image_transport', 'project_id', 'recipe', 'server_role', 'target_server_id'],
  'capability context exposes unexpected fields',
)
equal(
  [...context.required].sort(),
  ['recipe', 'server_role', 'target_server_id'],
  'capability context required fields drifted',
)
equal(context.properties.recipe.enum, ['docker_compose', 'go', 'laravel', 'php', 'node'], 'recipe enum drifted')
equal(context.properties.server_role.enum, ['target', 'build'], 'server role enum drifted')
equal(
  context.properties.image_transport.enum,
  ['archive_copy'],
  'image transport enum drifted',
)

for (const forbidden of [
  'transfer_required',
  'command',
  'commands',
  'package',
  'packages',
  'path',
  'capabilities',
]) {
  invariant(!(forbidden in context.properties), `forbidden context field: ${forbidden}`)
}

const request = schema(spec, 'ServerCapabilityCheckRequest')
assertClosedObject(request, 'ServerCapabilityCheckRequest')
equal(propertyNames(request), ['context'], 'capability request must contain only optional context')
invariant(!request.required, 'capability request context must remain optional')

const probe = schema(spec, 'ServerCapabilityProbe')
const evaluation = schema(spec, 'ServerCapabilityEvaluation')
const check = schema(spec, 'ServerCapabilityCheck')
const installHint = schema(spec, 'ServerCapabilityInstallHint')
for (const [name, value] of [
  ['ServerCapabilityProbe', probe],
  ['ServerCapabilityEvaluation', evaluation],
  ['ServerCapabilityCheck', check],
  ['ServerCapabilityInstallHint', installHint],
]) {
  assertClosedObject(value, name)
}

equal(probe.properties.status.enum, ['checked', 'unavailable'], 'probe status enum drifted')
equal(
  probe.properties.error_code.enum,
  ['ssh_unavailable', 'authentication_failed', 'probe_timeout', 'probe_failed'],
  'probe error code enum drifted',
)
equal(
  evaluation.properties.status.enum,
  ['ready', 'missing_capabilities', 'unavailable'],
  'evaluation status enum drifted',
)
equal(
  evaluation.properties.error_code.enum,
  ['probe_unavailable', 'probe_timeout'],
  'evaluation error code enum drifted',
)
invariant(probe.properties.available.maxItems === 7, 'probe inventory must be bounded')
invariant(evaluation.properties.required.maxItems === 4, 'required capabilities must be bounded')
invariant(evaluation.properties.missing.maxItems === 4, 'missing capabilities must be bounded')
invariant(evaluation.properties.install_hints.maxItems === 4, 'install hints must be bounded')
invariant(installHint.properties.command.maxLength === 200, 'static install command must be bounded')
invariant(check.properties.server_name.maxLength === 255, 'server display name must be bounded')

const participant = schema(spec, 'DeploymentCapabilityPreflightParticipant')
const preflight = schema(spec, 'DeploymentCapabilityPreflight')
assertClosedObject(participant, 'DeploymentCapabilityPreflightParticipant')
assertClosedObject(preflight, 'DeploymentCapabilityPreflight')
equal(participant.properties.role.enum, ['target', 'build', 'runner'], 'participant role enum drifted')
equal(
  participant.properties.status.enum,
  ['ready', 'missing_capabilities', 'unavailable'],
  'participant status enum drifted',
)
equal(
  participant.properties.error_code.enum,
  ['capability_missing', 'probe_unavailable', 'probe_timeout'],
  'participant error code enum drifted',
)
equal(
  preflight.properties.error_code.enum,
  ['capability_missing', 'probe_unavailable', 'probe_timeout'],
  'preflight error code enum drifted',
)
invariant(participant.properties.required.maxItems === 4, 'participant required list must be bounded')
invariant(participant.properties.missing.maxItems === 4, 'participant missing list must be bounded')
invariant(preflight.properties.participants.minItems === 1, 'preflight requires a participant')
invariant(preflight.properties.participants.maxItems === 3, 'preflight participants must be bounded')
invariant(preflight.properties.required_count.maximum === 12, 'required count must be bounded')
invariant(preflight.properties.missing_count.maximum === 12, 'missing count must be bounded')

const sensitiveNames = new Set([
  'host',
  'ip',
  'user',
  'username',
  'password',
  'credentials',
  'stdout',
  'stderr',
  'output',
  'command',
  'environment',
  'compose',
])
for (const [name, value] of [
  ['ServerCapabilityProbe', probe],
  ['ServerCapabilityEvaluation', evaluation],
  ['ServerCapabilityCheck', check],
  ['DeploymentCapabilityPreflightParticipant', participant],
  ['DeploymentCapabilityPreflight', preflight],
]) {
  for (const property of propertyNames(value)) {
    invariant(!sensitiveNames.has(property), `${name} exposes sensitive field: ${property}`)
  }
}

const operation = spec.paths?.['/servers/{server}/capabilities/check']?.post
invariant(operation, 'capability check operation is missing')
invariant(operation.operationId === 'checkServerCapabilities', 'operationId drifted')
invariant(operation['x-required-ability'] === 'read', 'required ability must be read')
invariant(
  operation.parameters?.some(
    (p) => p?.$ref === '#/components/parameters/ServerId',
  ),
  'operation must use the canonical required ServerId path parameter',
)
invariant(
  operation.parameters?.some(
    (p) => p?.$ref === '#/components/parameters/WorkspaceSelector',
  ),
  'workspace-scoped operation must accept the X-Workspace-Id selector',
)
invariant(operation.requestBody?.required === false, 'request body must remain optional')
invariant(
  operation.requestBody?.content?.['application/json']?.schema?.$ref ===
    '#/components/schemas/ServerCapabilityCheckRequest',
  'request schema ref drifted',
)
invariant(
  operation.responses?.['200']?.content?.['application/json']?.schema?.$ref ===
    '#/components/schemas/ServerCapabilityCheck',
  'success schema ref drifted',
)
for (const status of ['401', '403', '404', '422', '429']) {
  invariant(operation.responses?.[status], `missing protocol response: ${status}`)
}

const serverId = spec.components?.parameters?.ServerId
invariant(serverId?.in === 'path' && serverId.required === true, 'ServerId must be a required path parameter')
invariant(
  serverId.schema?.pattern === '^[0-9A-HJKMNP-TV-Z]{26}$',
  'ServerId must retain the canonical ULID pattern',
)

invariant(
  schema(spec, 'Server').properties?.capability_check?.$ref ===
    '#/components/schemas/ServerCapabilityCheck',
  'Server mutation advisory shape is missing',
)
const bindingChecks = schema(spec, 'ServerBindingContract').properties?.capability_checks
invariant(bindingChecks?.maxItems === 2, 'binding capability checks must be bounded to target/build')
invariant(
  bindingChecks?.items?.$ref === '#/components/schemas/ServerCapabilityCheck',
  'binding advisory schema ref drifted',
)
invariant(
  schema(spec, 'DeploymentExecutionPlan').properties?.preflight?.$ref ===
    '#/components/schemas/DeploymentCapabilityPreflight',
  'deployment execution plan preflight ref is missing',
)

// ---------------------------------------------------------------------------
// Workspace management contract (plan 89-workspace-roles, Tasks 2–3, D1/D2/D3)
// ---------------------------------------------------------------------------

const ULID_PATTERN = '^[0-9A-HJKMNP-TV-Z]{26}$'

// Effective permission = membership role ∩ PAT abilities; '*' never bypasses role.
equal(schema(spec, 'WorkspaceRole').enum, ['admin', 'devops', 'viewer'], 'workspace role enum drifted')

for (const name of [
  'Workspace',
  'WorkspaceMember',
  'WorkspaceCapabilities',
  'WorkspaceWriteRequest',
  'WorkspaceMemberRoleRequest',
  'WorkspaceError',
]) {
  assertClosedObject(schema(spec, name), name)
}

for (const name of ['Workspace', 'WorkspaceMember']) {
  const value = schema(spec, name)
  invariant(value.properties?.id?.pattern === ULID_PATTERN, `${name}.id must expose the public ULID pattern`)
}

const workspaceStatus = schema(spec, 'Workspace').properties?.status
invariant(
  JSON.stringify(workspaceStatus?.enum) === JSON.stringify(['active', 'archived']),
  'workspace status lifecycle drifted',
)
const workspaceKind = schema(spec, 'Workspace').properties?.kind
invariant(
  JSON.stringify(workspaceKind?.enum) === JSON.stringify(['personal', 'shared']),
  'workspace kind drifted',
)

const workspaceCapabilities = schema(spec, 'WorkspaceCapabilities')
equal(
  propertyNames(workspaceCapabilities),
  [
    'can_deploy',
    'can_edit_resources',
    'can_export_audit',
    'can_manage_members',
    'can_manage_servers',
    'can_view_audit',
    'role',
    'workspace_id',
  ],
  'workspace capabilities expose unexpected fields',
)

const workspaceErrorCodes = schema(spec, 'WorkspaceError').properties?.code?.enum
invariant(
  JSON.stringify(workspaceErrorCodes) ===
    JSON.stringify([
      'workspace_not_found',
      'workspace_archived',
      'workspace_not_archived',
      'workspace_not_empty',
      'running_deployment',
      'last_admin',
      'personal_workspace_restricted',
      'workspace_selector_conflict',
      'member_not_found',
      'invitation_not_found',
      'invitation_not_pending',
      'invitation_email_mismatch',
      'membership_exists',
      'workspace_forbidden',
      'unverified_email',
      'throttled',
    ]),
  'workspace error code catalog drifted',
)

// Public workspace selector: public ULID header, never numeric IDs.
const selector = spec.components?.parameters?.WorkspaceSelector
invariant(selector?.in === 'header' && selector?.name === 'X-Workspace-Id', 'selector must be the X-Workspace-Id header')
invariant(selector?.required === false, 'selector omission must keep legacy personal-only calls working')
invariant(selector?.schema?.pattern === ULID_PATTERN, 'selector must be a public ULID')

const workspaceIdParam = spec.components?.parameters?.WorkspaceId
invariant(workspaceIdParam?.in === 'path' && workspaceIdParam?.required === true, 'WorkspaceId must be a required path parameter')
invariant(workspaceIdParam?.schema?.pattern === ULID_PATTERN, 'WorkspaceId must retain the canonical ULID pattern')

// Management operations: path parameter is the only selector (D1);
// x-required-ability is the PAT ceiling, x-required-roles is the D2 role matrix.
const managementOps = [
  ['listWorkspaces', '/workspaces', 'get', 'read', ['admin', 'devops', 'viewer']],
  ['createWorkspace', '/workspaces', 'post', 'admin', ['admin', 'devops', 'viewer']],
  ['getWorkspace', '/workspaces/{workspace}', 'get', 'read', ['admin', 'devops', 'viewer']],
  ['renameWorkspace', '/workspaces/{workspace}', 'patch', 'admin', ['admin']],
  ['deleteWorkspace', '/workspaces/{workspace}', 'delete', 'admin', ['admin']],
  ['archiveWorkspace', '/workspaces/{workspace}/archive', 'post', 'admin', ['admin']],
  ['restoreWorkspace', '/workspaces/{workspace}/restore', 'post', 'admin', ['admin']],
  ['getWorkspaceCapabilities', '/workspaces/{workspace}/capabilities', 'get', 'read', ['admin', 'devops', 'viewer']],
  ['listWorkspaceMembers', '/workspaces/{workspace}/members', 'get', 'admin', ['admin']],
  ['changeWorkspaceMemberRole', '/workspaces/{workspace}/members/{member}', 'patch', 'admin', ['admin']],
  ['removeWorkspaceMember', '/workspaces/{workspace}/members/{member}', 'delete', 'admin', ['admin']],
  ['leaveWorkspace', '/workspaces/{workspace}/leave', 'post', 'read', ['admin', 'devops', 'viewer']],
  ['createWorkspaceInvitation', '/workspaces/{workspace}/invitations', 'post', 'admin', ['admin']],
  ['listWorkspaceInvitations', '/workspaces/{workspace}/invitations', 'get', 'admin', ['admin']],
  ['resendWorkspaceInvitation', '/workspaces/{workspace}/invitations/{invitation}/resend', 'post', 'admin', ['admin']],
  ['revokeWorkspaceInvitation', '/workspaces/{workspace}/invitations/{invitation}/revoke', 'post', 'admin', ['admin']],
  ['listWorkspaceAudit', '/workspaces/{workspace}/audit', 'get', 'read', ['admin', 'devops']],
  ['exportWorkspaceAudit', '/workspaces/{workspace}/audit/export', 'get', 'admin', ['admin']],
]

// Recipient self-service outside membership: no workspace selector at all;
// acceptance raises access, so the conservative PAT ceiling is admin.
const recipientOps = [
  ['acceptInvitation', '/invitations/{invitation}/accept', 'post', 'admin'],
  ['declineInvitation', '/invitations/{invitation}/decline', 'post', 'read'],
]

const specOperationIds = new Set()
for (const [path, methods] of Object.entries(spec.paths ?? {})) {
  for (const [method, op] of Object.entries(methods)) {
    if (op?.operationId) specOperationIds.add(op.operationId)
  }
}

for (const [operationId, path, method, ability, roles] of managementOps) {
  const op = spec.paths?.[path]?.[method]
  invariant(op, `workspace management operation is missing: ${path} ${method}`)
  invariant(op.operationId === operationId, `operationId drifted for ${path} ${method}`)
  invariant(op['x-required-ability'] === ability, `${operationId}: PAT ability ceiling drifted (expected ${ability})`)
  if (roles) {
    invariant(
      JSON.stringify([...(op['x-required-roles'] ?? [])].sort()) === JSON.stringify([...roles].sort()),
      `${operationId}: D2 role matrix drifted (expected ${roles.join('/')})`,
    )
  }
  const usesPathSelector = (op.parameters ?? []).some((p) => p?.$ref === '#/components/parameters/WorkspaceId')
  const usesHeaderSelector = (op.parameters ?? []).some((p) => p?.$ref === '#/components/parameters/WorkspaceSelector')
  if (path === '/workspaces') {
    invariant(!usesPathSelector && !usesHeaderSelector, `${operationId} addresses the user, not a selected workspace`)
  } else {
    invariant(usesPathSelector, `${operationId} must address the workspace via the path parameter`)
    invariant(!usesHeaderSelector, `${operationId} must not mix the header selector with the path selector`)
  }
}

for (const [operationId, path, method, ability] of recipientOps) {
  const op = spec.paths?.[path]?.[method]
  invariant(op, `recipient operation is missing: ${path} ${method}`)
  invariant(op.operationId === operationId, `operationId drifted for ${path} ${method}`)
  invariant(op['x-required-ability'] === ability, `${operationId}: PAT ability ceiling drifted (expected ${ability})`)
  const params = op.parameters ?? []
  invariant(
    params.some((p) => p?.$ref === '#/components/parameters/InvitationId'),
    `${operationId} must address the invitation via the path parameter`,
  )
  invariant(
    !params.some((p) => p?.$ref === '#/components/parameters/WorkspaceId' || p?.$ref === '#/components/parameters/WorkspaceSelector'),
    `${operationId} is recipient-scoped and must not take a workspace selector`,
  )
  invariant(
    JSON.stringify(op['x-required-roles'] ?? null) === '[]',
    `${operationId}: recipient self-service must declare an empty role list`,
  )
  invariant(
    op['x-self-service'] === true,
    `${operationId}: recipient self-service marker (x-self-service) is required`,
  )
}

// The selector table covers every existing workspace-scoped endpoint;
// required:false keeps context-less legacy calls on the personal workspace.
const resourceOps = [
  'listProjects', 'createProject', 'validateProjectRepository', 'getProject', 'updateProject', 'deleteProject',
  'getProjectDeployHook', 'createProjectDeployHook',
  'upsertProjectWebhook', 'upsertProjectWebhookPut', 'listProjectWebhooks',
  'createProjectProviderWebhook', 'updateProjectProviderWebhook', 'deleteProjectProviderWebhook',
  'listProjectServers', 'createProjectServerBinding', 'updateProjectServerBinding', 'deleteProjectServerBinding',
  'validateProjectServerCommands',
  'getProjectServerComposeRetention', 'prepareProjectServerComposeRetention', 'adoptProjectServerComposeRetentionLegacy', 'applyProjectServerComposeRetention', 'pinProjectServerComposeRetention', 'getProjectServerComposeRetentionOperation',
  'mutateProjectServerEnv', 'updateProjectServerEnv', 'listAvailableServers',
  'triggerProjectDeploy', 'previewProjectDeploymentVariables', 'listProjectDeployments',
  'getProjectDeployment', 'cancelProjectDeployment',
  'listServers', 'createServer', 'getServer', 'updateServer', 'deleteServer',
  'checkServerCapabilities', 'getServerMetrics',
  'legacyTriggerDeploy', 'listGlobalDeployments', 'getGlobalDeployment',
  'retryDeployment', 'rollbackDeployment', 'restoreDeploymentBackup',
  'listProjectReleases', 'activateProjectRelease',
]

function findOperationById(operationId) {
  for (const methods of Object.values(spec.paths ?? {})) {
    for (const op of Object.values(methods)) {
      if (op?.operationId === operationId) return op
    }
  }
  return null
}

for (const operationId of resourceOps) {
  const op = findOperationById(operationId)
  invariant(op, `workspace-scoped resource operation is missing: ${operationId}`)
  invariant(
    (op.parameters ?? []).some((p) => p?.$ref === '#/components/parameters/WorkspaceSelector'),
    `${operationId} must accept the explicit X-Workspace-Id selector`,
  )
  invariant(
    !(op.requestBody?.content?.['application/json']?.schema?.properties?.workspace_id),
    `${operationId} must not accept raw workspace_id in the resource body`,
  )
}

for (const operationId of [
  'getCurrentUser', 'updateProfile', 'updatePassword', 'listTokens', 'createToken', 'deleteToken',
  'sendEmailVerificationNotification', 'verifyEmail',
]) {
  const op = findOperationById(operationId)
  invariant(op, `user-level operation is missing: ${operationId}`)
  invariant(
    !(op.parameters ?? []).some((p) => p?.$ref === '#/components/parameters/WorkspaceSelector'),
    `${operationId} is user-level and must not take a workspace selector`,
  )
}

// Account self-service operations: no membership role applies — empty role
// list plus the explicit self-service marker (same shape as recipient ops).
// Email verification ops are access-elevating (D5 admission) and therefore
// additionally carry the admin PAT ceiling like recipient acceptance.
for (const operationId of [
  'logoutUser', 'getCurrentUser', 'updateProfile', 'updatePassword',
  'listTokens', 'createToken', 'getCurrentTokenAbilities', 'deleteToken',
  'sendEmailVerificationNotification', 'verifyEmail',
]) {
  const op = findOperationById(operationId)
  invariant(op, `account self-service operation is missing: ${operationId}`)
  invariant(
    JSON.stringify(op['x-required-roles'] ?? null) === '[]',
    `${operationId}: account self-service must declare an empty role list`,
  )
  invariant(
    op['x-self-service'] === true,
    `${operationId}: account self-service marker (x-self-service) is required`,
  )
}

for (const operationId of ['sendEmailVerificationNotification', 'verifyEmail']) {
  const op = findOperationById(operationId)
  invariant(op, `email verification operation is missing: ${operationId}`)
  invariant(
    op['x-required-ability'] === 'admin',
    `${operationId}: access-elevating self-service must carry the admin PAT ceiling`,
  )
}

// Raw ownership fields are forbidden in every request body of the spec
// (mass assignment / transfer rejection, D4). The scan resolves $refs and
// composition branches, so a named request schema cannot reopen the surface.
const forbiddenBodyFields = ['workspace_id', 'personal_owner_user_id']

function resolveSchemaRef(node, depth = 0) {
  if (!node || typeof node !== 'object' || depth > 8) return node
  const ref = node.$ref
  if (typeof ref !== 'string' || !ref.startsWith('#/components/schemas/')) return node
  return resolveSchemaRef(spec.components?.schemas?.[ref.slice('#/components/schemas/'.length)], depth + 1)
}

function assertClosedRequestSchema(node, label, depth = 0) {
  const resolved = resolveSchemaRef(node, depth)
  invariant(resolved && typeof resolved === 'object', `${label}: request schema must resolve`)
  if (resolved.additionalProperties === false) return
  const combinators = ['oneOf', 'anyOf'].filter((kw) => Array.isArray(resolved[kw]))
  if (combinators.length === 1) {
    for (const branch of resolved[combinators[0]]) {
      assertClosedRequestSchema(branch, label, depth + 1)
    }
    return
  }
  invariant(false, `${label}: request body must reject unknown fields (additionalProperties: false)`)
}

function collectForbiddenFields(node, depth = 0) {
  if (depth > 4) return []
  const resolved = resolveSchemaRef(node, depth)
  if (!resolved || typeof resolved !== 'object') return []
  const found = []
  for (const kw of ['oneOf', 'anyOf', 'allOf']) {
    if (Array.isArray(resolved[kw])) {
      for (const branch of resolved[kw]) found.push(...collectForbiddenFields(branch, depth + 1))
    }
  }
  for (const [field, prop] of Object.entries(resolved.properties ?? {})) {
    if (forbiddenBodyFields.includes(field)) found.push(field)
    found.push(...collectForbiddenFields(prop, depth + 1))
  }
  return found
}

let closedRequestBodies = 0
for (const [path, methods] of Object.entries(spec.paths ?? {})) {
  for (const [method, op] of Object.entries(methods)) {
    const bodySchema = op?.requestBody?.content?.['application/json']?.schema
    if (!bodySchema) continue
    closedRequestBodies += 1
    assertClosedRequestSchema(bodySchema, `${method} ${path}`)
    const forbidden = [...new Set(collectForbiddenFields(bodySchema))]
    invariant(
      forbidden.length === 0,
      `${method} ${path}: raw ownership fields in request body are forbidden: ${forbidden.join(', ')}`,
    )
  }
}

// Non-disclosure envelope: unknown and foreign workspace share one safe 404 schema.
equal(
  spec.paths?.['/workspaces/{workspace}']?.get?.responses?.['404']?.content?.['application/json']?.schema?.$ref,
  '#/components/schemas/WorkspaceError',
  'workspace 404 must use the safe non-disclosing envelope',
)

// ---------------------------------------------------------------------------
// Invitations and safe audit (plan 89-workspace-roles, Task 3, D5/D6)
// ---------------------------------------------------------------------------

assertClosedObject(schema(spec, 'Invitation'), 'Invitation')
assertClosedObject(schema(spec, 'InvitationCreateRequest'), 'InvitationCreateRequest')
assertClosedObject(schema(spec, 'WorkspaceAuditEvent'), 'WorkspaceAuditEvent')

const invitation = schema(spec, 'Invitation')
invariant(invitation.properties?.id?.pattern === ULID_PATTERN, 'Invitation.id must expose the public ULID pattern')
invariant(invitation.properties?.workspace_id?.pattern === ULID_PATTERN, 'Invitation.workspace_id must be a public ULID')
invariant(
  JSON.stringify(invitation.properties?.status?.enum) ===
    JSON.stringify(['pending', 'accepted', 'expired', 'revoked', 'declined']),
  'invitation state machine drifted',
)
// Raw invitation token/hash/tokenized URL are never part of the API surface (D5).
for (const forbidden of ['token', 'token_hash', 'hash', 'url', 'accept_url', 'invite_url']) {
  invariant(!(forbidden in invitation.properties), `Invitation exposes forbidden delivery field: ${forbidden}`)
}

// Audit allowlist: exact field set, nothing more (D6).
const auditEvent = schema(spec, 'WorkspaceAuditEvent')
equal(
  propertyNames(auditEvent),
  ['action', 'actor_id', 'actor_type', 'diff', 'id', 'occurred_at', 'resource_id', 'resource_type', 'retained_until', 'workspace_id'],
  'audit event exposes fields outside the D6 allowlist',
)
invariant(
  JSON.stringify(auditEvent.properties?.actor_type?.enum) === JSON.stringify(['user', 'system']),
  'audit actor type drifted',
)
invariant(auditEvent.properties?.action?.maxLength === 64, 'audit action must stay bounded')
invariant(auditEvent.properties?.retained_until?.format === 'date-time', 'audit retention target must be present')
for (const forbidden of ['email', 'token', 'hash', 'url', 'ip', 'secret', 'password']) {
  invariant(!(forbidden in auditEvent.properties), `audit event exposes forbidden field: ${forbidden}`)
}
// Audit diff is a CLOSED domain-field allowlist: keys come from a fixed
// enum-like property set, entry shape stays from/to, and event metadata
// (event id, retained_until) is event-level — never diff keys.
const auditDiff = auditEvent.properties?.diff
invariant(auditDiff?.additionalProperties === false, 'audit diff must be a closed allowlist (additionalProperties: false)')
equal(
  propertyNames(auditDiff),
  ['build_server_id', 'expires_at', 'name', 'role', 'server_id', 'status'],
  'audit diff field allowlist drifted',
)
const auditDiffEntry = schema(spec, 'WorkspaceAuditDiffEntry')
assertClosedObject(auditDiffEntry, 'WorkspaceAuditDiffEntry')
equal(propertyNames(auditDiffEntry), ['from', 'to'], 'audit diff entry fields drifted')
for (const field of propertyNames(auditDiff)) {
  invariant(
    auditDiff.properties?.[field]?.$ref === '#/components/schemas/WorkspaceAuditDiffEntry',
    `audit diff field ${field} must use the closed entry schema`,
  )
}
for (const forbidden of ['email', 'token', 'hash', 'url']) {
  invariant(!(forbidden in (auditDiff.properties ?? {})), `audit diff exposes forbidden field: ${forbidden}`)
}
// Event metadata must be explicit event-level fields, not diff entries.
equal(
  [...(auditEvent.required ?? [])].sort(),
  ['action', 'actor_type', 'id', 'occurred_at', 'retained_until', 'workspace_id'],
  'audit event metadata (event id, retained_until) must be required event-level fields',
)

// Audit list is bounded-paginated; export is a bounded NDJSON stream.
const auditPage = schema(spec, 'WorkspaceAuditPage')
for (const part of ['data', 'links', 'meta']) {
  invariant(part in auditPage.properties, `audit page must expose ${part}`)
}
const exportOp = spec.paths?.['/workspaces/{workspace}/audit/export']?.get
invariant(exportOp, 'audit export operation is missing')
const exportLimit = (exportOp.parameters ?? []).find((p) => p?.name === 'limit')
invariant(exportLimit?.schema?.maximum === 1000, 'audit export limit must stay bounded')
invariant(
  Boolean(exportOp.responses?.['200']?.content?.['application/x-ndjson']),
  'audit export must be an NDJSON stream',
)

// Invitation creation is idempotent for an active pending duplicate (D5).
const inviteCreate = spec.paths?.['/workspaces/{workspace}/invitations']?.post
invariant(inviteCreate?.responses?.['200'] && inviteCreate?.responses?.['201'], 'invite create must document both create and idempotent replay')
// Generation rotation: resend returns the same token-free view.
equal(
  spec.paths?.['/workspaces/{workspace}/invitations/{invitation}/resend']?.post?.responses?.['200']?.content?.['application/json']?.schema?.$ref,
  '#/components/schemas/Invitation',
  'resend response must use the token-free Invitation schema',
)
// Resource transfer is unsupported (D4): no transfer endpoint exists.
for (const path of Object.keys(spec.paths ?? {})) {
  invariant(!/transfer/i.test(path), `transfer endpoints are forbidden: ${path}`)
}
// SSE stays an HTTP surface outside OpenAPI paths (docs/sse.md), never an MCP tool.
for (const path of Object.keys(spec.paths ?? {})) {
  invariant(!/(sse|stream)/i.test(path), `SSE/stream endpoints must not enter the spec: ${path}`)
}

// ---------------------------------------------------------------------------
// Review hardening: role matrix on every authenticated operation, closed
// request schemas, one-time invitation token, public user identifiers.
// ---------------------------------------------------------------------------

// F1: every authenticated operation carries the D2 role matrix. The only
// exempt surface is the public signed-payload/no-auth set (no authenticated
// actor to authorize).
const publicOperationIds = []
let authenticatedOperationCount = 0
for (const [path, methods] of Object.entries(spec.paths ?? {})) {
  for (const [method, op] of Object.entries(methods)) {
    if (!op?.operationId) continue
    const security = op.security ?? spec.security ?? []
    if (security.length === 0) {
      publicOperationIds.push(op.operationId)
      continue
    }
    authenticatedOperationCount += 1
    invariant(
      Array.isArray(op['x-required-roles']),
      `${op.operationId}: x-required-roles (D2 matrix) is required on every authenticated operation`,
    )
  }
}
equal(
  publicOperationIds.sort(),
  [
    'getMeta',
    'loginUser',
    'receiveDeployWebhookGet',
    'receiveDeployWebhookPost',
    'receiveGithubWebhook',
    'receiveGitlabWebhook',
    'receiveGitverseWebhook',
    'registerUser',
  ],
  'public (unauthenticated) operation set drifted',
)

// F1: the 41 legacy workspace-scoped resource operations carry the same D2
// matrix (read = viewer-safe; writes = Admin/DevOps; server create/delete =
// Admin-only; server visibility stops at DevOps because hosts are infra-,
// not viewer-safe).
const legacyRoleMatrix = {
  listProjects: ['admin', 'devops', 'viewer'],
  createProject: ['admin', 'devops'],
  validateProjectRepository: ['admin', 'devops'],
  getProject: ['admin', 'devops', 'viewer'],
  updateProject: ['admin', 'devops'],
  deleteProject: ['admin', 'devops'],
  getProjectDeployHook: ['admin', 'devops'],
  createProjectDeployHook: ['admin', 'devops'],
  upsertProjectWebhook: ['admin', 'devops'],
  upsertProjectWebhookPut: ['admin', 'devops'],
  listProjectWebhooks: ['admin', 'devops', 'viewer'],
  createProjectProviderWebhook: ['admin', 'devops'],
  updateProjectProviderWebhook: ['admin', 'devops'],
  deleteProjectProviderWebhook: ['admin', 'devops'],
  listProjectServers: ['admin', 'devops'],
  createProjectServerBinding: ['admin', 'devops'],
  updateProjectServerBinding: ['admin', 'devops'],
  deleteProjectServerBinding: ['admin', 'devops'],
  validateProjectServerCommands: ['admin', 'devops'],
  getProjectServerComposeRetention: ['admin', 'devops', 'viewer'],
  prepareProjectServerComposeRetention: ['admin', 'devops'],
  adoptProjectServerComposeRetentionLegacy: ['admin', 'devops'],
  applyProjectServerComposeRetention: ['admin', 'devops'],
  pinProjectServerComposeRetention: ['admin', 'devops'],
  getProjectServerComposeRetentionOperation: ['admin', 'devops', 'viewer'],
  mutateProjectServerEnv: ['admin', 'devops'],
  updateProjectServerEnv: ['admin', 'devops'],
  listAvailableServers: ['admin', 'devops'],
  triggerProjectDeploy: ['admin', 'devops'],
  previewProjectDeploymentVariables: ['admin', 'devops'],
  listProjectDeployments: ['admin', 'devops', 'viewer'],
  getProjectDeployment: ['admin', 'devops', 'viewer'],
  cancelProjectDeployment: ['admin', 'devops'],
  listServers: ['admin', 'devops'],
  createServer: ['admin'],
  getServer: ['admin', 'devops'],
  updateServer: ['admin', 'devops'],
  deleteServer: ['admin'],
  checkServerCapabilities: ['admin', 'devops'],
  getServerMetrics: ['admin', 'devops'],
  legacyTriggerDeploy: ['admin', 'devops'],
  listGlobalDeployments: ['admin', 'devops', 'viewer'],
  getGlobalDeployment: ['admin', 'devops', 'viewer'],
  retryDeployment: ['admin', 'devops'],
  rollbackDeployment: ['admin', 'devops'],
  restoreDeploymentBackup: ['admin', 'devops'],
  listProjectReleases: ['admin', 'devops'],
  activateProjectRelease: ['admin', 'devops'],
}
invariant(
  Object.keys(legacyRoleMatrix).length === resourceOps.length,
  'legacy role matrix must cover exactly the workspace-scoped resource operations',
)
for (const [operationId, roles] of Object.entries(legacyRoleMatrix)) {
  const op = findOperationById(operationId)
  invariant(op, `legacy operation is missing: ${operationId}`)
  invariant(
    JSON.stringify([...(op['x-required-roles'] ?? [])].sort()) === JSON.stringify([...roles].sort()),
    `${operationId}: legacy D2 role matrix drifted (expected ${roles.join('/')})`,
  )
}

// F1: updateServer is role-gated with a field-level metadata allowlist for
// DevOps; credential/connection fields stay Admin-only, buckets partition
// the closed request body, and denial is documented as 403.
const updateServerOp = findOperationById('updateServer')
invariant(updateServerOp, 'updateServer operation is missing')
equal(
  [...(updateServerOp['x-required-roles'] ?? [])].sort(),
  ['admin', 'devops'],
  'updateServer role matrix drifted',
)
const updateServerFieldRoles = updateServerOp['x-field-roles']
invariant(updateServerFieldRoles && typeof updateServerFieldRoles === 'object', 'updateServer must declare the x-field-roles allowlist')
const devopsFields = updateServerFieldRoles.devops ?? []
const adminOnlyFields = updateServerFieldRoles.admin ?? []
equal(
  [...devopsFields].sort(),
  ['http_group', 'http_user', 'name'],
  'DevOps server metadata allowlist drifted',
)
for (const field of ['host', 'port', 'user', 'server_type', 'auth_type', 'ssh_key_path', 'ssh_key_content', 'password']) {
  invariant(adminOnlyFields.includes(field), `credential/connection field ${field} must be admin-only`)
  invariant(!devopsFields.includes(field), `DevOps allowlist must not contain credential field ${field}`)
}
const updateServerBody = resolveSchemaRef(updateServerOp.requestBody?.content?.['application/json']?.schema)
const updateServerBodyFields = Object.keys(updateServerBody?.properties ?? {})
invariant(updateServerBodyFields.length > 0, 'updateServer request body fields missing')
for (const field of updateServerBodyFields) {
  invariant(
    devopsFields.includes(field) || adminOnlyFields.includes(field),
    `updateServer field ${field} is not covered by the field-roles allowlist`,
  )
}
invariant(devopsFields.every((f) => !adminOnlyFields.includes(f)), 'updateServer field-roles buckets must be disjoint')
invariant(
  updateServerOp.responses?.['403'] && updateServerOp.responses?.['422'],
  'updateServer must document role denial (403) and validation (422)',
)

// F2: accept/decline require the one-time invitation token (server-side
// digest check against the current generation) on top of the InvitationId.
const invitationResolveRequest = schema(spec, 'InvitationResolveRequest')
assertClosedObject(invitationResolveRequest, 'InvitationResolveRequest')
equal(propertyNames(invitationResolveRequest), ['token'], 'invitation resolve request drifted')
equal([...(invitationResolveRequest.required ?? [])].sort(), ['token'], 'one-time token must be required')
const invitationToken = invitationResolveRequest.properties?.token
invariant(invitationToken?.type === 'string', 'invitation token must be a string')
invariant((invitationToken?.minLength ?? 0) >= 16, 'invitation token must have a lower bound')
invariant((invitationToken?.maxLength ?? Infinity) <= 256, 'invitation token must have an upper bound')
for (const [operationId, path] of [
  ['acceptInvitation', '/invitations/{invitation}/accept'],
  ['declineInvitation', '/invitations/{invitation}/decline'],
]) {
  const op = spec.paths?.[path]?.post
  invariant(op, `recipient operation is missing: ${path}`)
  invariant(op.requestBody?.required === true, `${operationId}: one-time token body is required`)
  invariant(
    op.requestBody?.content?.['application/json']?.schema?.$ref === '#/components/schemas/InvitationResolveRequest',
    `${operationId}: token body schema ref drifted`,
  )
  invariant(op.responses?.['409'], `${operationId}: selector-conflict 409 is missing`)
  invariant(op.responses?.['422'], `${operationId}: body validation 422 is missing`)
}

// F6: user/actor identities are stable public ULIDs — numeric user IDs never
// leave the API (WorkspaceMember.user_id, WorkspaceAuditEvent.actor_id).
const memberSchema = schema(spec, 'WorkspaceMember')
invariant(memberSchema.properties?.user_id?.type === 'string', 'WorkspaceMember.user_id must be a public ULID string, not a numeric id')
invariant(memberSchema.properties?.user_id?.pattern === ULID_PATTERN, 'WorkspaceMember.user_id must use the canonical ULID pattern')
const auditActorId = auditEvent.properties?.actor_id
invariant(auditActorId?.type === 'string' && auditActorId?.nullable === true, 'WorkspaceAuditEvent.actor_id must be a nullable public ULID string')
invariant(auditActorId?.pattern === ULID_PATTERN, 'WorkspaceAuditEvent.actor_id must use the canonical ULID pattern')

// F5: unified precedence — PAT-ceiling 403 on role-open operations and
// structural selector-conflict 409 on every path-selector operation.
equal(
  spec.paths?.['/workspaces']?.get?.responses?.['403']?.content?.['application/json']?.schema?.$ref,
  '#/components/schemas/WorkspaceError',
  'listWorkspaces PAT ceiling must surface the safe 403 envelope',
)
equal(
  spec.paths?.['/workspaces/{workspace}/leave']?.post?.responses?.['403']?.content?.['application/json']?.schema?.$ref,
  '#/components/schemas/WorkspaceError',
  'leaveWorkspace PAT ceiling must surface the safe 403 envelope',
)
for (const path of [
  '/workspaces/{workspace}',
  '/workspaces/{workspace}/capabilities',
  '/workspaces/{workspace}/members',
  '/workspaces/{workspace}/invitations',
  '/workspaces/{workspace}/audit',
  '/workspaces/{workspace}/audit/export',
]) {
  invariant(spec.paths?.[path]?.get?.responses?.['409'], `selector-conflict 409 is missing on ${path}`)
}
for (const op of [
  spec.paths?.['/workspaces/{workspace}']?.patch,
  spec.paths?.['/workspaces/{workspace}']?.delete,
  spec.paths?.['/workspaces/{workspace}/archive']?.post,
  spec.paths?.['/workspaces/{workspace}/restore']?.post,
  spec.paths?.['/workspaces/{workspace}/members/{member}']?.patch,
  spec.paths?.['/workspaces/{workspace}/members/{member}']?.delete,
  spec.paths?.['/workspaces/{workspace}/leave']?.post,
  spec.paths?.['/workspaces/{workspace}/invitations']?.post,
  spec.paths?.['/workspaces/{workspace}/invitations/{invitation}/resend']?.post,
  spec.paths?.['/workspaces/{workspace}/invitations/{invitation}/revoke']?.post,
]) {
  invariant(op?.responses?.['409'], `${op?.operationId ?? 'management operation'}: 409 state/conflict response is missing`)
}

// The shared hook upsert handler returns 201 on creation and 200 on update.
// All public aliases must describe both results with the same safe schema.
for (const [path, method] of [
  ['/projects/{project}/deploy-hook', 'post'],
  ['/projects/{project}/webhook', 'post'],
  ['/projects/{project}/webhook', 'put'],
]) {
  const op = spec.paths?.[path]?.[method]
  invariant(op?.responses?.['200'], `${op?.operationId}: existing hook 200 response is missing`)
  invariant(op?.responses?.['201'], `${op?.operationId}: new hook 201 response is missing`)
  equal(
    op.responses['201'].content?.['application/json']?.schema,
    op.responses['200'].content?.['application/json']?.schema,
    `${op.operationId}: creation and update must share WebhookSettings schema`,
  )
}

// Response contracts are distinct from request inputs. Collections must match
// the established paginator/provider-array wire format consumed by Web.
const projectListResponse = spec.paths['/projects'].get.responses['200'].content['application/json'].schema
invariant(projectListResponse.type === 'object', 'project list must use the documented paginated envelope')
equal([...projectListResponse.required].sort(), ['data', 'links', 'meta'], 'project pagination fields are required')
invariant(projectListResponse.properties.data.type === 'array', 'project pagination data must be an array')
equal(projectListResponse.properties.data.items, { $ref: '#/components/schemas/Project' }, 'project pagination item contract drifted')
for (const field of ['links', 'meta']) {
  invariant(projectListResponse.properties[field].type === 'object', `project pagination ${field} must be an object`)
}
const webhookListResponse = spec.paths['/projects/{project}/webhooks'].get.responses['200'].content['application/json'].schema
invariant(webhookListResponse.type === 'array', 'provider webhook list must be an array')
equal(webhookListResponse.items, { $ref: '#/components/schemas/WebhookSettings' }, 'webhook list item contract drifted')

// OAS 3.0 nullable does not override an allOf reference. A null-only branch
// preserves validation of every non-null value against the original reference.
function assertNullableResponseRef(value, name, referencedSchema, nullBranchType) {
  invariant(Array.isArray(value.oneOf) && value.oneOf.length === 2, `${name} must accept the unchanged reference or null`)
  equal(value.oneOf[0], { $ref: `#/components/schemas/${referencedSchema}` }, `${name} non-null validation must remain referenced`)
  equal(value.oneOf[1], { type: nullBranchType, nullable: true, not: { type: nullBranchType } }, `${name} fallback must accept only actual null`)
}
function assertNullableResponseEnum(value, name, allowedValues) {
  invariant(value.type === 'string' && value.nullable === true, `${name} must retain its explicit nullable string type`)
  equal(value.oneOf, [{ enum: allowedValues }, { type: 'string', nullable: true, not: { type: 'string' } }], `${name} must accept its closed values or actual null`)
}
const responseBinding = schema(spec, 'ServerBindingContract')
assertNullableResponseRef(responseBinding.properties.build_server, 'binding build_server', 'ServerSummary', 'object')
assertNullableResponseRef(responseBinding.properties.recipe_options, 'binding recipe_options', 'ServerBindingRecipeOptions', 'object')
const options = schema(spec, 'ServerBindingRecipeOptions')
assertClosedObject(options, 'ServerBindingRecipeOptions')
invariant(!options.anyOf && !options.oneOf, 'options must have one closed object shape')
const createBinding = spec.paths['/projects/{project}/servers'].post.requestBody.content['application/json'].schema
const updateBinding = schema(spec, 'UpdateProjectServerBindingRequest')
invariant(!('server_id' in updateBinding.properties), 'the target of a binding is immutable')
invariant(responseBinding.properties.env_example_fallback?.type === 'boolean', 'missing environment fallback flag')
const detailBinding = schema(spec, 'ServerDetailBinding')
equal(schema(spec, 'ServerDetail').allOf[1].properties.bindings.items.$ref, '#/components/schemas/ServerDetailBinding', 'server detail must use the project-facing binding')
for (const name of ['binding_id', 'project_id', 'project_name', 'github_repo', 'github_branch']) {
  invariant(name in detailBinding.properties, `missing server detail binding field ${name}`)
}
for (const id of ['listProjects', 'listServers', 'listProjectDeployments', 'listGlobalDeployments']) {
  const params = findOperationById(id).parameters.map(p => p.$ref ? spec.components.parameters[p.$ref.split('/').pop()] : p)
  const query = Object.fromEntries(params.filter(p => p.in === 'query').map(p => [p.name, p.schema]))
  invariant(query.page?.minimum === 1 && query.per_page?.maximum === 100, `missing pagination bounds on ${id}`)
  if (id.endsWith('Deployments')) {
    for (const key of ['stage', 'status', 'server_id']) invariant(key in query, `missing ${key} on ${id}`)
  }
}
for (const [id, key] of [['updateServer', 'auth_type'], ['legacyTriggerDeploy', 'stage']]) {
  const input = findOperationById(id).requestBody.content['application/json'].schema
  invariant(input.properties[key].nullable === true, `${id} must allow null for ${key}`)
}
for (const [id, codes] of [['createProject', [504]], ['legacyTriggerDeploy', [409, 422]], ['triggerProjectDeploy', [422]]]) {
  for (const code of codes) invariant(code in findOperationById(id).responses, `missing ${code} on ${id}`)
}
for (const [name, body] of [['create', createBinding], ['update', updateBinding]]) {
  assertNullableResponseRef(body.properties.recipe_options, `${name} recipe_options`, 'ServerBindingRecipeOptions', 'object')
  invariant(!body.properties.recipe_options_compatibility, 'compatibility diagnostics must not be writable')
}
equal(responseBinding.properties.recipe_options_compatibility, { $ref: '#/components/schemas/RecipeOptionsCompatibility' }, 'binding must expose compatibility diagnostics')
const compatibility = schema(spec, 'RecipeOptionsCompatibility')
const conflictOptions = schema(spec, 'ManagedEnvRevisionConflict').properties
assertNullableResponseRef(conflictOptions.recipe_options, 'conflict recipe_options', 'ServerBindingRecipeOptions', 'object')
equal(conflictOptions.recipe_options_compatibility, { $ref: '#/components/schemas/RecipeOptionsCompatibility' }, 'conflict must expose the same compatibility diagnostics')
assertClosedObject(compatibility, 'RecipeOptionsCompatibility')
equal(compatibility.required, ['status', 'issues', 'issues_truncated'], 'compatibility diagnostics must be complete')
invariant(compatibility.readOnly === true && compatibility.properties.issues.maxItems === 100, 'compatibility diagnostics must be read-only and bounded')
assertClosedObject(compatibility.properties.issues.items, 'compatibility issue')
equal(propertyNames(compatibility.properties.issues.items), ['code', 'field'], 'diagnostics must omit raw values')
for (const field of ['shared_dirs', 'shared_files', 'writable_dirs', 'upload_paths']) {
  equal(options.properties[field].items, { $ref: '#/components/schemas/RecipeRelativePath' }, `${field} must use the common path policy`)
  invariant(options.properties[field].type === 'array' && options.properties[field].maxItems === 100 && !options.properties[field].nullable, `${field} must remain bounded and non-nullable`)
}
for (const field of ['build_cmd', 'test_cmd', 'migrate_cmd', 'before_activate_cmd', 'after_activate_cmd', 'health_check_cmd']) {
  equal(options.properties[field], { $ref: '#/components/schemas/RecipeScript' }, `${field} must use the whole-script contract`)
}
const relativePath = schema(spec, 'RecipeRelativePath')
invariant(relativePath.minLength === 1 && relativePath.maxLength === 500, 'relative path bounds drifted')
const pathPattern = new RegExp(relativePath.pattern)
for (const value of ['.env', 'storage', 'public/uploads', 'bin/my-app']) invariant(pathPattern.test(value), 'safe literal path rejected')
for (const value of ['', '/', '../data', 'data/../x', 'data/./x', '-rf', 'a//b', 'a/', 'C:/data', 'a\\b', 'a b', '{{release_path}}', 'a;id']) invariant(!pathPattern.test(value), 'unsafe relative path admitted')
const script = schema(spec, 'RecipeScript')
invariant(script.type === 'string' && script.nullable === true && script.maxLength === 16384, 'script bounds/type drifted')
invariant(new RegExp(script.pattern).test('printf ok\nexit 1') && !new RegExp(script.pattern).test('echo\0bad'), 'whole multiline script / NUL policy drifted')
for (const field of ['before_symlink_cmd', 'stop_cmd', 'after_symlink_cmd', 'start_cmd', 'restart_cmd']) invariant(options.properties[field].deprecated === true, 'legacy aliases must remain explicitly deprecated')
for (const field of ['compose_file', 'backup_policy', 'backup_type', 'backup_retention_days', 'backup_database', 'backup_credentials_file', 'migration_policy', 'migration_down_command', 'critical_changed_files']) invariant(options.properties[field], 'known recipe-specific option removed')
const lifecycle = schema(spec, 'DeploymentExecutionPlan').properties.lifecycle.properties
invariant(options.properties.composer_allow_phar.type === 'boolean' && !options.properties.composer_allow_phar.nullable, 'Composer permission must be a strict non-null boolean')
invariant(!options.required?.includes('composer_allow_phar') && !Object.hasOwn(options.properties.composer_allow_phar, 'default'), 'Composer permission remains optional with recipe-specific defaults')
invariant(context.properties.project_id.pattern === '^[0-9A-HJKMNP-TV-Z]{26}$', 'binding context must use project PublicId')
invariant(context.properties.binding_id.type === 'integer' && context.properties.binding_id.minimum === 1, 'binding context requires positive binding identity')
invariant(lifecycle.composer_allow_phar.type === 'boolean', 'resolved Composer policy must remain boolean')
equal(lifecycle.composer_source.enum, ['system', 'phar', 'skipped'], 'measured Composer source must remain bounded')
invariant(lifecycle.composer_version.maxLength === 64, 'Composer version must remain bounded')
equal(lifecycle.composer_phar_relative_path.enum, ['.dep/composer.phar'], 'managed Composer path must remain fixed')
const bindingComposer = schema(spec, 'BindingComposerAdvisory')
assertClosedObject(bindingComposer, 'BindingComposerAdvisory')
equal(bindingComposer.required, ['phar_status', 'phar_relative_path', 'checked_at'], 'PHAR advisory provenance must be complete')
equal(bindingComposer.properties.phar_status.enum, ['unknown', 'present', 'missing', 'unavailable'], 'PHAR advisory states must remain distinct')
equal(bindingComposer.properties.phar_relative_path.enum, ['.dep/composer.phar'], 'PHAR advisory cannot accept arbitrary paths')
invariant(bindingComposer.properties.checked_at.nullable === true, 'unprobed PHAR advisory must not invent a timestamp')
equal(check.properties.binding_composer, { $ref: '#/components/schemas/BindingComposerAdvisory' }, 'binding advisory must use the canonical closed schema')
for (const field of ['path', 'deploy_path', 'command', 'stdout', 'stderr', 'host', 'user', 'credentials']) invariant(!bindingComposer.properties[field], 'PHAR advisory must not expose sensitive or arbitrary input')
const composerErrors = schema(spec, 'ComposerRuntimeErrorCode')
for (const code of ['php_unavailable', 'php_unusable', 'composer_unavailable', 'composer_phar_invalid', 'composer_checksum_invalid', 'composer_installer_failed', 'composer_install_failed']) invariant(composerErrors.enum.includes(code), 'Composer resolution/bootstrap/install failures must remain distinguishable')
equal(lifecycle.composer_error_code, { $ref: '#/components/schemas/ComposerRuntimeErrorCode' }, 'Composer failures must use the canonical bounded enum')
for (const field of ['has_before_activate_cmd', 'has_after_activate_cmd', 'has_health_check_cmd', 'shared_dirs_count', 'shared_files_count', 'writable_dirs_count']) invariant(lifecycle[field], 'v3 safe lifecycle field missing')
for (const field of ['build_cmd', 'test_cmd', 'migrate_cmd', 'before_activate_cmd', 'after_activate_cmd', 'health_check_cmd']) invariant(!lifecycle[field], 'script leaked into public lifecycle')
const responseDeployment = schema(spec, 'DeploymentSummary')
assertNullableResponseRef(responseDeployment.properties.project, 'deployment project', 'DeploymentProjectSummary', 'object')
assertNullableResponseRef(responseDeployment.properties.server, 'deployment server', 'ServerSummary', 'object')

// #29 output-only contract. Expectations come from the frozen Task 1 literals,
// independently of the schema: an enum/type/bound/required drift breaks callers
// accepting old, null, or actionable deployment responses.
const diagnosisCodes = [
  'missing_rsync',
  'disk_full',
  'ssh_authentication',
  'repository_access',
  'deployment_locked',
  null,
]
const diagnosisBounds = { error_code: 64, error_summary: 500, error_hint: 1000 }
const recentDeployment = schema(spec, 'ServerDetailDeployment')
for (const [name, value] of [
  ['DeploymentSummary', responseDeployment],
  ['ServerDetailDeployment', recentDeployment],
]) {
  for (const [field, bound] of Object.entries(diagnosisBounds)) {
    const property = value.properties?.[field]
    invariant(property?.type === 'string' && property.nullable === true, `${name}.${field} must accept strings and null`)
    invariant(property.readOnly === true, `${name}.${field} must remain output-only`)
    invariant(property.maxLength === bound, `${name}.${field} bound drifted`)
    invariant(!value.required?.includes(field), `${name}.${field} must remain optional for old responses`)
  }
  equal(value.properties.error_code.enum, diagnosisCodes, `${name}.error_code must allow exactly five codes and actual null`)
  equal(value.properties.error_message, { type: 'string', nullable: true }, `${name} raw error_message contract must remain unchanged`)
  invariant(!value.properties.log, `${name} must remain log-free`)
}
for (const field of Object.keys(diagnosisBounds)) {
  equal(recentDeployment.properties[field], responseDeployment.properties[field], `recent ${field} contract must match summary`)
}
invariant(!recentDeployment.properties.meta, 'server recent must not expose raw metadata')
const deploymentMeta = responseDeployment.properties.meta
invariant(deploymentMeta.type === 'object' && deploymentMeta.nullable === true, 'existing deployment meta must accept actual null')
invariant(deploymentMeta.additionalProperties === true, 'existing unrelated deployment metadata remains compatible')
equal(deploymentMeta.properties.execution_plan, { $ref: '#/components/schemas/DeploymentExecutionPlan' }, 'execution plan metadata ref must remain unchanged')
const responseDetail = schema(spec, 'DeploymentDetail')
equal(responseDetail.allOf?.[0], { $ref: '#/components/schemas/DeploymentSummary' }, 'detail must inherit the summary diagnosis contract')
const detailExtension = responseDetail.allOf?.[1]
equal(propertyNames(detailExtension), ['log'], 'detail extension must retain only the raw log without diagnosis overrides')
invariant(detailExtension.properties.log.type === 'string' && detailExtension.properties.log.nullable === true, 'raw detail log contract must remain nullable string')
invariant(!detailExtension.properties.log.maxLength, 'raw persisted log must not be truncated by the diagnosis bound')
for (const operationId of ['getProjectDeployment', 'getGlobalDeployment']) {
  const detailOperation = findOperationById(operationId)
  equal(detailOperation?.responses?.['200']?.content?.['application/json']?.schema,
    { $ref: '#/components/schemas/DeploymentDetail' }, `${operationId} must expose the inherited detail diagnosis`)
}
const serverDetail = schema(spec, 'ServerDetail')
equal(serverDetail.allOf?.[1]?.properties?.recent_deployments?.items,
  { $ref: '#/components/schemas/ServerDetailDeployment' }, 'server recent must use its separate diagnosis projection')
equal(findOperationById('getServer')?.responses?.['200']?.content?.['application/json']?.schema,
  { $ref: '#/components/schemas/ServerDetail' }, 'getServer must expose the recent deployment projection')

const responseBackup = schema(spec, 'PreDeployBackupExecutionSummary')
assertNullableResponseRef(responseBackup.properties.type, 'backup type', 'PreDeployBackupType', 'string')
invariant(responseBackup.required.includes('credentials_file_configured'), 'safe backup configuration flag must remain required')
invariant(responseBackup.properties.credentials_file_configured.type === 'boolean', 'safe backup configuration flag must remain boolean')
for (const field of ['provider', 'external_id', 'started_at']) {
  const value = responseDeployment.properties[field]
  invariant(value.type === 'string' && value.nullable === true, `queued deployment ${field} must accept null without changing its non-null type`)
}
invariant(responseDeployment.properties.started_at.format === 'date-time', 'started_at must preserve date-time validation')
assertNullableResponseEnum(schema(spec, 'DockerComposeMigrationTiming'), 'migration timing', ['before_up', 'after_up'])
assertNullableResponseEnum(responseDeployment.properties.initiator_type, 'initiator type', ['manual_ui', 'pat', 'webhook', 'schedule', 'retry', 'rollback', 'restore'])
assertNullableResponseEnum(schema(spec, 'WorkspaceAuditEvent').properties.resource_type, 'audit resource type', ['workspace', 'membership', 'invitation', 'project', 'server', 'binding', 'deployment'])
const releaseDisabledReason = spec.paths['/projects/{project}/releases'].get.responses['200'].content['application/json'].schema.properties.data.items.properties.disabled_reason
assertNullableResponseEnum(releaseDisabledReason, 'release disabled reason', ['deployment_not_successful', 'deploy_path_invalid', 'inventory_unavailable', 'inventory_timeout', 'inventory_invalid', 'current_release_unknown', 'current_release_unrecorded', 'release_missing', 'already_current', 'rollback_unsupported', 'release_compatibility_unknown', 'release_environment_mismatch', 'release_configuration_mismatch'])

// #13 typed preview: literal expectations are independent of schema builders.
const commandPreview = spec.paths?.['/projects/{project}/servers/{binding_id}/commands/validate']?.post
invariant(commandPreview?.operationId === 'validateProjectServerCommands', 'binding command preview operation is required')
equal(commandPreview['x-required-roles'], ['admin', 'devops'], 'preview requires the existing resource-edit role')
invariant(commandPreview['x-required-ability'] === 'admin', 'preview requires admin PAT ability intersected with role')
equal(commandPreview.security, [{ bearerAuth: [] }], 'preview uses bearer authentication')
invariant(commandPreview.requestBody?.required === false, 'current-binding preview body must be optional')
equal(commandPreview.requestBody.content['application/json'].schema, { $ref: '#/components/schemas/ValidateProjectServerCommandsRequest' }, 'preview must use its closed draft')
equal(commandPreview.responses['200'].content['application/json'].schema, { $ref: '#/components/schemas/CommandValidationReport' }, 'preview response must be the safe report')
for (const status of ['401', '403', '404', '422', '429']) invariant(commandPreview.responses[status], `preview response ${status} is required`)
equal(commandPreview.responses['404'].content['application/json'].schema, { $ref: '#/components/schemas/WorkspaceError' }, 'preview safe404 envelope must not disclose binding ownership')
const previewBindingId = commandPreview.parameters.find(p => p.name === 'binding_id')
invariant(previewBindingId?.in === 'path' && previewBindingId.required && previewBindingId.schema.type === 'integer' && previewBindingId.schema.minimum === 1, 'preview must address an existing positive pivot identity')
for (const text of ['before SSH or source probes', '10 requests per minute', 'wildcard PAT never bypasses', 'never executes submitted scripts']) invariant(commandPreview.description.includes(text), `preview boundary missing: ${text}`)

const commandDraft = schema(spec, 'ValidateProjectServerCommandsRequest')
assertClosedObject(commandDraft, 'ValidateProjectServerCommandsRequest')
equal(propertyNames(commandDraft), ['build_server_id', 'deploy_path', 'php_path', 'recipe', 'recipe_options', 'source_ref'], 'preview may accept only current-binding draft fields')
invariant(!commandDraft.required && !commandDraft.minProperties, 'empty current-binding draft must be accepted')
equal(commandDraft.properties.recipe, { $ref: '#/components/schemas/ServerBindingRecipe' }, 'preview recipe must reuse the existing recipe enum')
assertNullableResponseRef(commandDraft.properties.recipe_options, 'draft options', 'ServerBindingRecipeOptions', 'object')
for (const text of ['Omission of any field uses its current configured value', 'whole', 'never a merge', 'null resets release', 'Compose', 'recipe and deploy_path cannot be null']) invariant(commandDraft.description.includes(text), `draft replacement/reset semantics missing: ${text}`)
for (const [field, maxLength, nullable] of [['deploy_path', 500, false], ['php_path', 255, true], ['source_ref', 255, true], ['build_server_id', 26, true]]) {
  const prop = commandDraft.properties[field]
  invariant(prop.type === 'string' && prop.maxLength === maxLength && Boolean(prop.nullable) === nullable, `draft ${field} must retain bounded reset semantics`)
  invariant(prop.description.includes('Omission'), `draft ${field} must explain omission`)
}
invariant(commandDraft.properties.build_server_id.pattern === ULID_PATTERN, 'draft build server must be a public ULID')

const commandFields = ['build_cmd', 'test_cmd', 'before_activate_cmd', 'after_activate_cmd', 'health_check_cmd', 'migrate_cmd', 'before_symlink_cmd', 'stop_cmd', 'after_symlink_cmd', 'start_cmd', 'restart_cmd', 'validation_commands', 'test_commands', 'smoke_commands', 'migration_command', 'migration_down_command', null]
const commandCodes = ['binary_present', 'binary_missing', 'binary_unverified', 'version_compatible', 'version_mismatch', 'version_unknown', 'sudo_policy_allowed', 'sudo_policy_denied', 'sudo_permission_unverified', 'sudo_authentication_unverified', 'dangerous_command', 'risky_command', 'unsupported_command', 'context_unknown', 'check_limit_exceeded', 'input_stale', 'probe_unavailable', 'source_unavailable']
const commandRoles = ['target', 'build', 'container', 'unknown']
const commandKinds = ['binary', 'version', 'sudo', 'safety', 'context']
const commandPhases = ['build', 'test', 'before_activate', 'migrate', 'after_activate', 'health_check', 'validation', 'smoke', 'migration_down', 'unknown']
equal(schema(spec, 'CommandValidationField').enum, commandFields, 'command fields must be the closed existing field catalog plus actual null')
invariant(schema(spec, 'CommandValidationField').nullable === true, 'report-level field must accept actual null')
equal(schema(spec, 'CommandValidationCode').enum, commandCodes, 'command code catalog must remain closed; no source_unknown')
const commandVersion = schema(spec, 'CommandValidationVersion')
invariant(commandVersion.type === 'string' && commandVersion.nullable === true && commandVersion.minLength === 1 && commandVersion.maxLength === 64 && commandVersion.pattern, 'version must be a bounded validated token or actual null')
const commandCheck = schema(spec, 'CommandValidationCheck')
assertClosedObject(commandCheck, 'CommandValidationCheck')
const checkFields = ['authentication', 'code', 'field', 'hint', 'index', 'kind', 'observed_version', 'phase', 'required_version', 'role', 'status', 'summary']
equal(propertyNames(commandCheck), checkFields, 'check may expose only the frozen safe field set')
equal([...commandCheck.required].sort(), checkFields, 'nullable check values must be explicit rather than silently omitted')
equal(commandCheck.properties.field, { $ref: '#/components/schemas/CommandValidationField' }, 'check field must use canonical enum')
equal(commandCheck.properties.code, { $ref: '#/components/schemas/CommandValidationCode' }, 'check code must use canonical enum')
equal(commandCheck.properties.phase.enum, commandPhases, 'check phase must remain closed')
equal(commandCheck.properties.role.enum, commandRoles, 'check role must retain unknown/container and separate build/target')
equal(commandCheck.properties.kind.enum, commandKinds, 'check kind must remain closed')
equal(commandCheck.properties.status.enum, ['pass', 'warn', 'error'], 'check status must remain closed')
equal(commandCheck.properties.authentication.enum, ['not_required', 'required', 'unverified', null], 'policy/auth state must be explicit and separate')
equal(commandCheck.oneOf, [
  { properties: { kind: { enum: ['sudo'] }, authentication: { enum: ['not_required', 'required', 'unverified'] } } },
  { properties: { kind: { enum: ['binary', 'version', 'safety', 'context'] }, authentication: { type: 'string', nullable: true, not: { type: 'string' } } } },
], 'sudo requires a nonnull auth state; other checks require null')
for (const field of ['observed_version', 'required_version']) equal(commandCheck.properties[field], { $ref: '#/components/schemas/CommandValidationVersion' }, `check ${field} must use the safe version token`)
invariant(commandCheck.properties.summary.minLength === 1 && commandCheck.properties.summary.maxLength === 500, 'static summary must be nonempty and bounded500')
invariant(commandCheck.properties.hint.nullable && commandCheck.properties.hint.maxLength === 1000, 'static hint must be nullable and bounded1000')
equal(commandCheck.properties.index, { type: 'integer', nullable: true, minimum: 0, maximum: 49 }, 'Compose list index must be nullable and bounded0..49')
const commandReport = schema(spec, 'CommandValidationReport')
assertClosedObject(commandReport, 'CommandValidationReport')
const reportFields = ['checked_at', 'checks', 'input_signature', 'source_revision', 'status', 'version']
equal(propertyNames(commandReport), reportFields, 'report must expose only safe freshness/result fields')
equal([...commandReport.required].sort(), reportFields, 'report must require version and current input identity')
invariant(commandReport.readOnly === true, 'report must be output-only')
equal(commandReport.properties.version, { type: 'integer', enum: [1] }, 'report version must be exactly1')
equal(commandReport.properties.status.enum, ['ready', 'warning', 'blocked'], 'aggregate status must remain closed')
invariant(commandReport.properties.checked_at.format === 'date-time', 'report must include checked timestamp')
for (const [field, length] of [['input_signature', 64], ['source_revision', 40]]) {
  const prop = commandReport.properties[field]
  invariant(prop.type === 'string' && prop.minLength === length && prop.maxLength === length && prop.pattern === `^[0-9a-f]{${length}}$`, `report ${field} must be exact lowerhex${length}`)
}
invariant(commandReport.properties.source_revision.nullable === true && !commandReport.properties.input_signature.nullable, 'only unresolved source revision may be null')
invariant(commandReport.properties.checks.type === 'array' && commandReport.properties.checks.maxItems === 100, 'report checks must be bounded100')
equal(commandReport.properties.checks.items, { $ref: '#/components/schemas/CommandValidationCheck' }, 'report must use the canonical check')
assertNullableResponseRef(deploymentMeta.properties.command_validation, 'runtime command validation', 'CommandValidationReport', 'object')
invariant(deploymentMeta.properties.command_validation.readOnly && !deploymentMeta.required?.includes('command_validation'), 'runtime report must remain optional and output-only')
invariant(!responseDeployment.properties.command_validation && !detailExtension.properties.command_validation, 'runtime report must use the existing meta shape')
const cachedWarnings = responseBinding.properties.lifecycle_command_warnings
invariant(cachedWarnings?.type === 'array' && cachedWarnings.description.includes('not a fresh command-validation report'), 'cached warning must be documented as limited advice')
equal(propertyNames(cachedWarnings.items), ['binary', 'capability', 'phase'], 'cached advisory wire shape must stay compatible')

// Literal fixture inputs and expected booleans do not come from the schema.
// A validator can import these cases after setting argv[2] to the current bundle.
export const commandValidationFixtures = []
const cvFixture = (schema, label, value, expected) => commandValidationFixtures.push({ schema, label, value, expected })
const draftFixture = (label, value, expected) => cvFixture('ValidateProjectServerCommandsRequest', label, value, expected)
for (const value of [{}, { recipe_options: null }, { recipe_options: {} }, { php_path: null, build_server_id: null, source_ref: null }, { recipe: 'go', source_ref: 'refs/heads/main', deploy_path: '/srv/app' }, { recipe_options: { build_cmd: null, stop_cmd: null, composer_allow_phar: false, frontend_pregenerated: false } }, { recipe_options: { build_cmd: 'printf ok\ntrue', validation_commands: ['printf ok'] }, php_path: '/usr/bin/php', build_server_id: '01J00000000000000000000000' }]) draftFixture('accepted omission/reset/replacement/false flag draft', value, true)
for (const value of [null, [], false, { recipe: null }, { deploy_path: null }, { deploy_path: '' }, { recipe_options: [] }, { recipe_options: { build_cmd: false } }, { recipe_options: { stop_cmd: false } }, { recipe_options: { composer_allow_phar: null } }, { recipe_options: { build_cmd: 'bad\u0000' } }, { recipe_options: { old_option: true } }, { recipe: 'exec' }, { source_ref: 'bad ref' }, { source_ref: '' }, { build_server_id: 1 }, { build_server_id: 'foreign' }]) draftFixture('reject invalid draft type/field/null/command', value, false)
for (const field of ['command', 'commands', 'argv', 'server_id', 'workspace_id', 'permission', 'token', 'input_signature', 'command_validation']) draftFixture('reject arbitrary exec/authority selector '+field, { [field]: 'arbitrary' }, false)
for (const [field, limit] of [['php_path', 255], ['deploy_path', 500], ['source_ref', 255]]) {
  draftFixture('accept exact bound '+field, { [field]: 'x'.repeat(limit) }, true)
  draftFixture('reject exceeded bound '+field, { [field]: 'x'.repeat(limit + 1) }, false)
}
const literalCheck = { field: 'build_cmd', index: null, phase: 'build', role: 'build', kind: 'binary', status: 'pass', code: 'binary_present', summary: '\u041f\u0440\u043e\u0432\u0435\u0440\u043a\u0430', hint: null, observed_version: null, required_version: null, authentication: null }
const checkFixture = (label, value, expected) => cvFixture('CommandValidationCheck', label, value, expected)
checkFixture('complete binary check with explicit null values', literalCheck, true)
for (const role of ['target', 'build', 'container', 'unknown']) checkFixture('actual role '+role, { ...literalCheck, role }, true)
for (const phase of ['build', 'test', 'before_activate', 'migrate', 'after_activate', 'health_check', 'validation', 'smoke', 'migration_down', 'unknown']) checkFixture('closed phase '+phase, { ...literalCheck, phase }, true)
for (const field of ['build_cmd', 'test_cmd', 'before_activate_cmd', 'after_activate_cmd', 'health_check_cmd', 'migrate_cmd', 'before_symlink_cmd', 'stop_cmd', 'after_symlink_cmd', 'start_cmd', 'restart_cmd', 'migration_command', 'migration_down_command', null]) checkFixture('existing scalar/report field', { ...literalCheck, field }, true)
for (const field of ['validation_commands', 'test_commands', 'smoke_commands']) {
  for (const index of [0, 49]) checkFixture('Compose field/list position', { ...literalCheck, field, index }, true)
  for (const index of [null, -1, 50, 1.5, '0']) checkFixture('reject invalid Compose position', { ...literalCheck, field, index }, false)
}
for (const authentication of ['not_required', 'required', 'unverified']) checkFixture('sudo policy authentication '+authentication, { ...literalCheck, kind: 'sudo', code: 'sudo_policy_allowed', authentication }, true)
checkFixture('sudo must not omit authentication', { ...literalCheck, kind: 'sudo', authentication: null }, false)
checkFixture('non-sudo must not claim authentication', { ...literalCheck, authentication: 'not_required' }, false)
for (const [field, value] of [['field', 'command'], ['role', 'runner'], ['phase', 'exec'], ['kind', 'permission'], ['status', 'ready'], ['code', 'source_unknown'], ['authentication', 'passwordless'], ['index', 0]]) checkFixture('reject closed wire drift '+field, { ...literalCheck, [field]: value }, false)
for (const field of ['field', 'index', 'phase', 'role', 'kind', 'status', 'code', 'summary', 'hint', 'observed_version', 'required_version', 'authentication']) { const value = { ...literalCheck }; delete value[field]; checkFixture('reject missing '+field, value, false) }
for (const field of ['command', 'binary', 'argv', 'stdout', 'policy', 'url', 'credentials']) checkFixture('reject reflected field '+field, { ...literalCheck, [field]: 'private' }, false)
for (const [field, limit] of [['summary', 500], ['hint', 1000]]) {
  for (const char of ['x', '\u044f', '\u{1f642}']) {
    checkFixture('accept Unicode text bound '+field, { ...literalCheck, [field]: char.repeat(limit) }, true)
    checkFixture('reject exceeded Unicode text bound '+field, { ...literalCheck, [field]: char.repeat(limit + 1) }, false)
  }
}
for (const field of ['observed_version', 'required_version']) {
  for (const value of [null, '1.26.5', '1.27rc1', '1.26beta2', '8.5.0', '22.0.0-rc.1', '1.2+'+'a'.repeat(60)]) checkFixture('accepted normalized nullable version', { ...literalCheck, [field]: value }, true)
  for (const value of ['', 'go1.26.5', 'devel', '1.2\nsecret', 'https://example.test', '1.2+'+'a'.repeat(61), false, {}]) checkFixture('reject raw/overbound version', { ...literalCheck, [field]: value }, false)
}
const literalReport = { version: 1, status: 'ready', checked_at: '2026-10-07T12:00:00Z', input_signature: 'a'.repeat(64), source_revision: null, checks: [literalCheck] }
const reportFixture = (label, value, expected) => cvFixture('CommandValidationReport', label, value, expected)
reportFixture('ready complete report', literalReport, true)
reportFixture('exact resolved source report', { ...literalReport, source_revision: 'b'.repeat(40) }, true)
reportFixture('empty ready report', { ...literalReport, checks: [] }, true)
reportFixture('maximum100 checks', { ...literalReport, checks: Array.from({ length: 100 }, () => ({ ...literalCheck })) }, true)
reportFixture('reject101 checks', { ...literalReport, checks: Array.from({ length: 101 }, () => ({ ...literalCheck })) }, false)
for (const [status, checks, expected] of [['warning', [{ ...literalCheck, status: 'warn', code: 'binary_unverified' }], true], ['blocked', [{ ...literalCheck, status: 'error', code: 'dangerous_command', kind: 'safety' }], true], ['ready', [{ ...literalCheck, status: 'warn' }], false], ['warning', [literalCheck], false], ['warning', [{ ...literalCheck, status: 'error' }], false], ['blocked', [literalCheck], false], ['blocked', [], false]]) reportFixture('aggregate status versus check severity', { ...literalReport, status, checks }, expected)
for (const field of ['version', 'status', 'checked_at', 'input_signature', 'source_revision', 'checks']) { const value = { ...literalReport }; delete value[field]; reportFixture('reject missing report '+field, value, false) }
for (const [field, value] of [['version', 2], ['version', '1'], ['status', 'unknown'], ['checked_at', 'yesterday'], ['input_signature', null], ['input_signature', 'A'.repeat(64)], ['input_signature', 'a'.repeat(63)], ['input_signature', 'a'.repeat(65)], ['source_revision', 'b'.repeat(39)], ['source_revision', 'B'.repeat(40)], ['checks', null]]) reportFixture('reject malformed report '+field, { ...literalReport, [field]: value }, false)
for (const field of ['command', 'permission', 'token', 'stdout', 'credentials']) reportFixture('reject report leak '+field, { ...literalReport, [field]: 'private' }, false)
for (const schemaName of ['DeploymentSummary', 'DeploymentDetail']) {
  for (const value of [{}, { meta: null }, { meta: {} }, { meta: { command_validation: null } }, { meta: { command_validation: literalReport } }]) cvFixture(schemaName, 'old/null/safe runtime report', value, true)
  for (const value of [{}, false, [], { ...literalReport, command: 'private' }, { ...literalReport, input_signature: 'short' }]) cvFixture(schemaName, 'reject invalid runtime namespace', { meta: { command_validation: value } }, false)
}


// #145: independent public contract expectations, not filesystem/runtime QA.
const retentionBase = '/projects/{project}/servers/{binding_id}/compose-retention'
for (const [suffix, method, id, ability, output] of [
  ['', 'get', 'getProjectServerComposeRetention', 'read', 'ComposeRetentionPreview'],
  ['/prepare', 'post', 'prepareProjectServerComposeRetention', 'admin', 'ComposeRetentionOperation'],
  ['/adopt-legacy', 'post', 'adoptProjectServerComposeRetentionLegacy', 'admin', 'ComposeRetentionOperation'],
  ['/apply', 'post', 'applyProjectServerComposeRetention', 'deploy', 'ComposeRetentionOperation'],
  ['/pins/{deployment}', 'put', 'pinProjectServerComposeRetention', 'admin', 'ComposeRetentionPin'],
  ['/operations/{operation}', 'get', 'getProjectServerComposeRetentionOperation', 'read', 'ComposeRetentionOperation'],
]) {
  const op = spec.paths?.[retentionBase + suffix]?.[method]
  invariant(op?.operationId === id, 'missing Compose retention operation ' + id)
  equal(op['x-required-ability'], ability, id + ' ability')
  equal(op['x-required-roles'], ability === 'read' ? ['admin', 'devops', 'viewer'] : ['admin', 'devops'], id + ' role intersection')
  for (const code of ['401', '403', '404', '409', '422', '429']) invariant(op.responses[code], id + ' missing response ' + code)
  const success = method === 'post' ? '202' : '200'
  equal(op.responses[success].content['application/json'].schema, { $ref: '#/components/schemas/' + output }, id + ' response schema')
  const binding = op.parameters.find(p => p.name === 'binding_id')
  invariant(binding?.schema?.type === 'integer' && binding.schema.minimum === 1, id + ' uses integer pivot')
  for (const name of ['deployment', 'operation']) {
    const param = op.parameters.find(p => p.name === name)
    if (param) invariant(param.schema.type === 'string' && param.schema.pattern === '^[0-9A-HJKMNP-TV-Z]{26}$', id + ' public id format')
  }
}
for (const name of ['ComposeRetentionRejection', 'ComposeRetentionEmptyRequest', 'ComposeRetentionApplyRequest', 'ComposeRetentionLegacyAdoptionRequest', 'ComposeRetentionMeasure', 'ComposeRetentionAggregates', 'ComposeRetentionRevisions', 'ComposeRetentionCandidate', 'ComposeRetentionPreview', 'ComposeRetentionResult', 'ComposeRetentionOperation', 'ComposeRetentionPin', 'ComposeRetentionDeploymentProjection']) {
  assertClosedObject(schema(spec, name), name)
}
equal(propertyNames(schema(spec, 'ComposeRetentionApplyRequest')), ['idempotency_key', 'preview_token'], 'apply accepts only opaque reviewed intent')
equal(schema(spec, 'ComposeRetentionApplyRequest').required, ['preview_token', 'idempotency_key'], 'apply needs token and dedupe key')
equal(propertyNames(schema(spec, 'ComposeRetentionEmptyRequest')), [], 'prepare/pin reject all client fields')
equal(propertyNames(schema(spec, 'ComposeRetentionLegacyAdoptionRequest')), ['confirm_ownership', 'idempotency_key', 'preview_token'], 'legacy adoption accepts only confirmed opaque reviewed intent')
equal(schema(spec, 'ComposeRetentionLegacyAdoptionRequest').required, ['preview_token', 'idempotency_key', 'confirm_ownership'], 'legacy adoption needs separate explicit confirmation')
equal(schema(spec, 'ComposeRetentionLegacyAdoptionRequest').properties.confirm_ownership.enum, [true], 'legacy ownership confirmation cannot be inferred')
equal(spec.paths[retentionBase + '/adopt-legacy'].post.requestBody.content['application/json'].schema, { $ref: '#/components/schemas/ComposeRetentionLegacyAdoptionRequest' }, 'adoption request stays closed')
equal(schema(spec, 'ComposeRetentionAdoptionResult').allOf[0], { $ref: '#/components/schemas/ComposeRetentionResult' }, 'adoption keeps the safe result projection')
equal(schema(spec, 'ComposeRetentionReason').enum, ['within_limit', 'retention_eligible', 'active_runtime', 'current_reference', 'inflight', 'executor_unverified', 'recovery_pin', 'ownership_unknown', 'foreign_scope', 'path_unsafe', 'persistent_reference', 'daemon_unverified', 'inventory_incomplete', 'capability_unavailable', 'preview_stale', 'delete_failed', 'quarantine_pending', 'inventory_limit_exceeded', 'retention_not_ready', 'no_target', 'executor_busy', 'authority_denied', 'permit_invalid', 'scope_changed'], 'closed retention reasons')
invariant(schema(spec, 'ComposeRetentionMeasure').properties.allocated_bytes.nullable === true, 'unknown allocated bytes remain null')
equal(schema(spec, 'ComposeRetentionPreview').properties.rollback_supported.enum, [false], 'retention is not Compose rollback')
const retentionProjection = responseDeployment.properties.meta.properties.compose_retention
assertNullableResponseRef(retentionProjection, 'deployment retention', 'ComposeRetentionDeploymentProjection', 'object')
invariant(!responseDeployment.properties.meta.required?.includes('compose_retention'), 'old deployment metadata stays compatible')

// Export literal payloads for an independent JSON Schema validator, like the
// existing commandValidationFixtures. Expected values never use production policy.
export const composeRetentionFixtures = []
const rf = (schema, label, value, expected) => composeRetentionFixtures.push({ schema, label, value, expected })
const rid = '01J00000000000000000000000'
const token = 'a'.repeat(48)
const stamp = '2026-10-19T08:00:00Z'
const measure = { count: 0, logical_bytes: 0, allocated_bytes: 0 }
const aggregates = { eligible: measure, retained: measure, protected: measure, skipped: measure, deleted: measure, failed: measure, pending: measure }
const revisions = { policy: '1', config: 'config-1', pin: '1', scope: 'generation-1', budget: '1' }
const candidate = { deployment_id: rid, basename: '131', status: 'success', age_seconds: 100, decision: 'protected', reasons: ['recovery_pin'], logical_bytes: 10, allocated_bytes: 4096 }
const preview = { version: 1, status: 'available', checked_at: stamp, keep_releases: 5, complete: true, can_apply: true, reason: null, preview_token: token, revisions, recovery_status: 'not_supported', rollback_supported: false, aggregates, protected_overflow: 0, candidates: [candidate], next_cursor: null }
const unknown = { count: null, logical_bytes: null, allocated_bytes: null }
const incomplete = { ...preview, status: 'unavailable', complete: false, can_apply: false, reason: 'inventory_limit_exceeded', preview_token: null, candidates: [], aggregates: { eligible: unknown, retained: unknown, protected: unknown, skipped: unknown, deleted: measure, failed: measure, pending: measure } }
const result = { version: 1, checked_at: stamp, complete: true, aggregates, protected_overflow: 0, recovery_status: 'not_supported', rollback_supported: false, outcomes: [candidate] }
const operationPayload = { id: rid, kind: 'apply', state: 'completed', created_at: stamp, finished_at: stamp, reason: null, result }
const pin = { id: rid, deployment_id: rid, basename: '131', active: true, reason: 'recovery_pin', revision: '1', created_at: stamp }
rf('ComposeRetentionEmptyRequest', 'empty prepare/pin object', {}, true)
for (const value of [null, [], { path: '/srv/foreign' }, { budget: 10001 }, { max_attempts: 10001 }, { workspace_id: 1 }, { reason: 'free text' }]) rf('ComposeRetentionEmptyRequest', 'reject arbitrary prepare/pin input', value, false)
rf('ComposeRetentionApplyRequest', 'opaque apply intent', { preview_token: token, idempotency_key: token }, true)
for (const value of [{}, { preview_token: token }, { idempotency_key: token }, { preview_token: '../escape', idempotency_key: token }, { preview_token: token, idempotency_key: '' }]) rf('ComposeRetentionApplyRequest', 'missing or malformed intent', value, false)
for (const field of ['path', 'keep_releases', 'candidates', 'status', 'budget', 'max_attempts', 'actor_user_id', 'request_kind', 'command']) rf('ComposeRetentionApplyRequest', 'reject client authority ' + field, { preview_token: token, idempotency_key: token, [field]: 'arbitrary' }, false)
const adoptionIntent = { preview_token: token, idempotency_key: token, confirm_ownership: true }
rf('ComposeRetentionLegacyAdoptionRequest', 'explicit ownership confirmation', adoptionIntent, true)
for (const confirm_ownership of [false, null, 0, 1, 'true']) rf('ComposeRetentionLegacyAdoptionRequest', 'reject implicit or untyped confirmation', { ...adoptionIntent, confirm_ownership }, false)
for (const value of [{}, { preview_token: token, idempotency_key: token }, { ...adoptionIntent, preview_token: '../escape' }]) rf('ComposeRetentionLegacyAdoptionRequest', 'reject missing or invalid reviewed intent', value, false)
for (const field of ['path', 'candidates', 'actor_user_id', 'owner', 'writer_verified', 'claim', 'force', 'budget']) rf('ComposeRetentionLegacyAdoptionRequest', 'reject client adoption authority ' + field, { ...adoptionIntent, [field]: 'arbitrary' }, false)
rf('ComposeRetentionPreview', 'complete applyable snapshot', preview, true)
for (const keep_releases of [1, 5, 50]) rf('ComposeRetentionPreview', 'supported keep limit', { ...preview, keep_releases }, true)
for (const keep_releases of [0, 51, '5']) rf('ComposeRetentionPreview', 'reject invalid keep', { ...preview, keep_releases }, false)
rf('ComposeRetentionPreview', 'incomplete has unknown totals and no authority', incomplete, true)
rf('ComposeRetentionPreview', 'ready inventory but pins not ready', { ...preview, can_apply: false, preview_token: null, reason: 'retention_not_ready' }, true)
for (const value of [{ ...incomplete, can_apply: true }, { ...incomplete, preview_token: token }, { ...preview, rollback_supported: true }, { ...preview, preview_token: null }, { ...preview, can_apply: false }, { ...preview, reason: 'raw error' }, { ...preview, checked_at: 'yesterday' }, { ...preview, revisions: { ...revisions, budget: '' } }]) rf('ComposeRetentionPreview', 'reject unsafe or malformed preview', value, false)
for (const field of ['version', 'checked_at', 'complete', 'can_apply', 'preview_token', 'revisions', 'aggregates', 'candidates', 'next_cursor']) { const value = { ...preview }; delete value[field]; rf('ComposeRetentionPreview', 'reject missing preview ' + field, value, false) }
rf('ComposeRetentionCandidate', 'safe protected candidate', candidate, true)
rf('ComposeRetentionCandidate', 'legacy review flag is not ownership', { ...candidate, decision: 'skipped', reasons: ['ownership_unknown'], legacy_adoption_available: true }, true)
for (const value of [1, null, 'true']) rf('ComposeRetentionCandidate', 'reject untyped legacy review flag', { ...candidate, legacy_adoption_available: value }, false)
rf('ComposeRetentionPreview', 'frozen legacy review count', { ...preview, legacy_adoption_count: 53 }, true)
rf('ComposeRetentionPreview', 'unknown legacy review count', { ...incomplete, legacy_adoption_count: null }, true)
for (const value of [-1, true, '53']) rf('ComposeRetentionPreview', 'reject invalid legacy review count', { ...preview, legacy_adoption_count: value }, false)
rf('ComposeRetentionCandidate', 'eligible terminal candidate has an explicit eligibility reason', { ...candidate, status: 'failed', decision: 'eligible', reasons: ['retention_eligible'] }, true)
rf('ComposeRetentionCandidate', 'eligibility does not open the reason catalog', { ...candidate, decision: 'eligible', reasons: ['retention_eligible_typo'] }, false)
rf('ComposeRetentionCandidate', 'unknown ownership/status/size', { ...candidate, deployment_id: null, status: null, age_seconds: null, decision: 'skipped', reasons: ['ownership_unknown'], logical_bytes: null, allocated_bytes: null }, true)
for (const field of ['basename', 'deployment_id']) for (const value of ['../131', '/srv/131', '131/src', 'bad']) rf('ComposeRetentionCandidate', 'reject malformed identity', { ...candidate, [field]: value }, false)
for (const value of [{ ...candidate, reasons: ['raw inspect stderr'] }, { ...candidate, reasons: [] }, { ...candidate, allocated_bytes: -1 }, { ...candidate, logical_bytes: '10' }, { ...candidate, env: 'private' }, { ...candidate, inode: 123 }, { ...candidate, status: 'finished' }]) rf('ComposeRetentionCandidate', 'reject unsafe candidate', value, false)
rf('ComposeRetentionOperation', 'completed result', operationPayload, true)
rf('ComposeRetentionOperation', 'queued mutation', { ...operationPayload, state: 'queued', finished_at: null, result: null }, true)
const adoptedResult = { ...result, adopted_count: 1 }
rf('ComposeRetentionOperation', 'adoption reports ownership without deletion', { ...operationPayload, kind: 'adopt_legacy', result: adoptedResult }, true)
rf('ComposeRetentionOperation', 'queued adoption has no invented result', { ...operationPayload, kind: 'adopt_legacy', state: 'queued', finished_at: null, result: null }, true)
rf('ComposeRetentionOperation', 'adoption result requires adopted count', { ...operationPayload, kind: 'adopt_legacy' }, false)
rf('ComposeRetentionOperation', 'apply cannot claim ownership adoption', { ...operationPayload, result: adoptedResult }, false)
for (const value of [-1, true, '1']) rf('ComposeRetentionOperation', 'reject invalid adopted count', { ...operationPayload, kind: 'adopt_legacy', result: { ...result, adopted_count: value } }, false)
for (const metric of ['count', 'logical_bytes', 'allocated_bytes']) rf('ComposeRetentionOperation', 'adoption cannot report deleted ' + metric, { ...operationPayload, kind: 'adopt_legacy', result: { ...adoptedResult, aggregates: { ...aggregates, deleted: { ...measure, [metric]: 1 } } } }, false)
rf('ComposeRetentionOperation', 'adoption cannot contain a deleted outcome', { ...operationPayload, kind: 'adopt_legacy', result: { ...adoptedResult, outcomes: [{ ...candidate, decision: 'deleted' }] } }, false)
for (const state of ['running', 'partial', 'blocked', 'failed']) rf('ComposeRetentionOperation', 'closed state ' + state, { ...operationPayload, state, reason: state === 'blocked' ? 'retention_not_ready' : null }, true)
for (const value of [{ ...operationPayload, id: '1' }, { ...operationPayload, state: 'success' }, { ...operationPayload, reason: 'raw exception' }, { ...operationPayload, result: {} }, { ...operationPayload, credentials: 'private' }]) rf('ComposeRetentionOperation', 'reject malformed operation', value, false)
rf('ComposeRetentionPin', 'durable active protection', pin, true)
for (const value of [{ ...pin, active: false }, { ...pin, reason: 'operator free text' }, { ...pin, basename: '../131' }, { ...pin, path: '/srv/app' }, { ...pin, deployment_id: 131 }]) rf('ComposeRetentionPin', 'reject pin release/arbitrary scope', value, false)
const projection = { version: 1, operation_id: rid, state: 'completed', checked_at: stamp, complete: true, reason: null, aggregates, protected_overflow: 0, recovery_status: 'not_supported', rollback_supported: false }
for (const name of ['DeploymentSummary', 'DeploymentDetail']) {
  for (const value of [{}, { meta: null }, { meta: {} }, { meta: { compose_retention: null } }, { meta: { compose_retention: projection } }]) rf(name, 'old/null/closed retention metadata', value, true)
  for (const value of [{}, { ...projection, rollback_supported: true }, { ...projection, stdout: 'private' }]) rf(name, 'reject unsafe retention namespace', { meta: { compose_retention: value } }, false)
}

const rejectionMessage = 'Операция Compose retention недоступна.'
rf('ComposeRetentionRejection', 'closed readiness rejection without operation', { message: rejectionMessage, reason: 'retention_not_ready' }, true)
for (const reason of ['inventory_limit_exceeded', 'preview_stale', 'ownership_unknown', 'executor_unverified', 'no_target', 'executor_busy', 'authority_denied', 'permit_invalid', 'scope_changed']) rf('ComposeRetentionRejection', 'closed rejection ' + reason, { message: rejectionMessage, reason }, true)
for (const value of [{}, { reason: 'retention_not_ready' }, { message: rejectionMessage, reason: 'raw exception' }, { message: 'private stderr', reason: 'executor_busy' }, { message: rejectionMessage, reason: 'no_target', operation_id: rid }, { message: rejectionMessage, reason: 'no_target', stdout: 'private' }]) rf('ComposeRetentionRejection', 'reject untyped/leaking refusal', value, false)

log('info', 'compose_retention_contract_checked', { operations: 6, fixtures: composeRetentionFixtures.length })

// Routes that intentionally live outside the OpenAPI surface (and therefore
// outside MCP, since every spec operation with an operationId becomes a tool):
// - `/` and `/login` are session/web stubs registered in routes/web.php and
//   authenticated by session, not by PAT;
// - `/deployments/{deployment}/stream` is the SSE stream, documented in
//   docs/sse.md and deliberately excluded from OpenAPI paths and MCP.
const outsideSurfacePaths = ['/', '/login', '/deployments/{deployment}/stream']
for (const path of outsideSurfacePaths) {
  invariant(!spec.paths?.[path], `path ${path} must stay outside the OpenAPI/MCP surface`)
}
invariant(spec.paths?.['/webhook/gitverse/{project}']?.post?.operationId === 'receiveGitverseWebhook', 'gitverse webhook receiver must be documented like github/gitlab')
for (const op of [
  spec.paths['/webhook/gitverse/{project}'].post,
  spec.paths['/webhook/deploy/{project}/{token}'].get,
  spec.paths['/webhook/deploy/{project}/{token}'].post,
]) {
  equal(op.responses['202'], { $ref: '#/components/responses/WebhookAccepted' }, op.operationId + ' must acknowledge asynchronous verification')
  invariant(!op.responses['201'], op.operationId + ' must not promise synchronous source resolution')
}
for (const receiver of ['receiveGithubWebhook', 'receiveGitlabWebhook', 'receiveGitverseWebhook']) {
  const op = Object.values(spec.paths).flatMap((p) => Object.values(p ?? {})).find((o) => o?.operationId === receiver)
  invariant(op && Array.isArray(op.security) && op.security.length === 0, `webhook receiver ${receiver} must remain public (security: [])`)
}

log('info', 'semantic_contract_passed', {
  operation_id: operation.operationId,
  capability_count: capabilityIds.enum.length,
  bounded_participants: preflight.properties.participants.maxItems,
  workspace_operations: managementOps.length + recipientOps.length,
  resource_operations_with_selector: resourceOps.length,
  authenticated_operations_role_gated: authenticatedOperationCount,
  closed_request_bodies: closedRequestBodies,
  audit_allowlist_fields: propertyNames(auditEvent).length,
  audit_diff_allowlist_fields: propertyNames(auditDiff).length,
  command_validation_fixture_count: commandValidationFixtures.length,
  outside_surface_paths: outsideSurfacePaths.length,
})
