import {
  ForbiddenError,
  InvalidRequestError,
  LangfuseNotFoundError,
} from "@langfuse/shared";
import { type Prisma, type SystemRole } from "@langfuse/shared/src/db";
import { logger } from "@langfuse/shared/src/server";
import * as apiKeyRepository from "@langfuse/shared/src/server/auth/apiKeys";
import {
  ApiKeyId,
  getSystemRoles,
  OrganizationId,
  ProjectId,
  systemRoleAccessRights,
  SystemRoleId,
  UserId,
  type Action,
} from "@langfuse/shared/rbac";

import { GATEWAY_KEY_ROLES } from "@/src/features/ai-gateway/fns/separateGatewayApiKeys";
import { invalidateGatewayResolveCacheForApiKey } from "@/src/features/ai-gateway/server/resolve/gatewayResolveCache";
import { auditLog } from "@/src/features/audit-logs/auditLog";
import { type Principal } from "@/src/features/auth/policy/types";
import { type ServerContext } from "@/src/features/context/server";
import { withTransaction } from "@/src/features/context/withTransaction";
import { assertAccess, hasAccess } from "@/src/features/rbac/utils/checkAccess";

// Gateway traffic from keys without a bound user reports the key name as its user ID.
const gatewayKeyNameRequired = "Gateway keys need a name";
const userKeyOwnerOnly = "Only the key's owner can rename a user API key";

/** deleteApiKey deletes one api key the caller may delete and audits it as the caller */
export async function deleteApiKey({
  ctx,
  input,
}: {
  ctx: ServerContext;
  input: DeleteApiKeyInput;
}) {
  await withTransaction(ctx, async (txCtx, tx) => {
    const [apiKey] = await apiKeyRepository.findApiKeys(tx, {
      id: input.id,
      isInAppAgentKey: false,
    });
    if (!apiKey || !belongsTo(apiKey, input)) throw new LangfuseNotFoundError();
    const [deleted] = await deleteApiKeys({
      ctx: txCtx,
      input: scopedById(apiKey),
    });
    if (!deleted) throw new LangfuseNotFoundError();
  });
}

/** deleteApiKeys deletes the api keys of one scope the input selects once the caller may delete them, and audits each delete as the caller */
export async function deleteApiKeys({
  ctx,
  input,
}: {
  ctx: ServerContext;
  input: DeleteApiKeysInput;
}) {
  assertCanDeleteApiKeys(ctx, input);
  return withTransaction(ctx, async (txCtx, tx) => {
    const apiKeys = await apiKeyRepository.findAndDeleteApiKeys(
      tx,
      toFindParams(input),
    );
    for (const apiKey of apiKeys) {
      const orgId = owningOrgId(apiKey);
      if (!orgId) {
        logger.error("Deleted an api key without an owner, skipping audit", {
          apiKeyId: apiKey.id,
          publicKey: apiKey.publicKey,
        });
        continue;
      }
      await auditLog({
        ctx: txCtx,
        input: {
          resourceType: "apiKey",
          resourceId: apiKey.id,
          action: "delete",
          before: apiKey,
          after: deletionReason(input),
          orgId,
          projectId: apiKey.projectId ?? undefined,
        },
      });
    }
    return apiKeys;
  });
}

/** assertCanDeleteApiKeys throws a 401 or 403 unless the caller may delete the keys the input selects */
function assertCanDeleteApiKeys(ctx: ServerContext, input: DeleteApiKeysInput) {
  switch (input.scope) {
    case "PROJECT":
      for (const projectId of projectIdsOf(input)) {
        assertAccess({ ctx, action: "apiKeys:CUD", projectId });
      }
      return;
    case "USER":
      if (input.userId === principalUserId(ctx.principal)) return;
      if (
        hasAccess({
          ctx,
          action: "organizationMembers:CUD",
          orgId: input.orgId ?? "",
        })
      ) {
        return;
      }
      return assertAccess({
        ctx,
        action: "organization:CRUD_apiKeys",
        orgId: input.orgId ?? "",
      });
    case "ORGANIZATION":
      // gateway service-account keys stay revocable by gateway managers
      if (
        input.isGatewayKey &&
        hasAccess({ ctx, action: "gateway:manage", orgId: input.orgId })
      ) {
        return;
      }
      return assertAccess({
        ctx,
        action: "organization:CRUD_apiKeys",
        orgId: input.orgId,
      });
  }
}

/** projectIdsOf lists the projects a project-scoped input selects keys of */
function projectIdsOf(input: DeleteProjectApiKeysInput) {
  if ("projectIds" in input) return input.projectIds;
  return [input.projectId];
}

/** principalUserId is the user a signed-in or ephemeral principal acts as */
function principalUserId(principal: Principal): string | undefined {
  if (principal.kind === "user") return principal.user.id;
  if (principal.kind === "ephemeral") return principal.userId;
  return undefined;
}

/** toFindParams selects the keys the input names, restricted to its scope */
function toFindParams(
  input: DeleteApiKeysInput,
): apiKeyRepository.FindApiKeysParams {
  switch (input.scope) {
    case "PROJECT":
      return { ...projectSelection(input), scope: "PROJECT" };
    case "USER":
      return {
        userId: input.userId,
        orgId: input.orgId,
        id: input.id,
        scope: "USER",
      };
    case "ORGANIZATION":
      return {
        id: input.id,
        isInAppAgentKey: false,
        orgId: input.orgId,
        isGatewayKey: input.isGatewayKey,
        scope: "ORGANIZATION",
      };
  }
}

/** projectSelection selects one key of a project, or every key of one or several projects */
function projectSelection(input: DeleteProjectApiKeysInput) {
  if ("projectIds" in input) return { projectIds: input.projectIds };
  if (input.id === undefined) return { projectId: input.projectId };
  return { id: input.id, isInAppAgentKey: false, projectId: input.projectId };
}

/** belongsTo tells whether the api key belongs to the project or organization the input names */
function belongsTo(apiKey: FoundApiKey, input: DeleteApiKeyInput) {
  if ("projectId" in input) return apiKey.projectId === input.projectId;
  return owningOrgId(apiKey) === input.orgId;
}

/** scopedById selects exactly the found api key under its own scope */
function scopedById(apiKey: FoundApiKey): DeleteApiKeysInput {
  switch (apiKey.scope) {
    case "PROJECT":
      return {
        scope: "PROJECT",
        projectId: apiKey.projectId ?? "",
        id: apiKey.id,
      };
    case "USER":
      return {
        scope: "USER",
        userId: apiKey.userId ?? "",
        orgId: apiKey.orgId ?? undefined,
        id: apiKey.id,
      };
    case "ORGANIZATION":
      return {
        scope: "ORGANIZATION",
        orgId: apiKey.orgId ?? "",
        id: apiKey.id,
      };
  }
}

/** owningOrgId is the organization of an org or user key, or of a project key's project */
function owningOrgId(apiKey: FoundApiKey) {
  switch (apiKey.scope) {
    case "PROJECT":
      return apiKey.project?.orgId;
    case "USER":
    case "ORGANIZATION":
      return apiKey.orgId;
  }
}

/** deletionReason is what unbinding a user records on each of their deleted keys */
function deletionReason(input: DeleteApiKeysInput) {
  if (input.scope !== "USER" || input.id !== undefined) return undefined;
  return { reason: "user_unbound", userId: input.userId };
}

/** updateApiKey renames one api key the caller may rename and audits it as the caller */
export async function updateApiKey({
  ctx,
  input: { orgId, id, name },
}: {
  ctx: ServerContext;
  input: UpdateApiKeyInput;
}) {
  const apiKey = await withTransaction(ctx, async (txCtx, tx) => {
    const [apiKey] = await apiKeyRepository.findApiKeys(tx, {
      id,
      isInAppAgentKey: false,
    });
    if (
      !apiKey ||
      owningOrgId(apiKey) !== orgId ||
      !isMember(txCtx.principal, orgId)
    ) {
      throw new LangfuseNotFoundError();
    }
    assertCanUpdateApiKey(txCtx, apiKey, orgId);
    if (await isGatewayKey(tx, apiKey)) assertGatewayKeyName(name);
    await tx.apiKey.update({ where: { id }, data: { note: name } });
    await auditLog({
      ctx: txCtx,
      input: {
        resourceType: "apiKey",
        resourceId: id,
        action: "update",
        before: { note: apiKey.note },
        after: { note: name },
        orgId,
        projectId: apiKey.projectId ?? undefined,
      },
    });
    return apiKey;
  });
  await invalidateGatewayResolveCache(apiKey);
  return { id, name };
}

/** isMember reports whether the principal belongs to the org; admins belong to every org */
function isMember(principal: Principal, orgId: string): boolean {
  if (principal.kind === "admin") return true;
  return principal.organizations.some((org) => org.orgId === orgId);
}

/** assertCanUpdateApiKey throws a 401 or 403 unless the caller may rename the api key */
function assertCanUpdateApiKey(
  ctx: ServerContext,
  { scope, projectId, userId }: FoundApiKey,
  orgId: string,
): void {
  switch (scope) {
    case "PROJECT":
      return assertAccess({
        ctx,
        action: "apiKeys:CUD",
        projectId: projectId ?? "",
      });
    case "USER":
      if (userId === principalUserId(ctx.principal)) return;
      throw new ForbiddenError(userKeyOwnerOnly);
    case "ORGANIZATION":
      return assertAccess({ ctx, action: "organization:CRUD_apiKeys", orgId });
  }
}

/** isGatewayKey reports whether the api key is associated with the gateway or holds a gateway role */
async function isGatewayKey(
  tx: Prisma.TransactionClient,
  apiKey: FoundApiKey,
): Promise<boolean> {
  if (apiKey.gatewayAssociation) return true;
  const gatewayRole = await tx.roleAssignment.findFirst({
    where: { apiKeyId: apiKey.id, systemRole: { in: GATEWAY_KEY_ROLES } },
    select: { id: true },
  });
  return gatewayRole !== null;
}

/** assertGatewayKeyName throws a 400 for a blank gateway key name */
function assertGatewayKeyName(name: string): void {
  if (name.trim().length > 0) return;
  throw new InvalidRequestError(gatewayKeyNameRequired);
}

/** invalidateGatewayResolveCache drops gateway contexts that snapshot the api key's name */
async function invalidateGatewayResolveCache({
  fastHashedSecretKey,
}: FoundApiKey): Promise<void> {
  if (!fastHashedSecretKey) return;
  await invalidateGatewayResolveCacheForApiKey(fastHashedSecretKey);
}

/** createApiKey authorizes, creates and audits one API key of any scope */
export async function createApiKey({
  ctx,
  input,
}: {
  ctx: ServerContext;
  input: CreateApiKeyInput;
}) {
  assertRoleOfferedForScope(input);
  return withTransaction(ctx, async (txCtx, tx) => {
    const orgId = await authorizeCreate(txCtx, tx, input);
    const created = await apiKeyRepository.createApiKey(tx, {
      tenant: OrganizationId(orgId),
      scope: toScopeId(input),
      role: SystemRoleId(input.role),
      createdBy: toCreatorId(txCtx),
      name: input.name,
      expiresAt: input.expiresAt,
      predefinedKeys: input.predefinedKeys,
    });
    await auditLog({
      ctx: txCtx,
      input: {
        resourceType: "apiKey",
        resourceId: created.id,
        action: "create",
        after: { role: input.role, expiresAt: input.expiresAt ?? null },
        orgId,
        projectId: projectIdOf(input),
      },
    });
    return created;
  });
}

/** assertRoleOfferedForScope rejects a role an API key of the input's scope cannot hold */
function assertRoleOfferedForScope(input: CreateApiKeyInput): void {
  if (rolesForScope(input.scope).includes(input.role)) return;
  throw new InvalidRequestError(
    `Role ${input.role} cannot be assigned to a ${input.scope.toLowerCase()} API key`,
  );
}

/** rolesForScope lists the roles an API key of a scope can be created with */
function rolesForScope(scope: CreateApiKeyInput["scope"]): SystemRole[] {
  if (scope === "PROJECT") {
    return getSystemRoles({ owner: "project", principal: "apiKey" });
  }
  if (scope === "ORGANIZATION") {
    return getSystemRoles({ owner: "organization", principal: "apiKey" });
  }
  return getSystemRoles({
    owner: "organization",
    principal: "apiKey",
    legacy: false,
  });
}

/** authorizeCreate checks the caller may create the key and returns the key's org */
async function authorizeCreate(
  ctx: ServerContext,
  tx: Prisma.TransactionClient,
  input: CreateApiKeyInput,
): Promise<string> {
  if (input.scope === "PROJECT") {
    authorizeProjectKeyCreate(ctx, input);
    return findProjectOrgId(tx, input.projectId);
  }
  if (input.scope === "USER") assertOwnUserKey(ctx, input);
  else {
    assertAccess({
      ctx,
      action: "organization:CRUD_apiKeys",
      orgId: input.orgId,
    });
  }
  if (grantsAction(input.role, "organization:manageOwnership")) {
    assertAccess({
      ctx,
      action: "organization:manageOwnership",
      orgId: input.orgId,
    });
  }
  return input.orgId;
}

/** authorizeProjectKeyCreate requires project key management, plus ownership for an ownership-granting role */
function authorizeProjectKeyCreate(
  ctx: ServerContext,
  { projectId, role }: Extract<CreateApiKeyInput, { scope: "PROJECT" }>,
): void {
  assertAccess({ ctx, action: "apiKeys:CUD", projectId });
  if (!grantsAction(role, "projectMembers:manageOwnership")) return;
  assertAccess({ ctx, action: "projectMembers:manageOwnership", projectId });
}

/** assertOwnUserKey allows an org member to create a key bound to themselves only */
function assertOwnUserKey(
  ctx: ServerContext,
  input: Extract<CreateApiKeyInput, { scope: "USER" }>,
): void {
  assertAccess({
    ctx,
    action: "organizationSettings:read",
    orgId: input.orgId,
  });
  if (principalUserId(ctx.principal) === input.userId) return;
  throw new ForbiddenError("User API keys can only be created for yourself");
}

/** grantsAction reports whether a role's catalog policies allow an action */
function grantsAction(role: SystemRole, action: Action): boolean {
  return systemRoleAccessRights[role].policies.some(
    (policy) =>
      policy.effect === "ALLOW" &&
      (policy.actions as Action[]).includes(action),
  );
}

/** findProjectOrgId loads the org of a live project, hiding a missing one */
async function findProjectOrgId(
  tx: Prisma.TransactionClient,
  projectId: string,
): Promise<string> {
  const project = await tx.project.findFirst({
    where: { id: projectId, deletedAt: null },
    select: { orgId: true },
  });
  if (!project) throw new LangfuseNotFoundError("Project not found");
  return project.orgId;
}

/** toScopeId maps the input's scope to the repository's scope id */
function toScopeId(input: CreateApiKeyInput) {
  if (input.scope === "PROJECT") return ProjectId(input.projectId);
  if (input.scope === "USER") return UserId(input.userId);
  return OrganizationId(input.orgId);
}

/** toCreatorId records the calling principal as the key's creator */
function toCreatorId({ principal }: ServerContext) {
  if (principal.kind === "user") return UserId(principal.user.id);
  if (principal.kind === "ephemeral") return UserId(principal.userId);
  if (principal.kind === "apiKey") return ApiKeyId(principal.apiKeyId);
  return "system";
}

/** projectIdOf is the project a project key belongs to */
function projectIdOf(input: CreateApiKeyInput): string | undefined {
  if (input.scope === "PROJECT") return input.projectId;
  return undefined;
}

/** DeleteApiKeyInput names one api key and the project or organization it must belong to */
export type DeleteApiKeyInput = { id: string } & (
  | { orgId: string }
  | { projectId: string }
);

/** UpdateApiKeyInput names one api key in the organization and its new name */
export type UpdateApiKeyInput = { orgId: string; id: string; name: string };

/** DeleteApiKeysInput selects keys of one scope: one key, a project's or several projects' keys, or a user's keys */
export type DeleteApiKeysInput =
  | DeleteProjectApiKeysInput
  | { scope: "ORGANIZATION"; orgId: string; id: string; isGatewayKey?: boolean }
  | { scope: "USER"; userId: string; orgId?: string; id?: string };

/** DeleteProjectApiKeysInput selects one key of a project, or every key of one or several projects */
type DeleteProjectApiKeysInput =
  | { scope: "PROJECT"; projectId: string; id?: string }
  | { scope: "PROJECT"; projectIds: string[] };

/** FoundApiKey is an api key as the repository finds it */
type FoundApiKey = Awaited<
  ReturnType<typeof apiKeyRepository.findApiKeys>
>[number];

/** CreateApiKeyInput is the resource a key is issued for and its settings */
type CreateApiKeyInput = (
  | { scope: "PROJECT"; projectId: string }
  | { scope: "ORGANIZATION"; orgId: string }
  | { scope: "USER"; orgId: string; userId: string }
) & {
  name?: string;
  expiresAt?: Date | null;
  role: SystemRole;
  predefinedKeys?: { publicKey: string; secretKey: string };
};
