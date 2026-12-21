import { throwIfNoOrganizationAccess } from "@/src/features/rbac/utils/checkOrganizationAccess";
import { throwIfNoEntitlement } from "@/src/features/entitlements/server/hasEntitlement";
import {
  createTRPCRouter,
  protectedOrganizationProcedure,
} from "@/src/server/api/trpc";
import * as z from "zod";
import { orgBoundApiKeyScopes } from "@langfuse/shared/src/server/auth/apiKeys";
import { apiKeyCreationRoleSchema } from "@/src/features/public-api/server/apiKeyCreationRoleSchema";
import {
  createApiKey,
  deleteApiKey,
  listApiKeys,
  updateApiKey,
} from "@/src/features/apiKeys/server/apiKeyService";
import { toLegacyApiKeyRow } from "@/src/features/public-api/server/toLegacyApiKeyRow";
import { GATEWAY_ROLE } from "@/src/features/ai-gateway/fns/separateGatewayApiKeys";

// Gateway traffic from keys without a bound user reports the key name as its user ID.
const GATEWAY_KEY_NAME_REQUIRED = "Gateway keys need a name";

export const organizationApiKeysRouter = createTRPCRouter({
  byOrganizationId: protectedOrganizationProcedure
    .input(
      z.object({
        orgId: z.string(),
        includeGatewayKeys: z.boolean().optional(),
      }),
    )
    .query(async ({ input, ctx }) => {
      throwIfNoOrganizationAccess({
        session: ctx.session,
        organizationId: input.orgId,
        scope: "organization:CRUD_apiKeys",
      });

      const { apiKeys } = await listApiKeys({
        ctx,
        input: {
          orgId: input.orgId,
          scopes: orgBoundApiKeyScopes,
          includeGatewayKeys: input.includeGatewayKeys,
          orderBy: { column: "createdAt", order: "ASC" },
        },
      });

      return apiKeys.map(toLegacyApiKeyRow);
    }),
  create: protectedOrganizationProcedure
    .input(
      z
        .object({
          orgId: z.string(),
          name: z.string().optional(),
          role: apiKeyCreationRoleSchema("organization"),
          expiresAt: z
            .date()
            .nullish()
            .refine((date) => date == null || date.getTime() > Date.now(), {
              message: "Expiration date must be in the future",
            }),
        })
        .refine((input) => input.role !== GATEWAY_ROLE || hasName(input.name), {
          message: GATEWAY_KEY_NAME_REQUIRED,
          path: ["name"],
        }),
    )
    .mutation(async ({ input, ctx }) => {
      // Issuing organization-scoped keys is a paid feature. Reads and deletes
      // stay ungated so a downgraded organization can still revoke keys that
      // were issued while it was entitled.
      throwIfNoEntitlement({
        entitlement: "admin-api",
        sessionUser: ctx.session.user,
        orgId: input.orgId,
      });
      return createApiKey({ ctx, input: { ...input, scope: "ORGANIZATION" } });
    }),
  updateName: protectedOrganizationProcedure
    .input(
      z.object({
        orgId: z.string(),
        keyId: z.string(),
        name: z.string(),
      }),
    )
    .mutation(async ({ input, ctx }) => {
      await updateApiKey({
        ctx,
        input: {
          scope: "ORGANIZATION",
          orgId: input.orgId,
          id: input.keyId,
          name: input.name,
        },
      });
    }),
  delete: protectedOrganizationProcedure
    .input(
      z.object({
        orgId: z.string(),
        id: z.string(),
      }),
    )
    .mutation(({ ctx, input }) =>
      deleteApiKey({ ctx, input: { scope: "ORGANIZATION", ...input } }),
    ),
});

function hasName(name: string | null | undefined) {
  return (name?.trim().length ?? 0) > 0;
}
