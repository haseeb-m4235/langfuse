import * as z from "zod";

import {
  paginationLimitZod,
  singleFilterList,
  StringNoHTML,
} from "@langfuse/shared";
import { ApiKeyScope } from "@langfuse/shared/src/db";

import { apiKeyRolesOfferedForScope } from "@/src/features/apiKeys/fns/apiKeyRolesOfferedForScope";
import {
  apiKeyListOrderColumns,
  createApiKey,
  deleteApiKey,
  listApiKeys,
  updateApiKey,
} from "@/src/features/apiKeys/server/apiKeyService";
import { throwIfNoEntitlement } from "@/src/features/entitlements/server/hasEntitlement";
import {
  authenticatedProcedure,
  createTRPCRouter,
  protectedOrganizationProcedure,
} from "@/src/server/api/trpc";

const settings = {
  name: StringNoHTML,
  expiresAt: z
    .date()
    .nullable()
    .refine((date) => date === null || date.getTime() > Date.now(), {
      message: "Expiration date must be in the future",
    }),
};

const projectRole = z.enum(apiKeyRolesOfferedForScope("project"));
const organizationRole = z.enum(apiKeyRolesOfferedForScope("organization"));

const createInput = z.discriminatedUnion("scope", [
  z.object({
    scope: z.literal("PROJECT"),
    projectId: z.string(),
    role: projectRole,
    ...settings,
  }),
  z.object({
    scope: z.literal("ORGANIZATION"),
    orgId: z.string(),
    role: organizationRole,
    ...settings,
  }),
  z.object({
    scope: z.literal("USER"),
    orgId: z.string(),
    userId: z.string(),
    role: organizationRole,
    ...settings,
  }),
]);

/** listApiKeysInput is one sorted page of an org's keys in the given scopes, optionally of one project */
const listApiKeysInput = z.object({
  orgId: z.string(),
  scopes: z.array(z.enum(ApiKeyScope)).min(1),
  projectId: z.string().optional(),
  filter: singleFilterList.nullish(),
  page: z.coerce.number().int().nonnegative().default(0),
  limit: paginationLimitZod,
  orderBy: z
    .object({
      column: z.enum(apiKeyListOrderColumns),
      order: z.enum(["ASC", "DESC"]),
    })
    .nullish(),
});

/** apiKeysRouter manages the organization's user, project, and organization api keys */
export const apiKeysRouter = createTRPCRouter({
  list: protectedOrganizationProcedure
    .input(listApiKeysInput)
    .query(listApiKeys),
  update: protectedOrganizationProcedure
    .input(
      z.discriminatedUnion("scope", [
        z.object({
          scope: z.literal("PROJECT"),
          orgId: z.string(),
          projectId: z.string(),
          id: z.string(),
          name: StringNoHTML,
        }),
        z.object({
          scope: z.literal("ORGANIZATION"),
          orgId: z.string(),
          id: z.string(),
          name: StringNoHTML,
        }),
        z.object({
          scope: z.literal("USER"),
          orgId: z.string(),
          userId: z.string(),
          id: z.string(),
          name: StringNoHTML,
        }),
      ]),
    )
    .mutation(updateApiKey),
  delete: protectedOrganizationProcedure
    .input(
      z.discriminatedUnion("scope", [
        z.object({
          scope: z.literal("PROJECT"),
          orgId: z.string(),
          projectId: z.string(),
          id: z.string(),
        }),
        z.object({
          scope: z.literal("ORGANIZATION"),
          orgId: z.string(),
          id: z.string(),
        }),
        z.object({
          scope: z.literal("USER"),
          orgId: z.string(),
          userId: z.string(),
          id: z.string(),
        }),
      ]),
    )
    .mutation(deleteApiKey),
  create: authenticatedProcedure
    .input(createInput)
    .mutation(async ({ ctx, input }) => {
      if (input.scope === "ORGANIZATION") {
        throwIfNoEntitlement({
          entitlement: "admin-api",
          sessionUser: ctx.session.user,
          orgId: input.orgId,
        });
      }
      return createApiKey({ ctx, input });
    }),
});
