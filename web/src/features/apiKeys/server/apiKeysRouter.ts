import * as z from "zod";

import { StringNoHTML } from "@langfuse/shared";

import { apiKeyRolesOfferedForScope } from "@/src/features/apiKey/fns/apiKeyRolesOfferedForScope";
import {
  createApiKey,
  deleteApiKey,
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

/** apiKeysRouter manages the organization's user, project, and organization api keys */
export const apiKeysRouter = createTRPCRouter({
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
