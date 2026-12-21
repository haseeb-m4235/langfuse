import { isoDateTime } from "@langfuse/shared";
import { z } from "zod/v4";

import { type ApiKeyListRow } from "@/src/features/apiKeys/server/apiKeyService";
import { apiKeyCreationRoleSchema } from "@/src/features/public-api/server/apiKeyCreationRoleSchema";

const apiKeyCreationFields = {
  name: z.string().optional(),
  note: z.string().optional(),
  expiresAt: isoDateTime({ offset: true })
    .transform((value) => new Date(value))
    .refine((value) => value.getTime() > Date.now(), {
      message: "expiresAt must be in the future",
    })
    .nullish(),
};

export const organizationApiKeyCreationSchema = withNoteAlias(
  z.object({
    ...apiKeyCreationFields,
    role: apiKeyCreationRoleSchema("organization"),
  }),
);

export const projectApiKeyCreationSchema = withNoteAlias(
  z.object({
    ...apiKeyCreationFields,
    role: apiKeyCreationRoleSchema("project"),
    publicKey: z.string().optional(),
    secretKey: z.string().optional(),
  }),
);

/** withNoteAlias rejects a body with both name and its deprecated note alias, then folds note into name. */
function withNoteAlias<T extends { name?: string; note?: string }>(
  schema: z.ZodType<T>,
) {
  return schema
    .refine((input) => input.name === undefined || input.note === undefined, {
      message: "Provide either name or note, not both",
    })
    .transform(({ note, ...input }) => ({
      ...input,
      name: input.name ?? note,
    }));
}

/** apiKeyToResponse is a listed key in the public API's response shape, with name aliasing note */
export function apiKeyToResponse({
  id,
  createdAt,
  expiresAt,
  lastUsedAt,
  name,
  publicKey,
  displaySecretKey,
  role,
}: ApiKeyListRow) {
  return {
    id,
    createdAt,
    expiresAt,
    lastUsedAt,
    note: name,
    publicKey,
    displaySecretKey,
    name,
    role,
  };
}
