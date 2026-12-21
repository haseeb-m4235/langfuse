import { type ApiKeyListRow } from "@/src/features/apiKeys/server/apiKeyService";

/** toLegacyApiKeyRow is a listed key in the shape the per-page API key lists return */
export function toLegacyApiKeyRow({
  id,
  createdAt,
  expiresAt,
  lastUsedAt,
  name,
  publicKey,
  displaySecretKey,
  createdByUser,
  createdByApiKey,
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
    createdByUser,
    createdByApiKey,
    role,
  };
}
