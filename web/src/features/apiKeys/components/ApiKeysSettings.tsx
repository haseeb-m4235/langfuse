import { useMemo, useState } from "react";
import { useRouter } from "next/router";

import { SearchInput } from "@/src/components/design-system/fields/SearchInput/SearchInput";
import Header from "@/src/components/layouts/header";
import { ConnectedServiceAccountApiKeyTable } from "@/src/features/apiKeys/components/ServiceAccountApiKeyTable/ConnectedServiceAccountApiKeyTable";
import { CreateApiKeyButton } from "@/src/features/apiKeys/components/CreateApiKeyButton";
import { type ApiKeyResource } from "@/src/features/apiKeys/fns/apiKeyRoleDisabledReason";

/** ApiKeysSettings is the organization settings page for every API key the member may see, optionally narrowed to a project */
export function ApiKeysSettings({
  organization,
}: {
  organization: {
    id: string;
    name: string;
    projects: { id: string; name: string; deletedAt?: Date | string | null }[];
  };
}) {
  const search = useSearch();
  const projectId = useProjectIdParam();
  const projects = useMemo(
    () => organization.projects.filter((project) => !project.deletedAt),
    [organization.projects],
  );

  return (
    <div className="flex flex-col gap-6">
      <Header
        title="API keys"
        help={{
          description: "Learn more about API keys",
          href: "https://langfuse.com/docs/api#authentication",
        }}
      />
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="w-full max-w-xs min-w-0">
          <SearchInput
            value={search.draft}
            placeholder="Search by name"
            onChange={search.onChange}
            onSubmit={search.onSubmit}
          />
        </div>
        <CreateApiKeyButton
          orgId={organization.id}
          defaultResource={defaultResource(organization.id, projectId)}
        />
      </div>
      <section className="flex flex-col gap-2">
        <div className="flex flex-col gap-0.5">
          <h4 className="text-primary text-lg font-bold">
            Service account API keys
          </h4>
          <span className="text-muted-foreground text-xs">
            Use for services and integrations, scoped to the organization or a
            project.
          </span>
        </div>
        {/* Remount per organization and project link so filters, sort and pages never carry over. */}
        <ConnectedServiceAccountApiKeyTable
          key={`${organization.id}:${projectId ?? ""}`}
          orgId={organization.id}
          orgName={organization.name}
          projects={projects}
          initialProjectId={projectId}
          searchQuery={search.query}
        />
      </section>
    </div>
  );
}

/** useSearch commits the search on submit, and at once when it is cleared */
function useSearch() {
  const [draft, setDraft] = useState("");
  const [query, setQuery] = useState("");

  return {
    draft,
    query,
    onChange: (value: string) => {
      setDraft(value);
      if (value === "") setQuery("");
    },
    onSubmit: (value: string) => {
      setDraft(value);
      setQuery(value);
    },
  };
}

/** useProjectIdParam is the project an organizationApiKeysHref link narrowed the page to, if any */
function useProjectIdParam(): string | undefined {
  const { projectId } = useRouter().query;
  if (typeof projectId !== "string" || projectId === "") return undefined;
  return projectId;
}

/** defaultResource preselects the linked project in the create dialog, else the organization */
function defaultResource(
  orgId: string,
  projectId: string | undefined,
): ApiKeyResource {
  if (projectId) return { projectId };
  return { orgId };
}
