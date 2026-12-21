import { useMemo, useState, type ReactNode } from "react";
import { useRouter } from "next/router";
import { useSession } from "next-auth/react";

import { type ColumnDefinition, type FilterState } from "@langfuse/shared";

import { FilterInput } from "@/src/components/design-system/fields/FilterInput/FilterInput";
import { SearchInput } from "@/src/components/design-system/fields/SearchInput/SearchInput";
import Header from "@/src/components/layouts/header";
import { apiKeyFilterColumns } from "@/src/features/apiKeys/apiKeyFilterColumns";
import { CreateApiKeyButton } from "@/src/features/apiKeys/components/CreateApiKeyButton";
import { ConnectedServiceAccountApiKeyTable } from "@/src/features/apiKeys/components/ServiceAccountApiKeyTable/ConnectedServiceAccountApiKeyTable";
import { ConnectedUserApiKeyTable } from "@/src/features/apiKeys/components/UserApiKeyTable/ConnectedUserApiKeyTable";
import { type ApiKeyResource } from "@/src/features/apiKeys/fns/apiKeyRoleDisabledReason";

/** ApiKeysSettings is the organization settings page for every user and service account API key the member may see, under one search and filter, optionally narrowed to a project */
export function ApiKeysSettings({
  organization,
}: {
  organization: {
    id: string;
    name: string;
    projects: { id: string; name: string; deletedAt?: Date | string | null }[];
  };
}) {
  const { data: session } = useSession();
  const search = useSearch();
  const projectId = useProjectIdParam();
  const projects = useMemo(
    () => organization.projects.filter((project) => !project.deletedAt),
    [organization.projects],
  );
  const filterColumns = useMemo(
    () => withProjectOptions(apiKeyFilterColumns, projects),
    [projects],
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
      {/* Remount per organization and project link so filters, sort and pages never carry over. */}
      <ApiKeyTables
        key={`${organization.id}:${projectId ?? ""}`}
        organization={organization}
        userId={session?.user?.id}
        filterColumns={filterColumns}
        initialProjectId={projectId}
        search={search}
      />
    </div>
  );
}

/** ApiKeyTables owns the filter both tables share, starting narrowed to initialProjectId */
function ApiKeyTables({
  organization,
  userId,
  filterColumns,
  initialProjectId,
  search,
}: {
  organization: { id: string; name: string };
  userId: string | undefined;
  filterColumns: ColumnDefinition[];
  initialProjectId: string | undefined;
  search: ReturnType<typeof useSearch>;
}) {
  const [filter, setFilter] = useState<FilterState>(() =>
    projectFilter(initialProjectId),
  );

  return (
    <>
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex min-w-0 flex-wrap items-center gap-2">
          <div className="w-full max-w-xs min-w-0">
            <SearchInput
              value={search.draft}
              placeholder="Search by name"
              onChange={search.onChange}
              onSubmit={search.onSubmit}
            />
          </div>
          <FilterInput
            columns={filterColumns}
            value={filter}
            onChange={setFilter}
          />
        </div>
        <CreateApiKeyButton
          orgId={organization.id}
          defaultResource={defaultResource(organization.id, initialProjectId)}
        />
      </div>
      <ApiKeySection
        title="User API keys"
        description="Use for personal scripts and tools. Acts with your permissions."
      >
        <ConnectedUserApiKeyTable
          orgId={organization.id}
          userId={userId}
          searchQuery={search.query}
          filter={filter}
        />
      </ApiKeySection>
      <ApiKeySection
        title="Service account API keys"
        description="Use for services and integrations, scoped to the organization or a project."
      >
        <ConnectedServiceAccountApiKeyTable
          orgId={organization.id}
          orgName={organization.name}
          searchQuery={search.query}
          filter={filter}
        />
      </ApiKeySection>
    </>
  );
}

/** ApiKeySection titles one of the page's API key tables */
function ApiKeySection({
  title,
  description,
  children,
}: {
  title: string;
  description: string;
  children: ReactNode;
}) {
  return (
    <section className="flex flex-col gap-2">
      <div className="flex flex-col gap-0.5">
        <h4 className="text-primary text-lg font-bold">{title}</h4>
        <span className="text-muted-foreground text-xs">{description}</span>
      </div>
      {children}
    </section>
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

/** projectFilter narrows the list to one project, or not at all */
function projectFilter(projectId: string | undefined): FilterState {
  if (!projectId) return [];
  return [
    {
      column: "project",
      type: "stringOptions",
      operator: "any of",
      value: [projectId],
    },
  ];
}

/** withProjectOptions offers the org's projects, by name, on the project filter column */
function withProjectOptions(
  columns: ColumnDefinition[],
  projects: { id: string; name: string }[],
): ColumnDefinition[] {
  return columns.map((column) => {
    if (column.id !== "project" || column.type !== "stringOptions") {
      return column;
    }
    return {
      ...column,
      options: projects.map((project) => ({
        value: project.id,
        displayValue: project.name,
      })),
    };
  });
}
