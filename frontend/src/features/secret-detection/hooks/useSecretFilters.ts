import { useEffect, useMemo, useState } from "react";
import type { SecretFindingFilters } from "../../../types/api";

const DEFAULT_PAGE_SIZE = 10;

function defaultFilters(): SecretFindingFilters {
  return { page: 1, page_size: DEFAULT_PAGE_SIZE };
}

export function useSecretFilters(executionId: string | undefined) {
  const [filters, setFiltersState] = useState<SecretFindingFilters>(() => defaultFilters());

  useEffect(() => {
    setFiltersState(defaultFilters());
  }, [executionId]);

  return useMemo(
    () => ({
      filters,
      setFilters: (next: SecretFindingFilters) => setFiltersState({ ...next, page_size: DEFAULT_PAGE_SIZE }),
      resetFilters: () => setFiltersState(defaultFilters()),
      setPage: (page: number) => setFiltersState((current) => ({ ...current, page })),
    }),
    [filters],
  );
}
