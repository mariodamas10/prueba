import { useCallback, useEffect, useState } from "react";
import type { SastFindingFilters } from "../../../types/api";

export const initialSastFilters: SastFindingFilters = {
  page: 1,
  page_size: 20,
};

export function useSastFilters(executionId: string | null | undefined) {
  const [filters, setFilters] = useState<SastFindingFilters>(initialSastFilters);

  useEffect(() => {
    setFilters(initialSastFilters);
  }, [executionId]);

  const resetFilters = useCallback(() => setFilters(initialSastFilters), []);
  const patchFilters = useCallback((partial: SastFindingFilters) => {
    setFilters((current) => ({ ...current, ...partial, page: 1 }));
  }, []);
  const setPage = useCallback((page: number) => {
    setFilters((current) => ({ ...current, page }));
  }, []);

  return {
    filters,
    patchFilters,
    resetFilters,
    setFilters,
    setPage,
  };
}

