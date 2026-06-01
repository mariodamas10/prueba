import { useEffect, useState } from "react";
import type { ScaFindingFilters } from "../../../types/api";

const initialFilters: ScaFindingFilters = {
  page: 1,
  page_size: 25,
};

export function useScaFilters(executionId: string | undefined) {
  const [filters, setFilters] = useState<ScaFindingFilters>(initialFilters);

  useEffect(() => {
    setFilters(initialFilters);
  }, [executionId]);

  const patchFilters = (nextFilters: ScaFindingFilters) => {
    setFilters({
      ...nextFilters,
      page: nextFilters.page || 1,
      page_size: nextFilters.page_size || initialFilters.page_size,
    });
  };

  const resetFilters = () => setFilters(initialFilters);
  const setPage = (page: number) => setFilters((current) => ({ ...current, page }));

  return { filters, resetFilters, setFilters: patchFilters, setPage };
}
