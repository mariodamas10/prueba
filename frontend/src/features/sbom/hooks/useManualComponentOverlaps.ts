import { useEffect, useState } from "react";
import { checkManualComponentOverlap } from "../../../services/devsecopsApi";
import type {
  ManualComponentOverlap,
  ManualComponentPayload,
  ManualComponentRead,
  ProjectRead,
} from "../../../types/api";

type ManualComponentOverlapMap = Record<string, ManualComponentOverlap | undefined>;

export function useManualComponentOverlaps(
  project: ProjectRead | null,
  components: ManualComponentRead[],
): ManualComponentOverlapMap {
  const [overlaps, setOverlaps] = useState<ManualComponentOverlapMap>({});

  useEffect(() => {
    if (!project || components.length === 0) {
      setOverlaps({});
      return;
    }

    const controller = new AbortController();
    let mounted = true;

    Promise.all(
      components.map(async (component) => {
        const overlap = await checkManualComponentOverlap(
          project.id,
          manualComponentToPayload(component),
          { signal: controller.signal },
        );
        return [component.id, overlap] as const;
      }),
    )
      .then((entries) => {
        if (!mounted) return;
        setOverlaps(Object.fromEntries(entries));
      })
      .catch((reason: unknown) => {
        if (!(reason instanceof DOMException && reason.name === "AbortError") && mounted) {
          setOverlaps({});
        }
      });

    return () => {
      mounted = false;
      controller.abort();
    };
  }, [project, components]);

  return overlaps;
}

function manualComponentToPayload(component: ManualComponentRead): ManualComponentPayload {
  return {
    name: component.name,
    version: component.version,
    purl: component.purl,
    cpe: component.cpe,
    component_role: component.component_role,
    included_in_product_build: component.included_in_product_build,
    included_in_runtime_artifact: component.included_in_runtime_artifact,
    notes: component.notes,
    enabled: component.enabled,
  };
}
