import { useState } from "react";
import {
  checkManualComponentOverlap,
  createManualComponent,
  deleteManualComponent,
  updateManualComponent,
} from "../../../services/devsecopsApi";
import type {
  ManualComponentOverlap,
  ManualComponentPayload,
  ManualComponentRead,
  ProjectRead,
} from "../../../types/api";

interface ManualComponentActions {
  error: string | null;
  saving: boolean;
  clearError: () => void;
  create: (payload: ManualComponentPayload) => Promise<boolean>;
  checkOverlap: (payload: ManualComponentPayload, signal?: AbortSignal) => Promise<ManualComponentOverlap>;
  update: (componentId: string, payload: ManualComponentPayload) => Promise<boolean>;
  remove: (component: ManualComponentRead) => Promise<boolean>;
  toggleEnabled: (component: ManualComponentRead) => Promise<boolean>;
}

export function useManualComponentActions(
  project: ProjectRead | null,
  onChanged: () => void,
): ManualComponentActions {
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const run = async (operation: () => Promise<unknown>, errorMessage: string): Promise<boolean> => {
    if (!project || saving) return false;
    setSaving(true);
    setError(null);
    try {
      await operation();
      onChanged();
      return true;
    } catch {
      setError(errorMessage);
      return false;
    } finally {
      setSaving(false);
    }
  };

  return {
    error,
    saving,
    clearError: () => setError(null),
    create: (payload) => run(
      () => createManualComponent(project!.id, { ...payload, created_by: "ui" }),
      "No se pudo guardar el componente manual.",
    ),
    checkOverlap: (payload, signal) => {
      if (!project) {
        return Promise.resolve({
          exists: false,
          match_type: null,
          execution_id: null,
          component_id: null,
          name: null,
          version: null,
          purl: null,
          cpe: null,
        });
      }
      return checkManualComponentOverlap(project.id, payload, { signal });
    },
    update: (componentId, payload) => run(
      () => updateManualComponent(project!.id, componentId, payload),
      "No se pudo guardar el componente manual.",
    ),
    remove: (component) => run(
      () => deleteManualComponent(project!.id, component.id),
      "No se pudo eliminar el componente manual.",
    ),
    toggleEnabled: (component) => run(
      () => updateManualComponent(project!.id, component.id, { enabled: !component.enabled }),
      "No se pudo actualizar el estado del componente.",
    ),
  };
}
