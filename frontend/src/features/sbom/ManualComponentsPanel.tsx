import { CheckCircle2, Pencil, Plus, Trash2, XCircle } from "lucide-react";
import { useMemo, useState } from "react";
import type {
  ManualComponentPayload,
  ManualComponentRead,
  ProjectRead,
} from "../../types/api";
import { useManualComponentActions } from "./hooks/useManualComponentActions";
import { useManualComponentOverlaps } from "./hooks/useManualComponentOverlaps";
import { formatComponentRole, formatComponentVersion } from "./lib/sbomSelectors";
import { ManualComponentOverlapIndicator } from "./ManualComponentOverlapIndicator";
import { ManualComponentModal } from "./ManualComponentModal";
import styles from "./ManualComponentsPanel.module.css";

interface ManualComponentsPanelProps {
  components: ManualComponentRead[];
  loading: boolean;
  project: ProjectRead | null;
  onChanged: () => void;
}

const emptyForm: ManualComponentPayload = {
  name: "",
  version: "",
  purl: "",
  cpe: "",
  component_role: "product_dependency",
  included_in_product_build: true,
  included_in_runtime_artifact: true,
  notes: "",
  enabled: true,
};

export function ManualComponentsPanel({
  components,
  loading,
  project,
  onChanged,
}: ManualComponentsPanelProps) {
  const [formOpen, setFormOpen] = useState(false);
  const [editingId, setEditingId] = useState<string | null>(null);
  const [modalInitialValue, setModalInitialValue] = useState<ManualComponentPayload>(emptyForm);
  const manualActions = useManualComponentActions(project, onChanged);
  const overlaps = useManualComponentOverlaps(project, components);
  const activeCount = useMemo(() => components.filter((component) => component.enabled).length, [components]);

  const startCreate = () => {
    setEditingId(null);
    setModalInitialValue(emptyForm);
    manualActions.clearError();
    setFormOpen(true);
  };

  const startEdit = (component: ManualComponentRead) => {
    setEditingId(component.id);
    setModalInitialValue({
      name: component.name,
      version: component.version || "",
      purl: component.purl || "",
      cpe: component.cpe || "",
      component_role: component.component_role,
      included_in_product_build: component.included_in_product_build,
      included_in_runtime_artifact: component.included_in_runtime_artifact,
      notes: component.notes || "",
      enabled: component.enabled,
    });
    manualActions.clearError();
    setFormOpen(true);
  };

  const closeForm = () => {
    setFormOpen(false);
    setEditingId(null);
    manualActions.clearError();
  };

  const save = async (form: ManualComponentPayload) => {
    const payload = normalizePayload(form);
    const saved = editingId
      ? await manualActions.update(editingId, payload)
      : await manualActions.create(payload);
    if (saved) {
      closeForm();
    }
  };

  const remove = async (component: ManualComponentRead) => {
    await manualActions.remove(component);
  };

  const toggleEnabled = async (component: ManualComponentRead) => {
    await manualActions.toggleEnabled(component);
  };

  return (
    <article className={styles.panel}>
      <div className={styles.panelHead}>
        <div>
          <span className={styles.eyebrow}>Vendor manifest</span>
          <h2>Catalogo manual</h2>
        </div>
        <button className={styles.iconButton} type="button" disabled={!project} onClick={startCreate}>
          <Plus size={14} aria-hidden="true" />
          Anadir
        </button>
      </div>

      <p className={styles.help}>
        {activeCount} componentes activos se exportan a CycloneDX para Grype y monitorizacion mensual.
      </p>
      {loading ? <p className={styles.note}>Cargando catalogo...</p> : null}
      {manualActions.error ? <p className={styles.error}>{manualActions.error}</p> : null}

      {formOpen ? (
        <ManualComponentModal
          initialValue={modalInitialValue}
          mode={editingId ? "edit" : "create"}
          saving={manualActions.saving}
          onCheckOverlap={manualActions.checkOverlap}
          onClose={closeForm}
          onSave={save}
        />
      ) : null}

      <div className={styles.list}>
        {components.length === 0 && !loading ? <p className={styles.note}>Sin componentes manuales.</p> : null}
        {components.map((component) => (
          <article className={!component.enabled ? styles.disabledItem : ""} key={component.id}>
            <div>
              <strong>{component.name}</strong>
              <span>{formatComponentVersion(component.version, 24)} - {formatComponentRole(component.component_role)}</span>
            </div>
            <div className={styles.rowActions}>
              <ManualComponentOverlapIndicator overlap={overlaps[component.id]} />
              <button
                type="button"
                className={component.enabled ? styles.disableButton : styles.enableButton}
                onClick={() => toggleEnabled(component)}
                title={component.enabled ? "Desactivar" : "Activar"}
              >
                {component.enabled ? <XCircle size={14} aria-hidden="true" /> : <CheckCircle2 size={14} aria-hidden="true" />}
              </button>
              <button type="button" onClick={() => startEdit(component)} title="Editar">
                <Pencil size={13} aria-hidden="true" />
              </button>
              <button type="button" onClick={() => remove(component)} title="Eliminar">
                <Trash2 size={13} aria-hidden="true" />
              </button>
            </div>
          </article>
        ))}
      </div>
    </article>
  );
}

function normalizePayload(form: ManualComponentPayload): ManualComponentPayload {
  return {
    ...form,
    name: form.name.trim(),
    version: clean(form.version),
    purl: clean(form.purl),
    cpe: clean(form.cpe),
    notes: clean(form.notes),
  };
}

function clean(value: string | null | undefined): string | null {
  const normalized = (value || "").trim();
  return normalized || null;
}
