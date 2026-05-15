import { Check, Pencil, Plus, Save, Trash2, X } from "lucide-react";
import { useMemo, useState } from "react";
import {
  createManualComponent,
  deleteManualComponent,
  updateManualComponent,
} from "../../services/devsecopsApi";
import type {
  ComponentRole,
  ManualComponentPayload,
  ManualComponentRead,
  ProjectRead,
} from "../../types/api";
import { formatComponentRole, formatComponentVersion } from "./lib/sbomSelectors";
import styles from "./ManualComponentsPanel.module.css";

interface ManualComponentsPanelProps {
  components: ManualComponentRead[];
  loading: boolean;
  project: ProjectRead | null;
  onChanged: () => void;
}

const roleOptions: ComponentRole[] = [
  "product_dependency",
  "runtime_dependency",
  "optional_dependency",
  "dev_dependency",
  "transitive_dependency",
  "build_tool",
  "unknown",
];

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
  const [form, setForm] = useState<ManualComponentPayload>(emptyForm);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const activeCount = useMemo(() => components.filter((component) => component.enabled).length, [components]);
  const exportUrl = project ? `/api/v1/projects/by-name/${encodeURIComponent(project.name)}/manual-components/cyclonedx` : "";

  const startCreate = () => {
    setEditingId(null);
    setForm(emptyForm);
    setError(null);
    setFormOpen(true);
  };

  const startEdit = (component: ManualComponentRead) => {
    setEditingId(component.id);
    setForm({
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
    setError(null);
    setFormOpen(true);
  };

  const closeForm = () => {
    setFormOpen(false);
    setEditingId(null);
    setError(null);
  };

  const save = async () => {
    if (!project || saving) return;
    setSaving(true);
    setError(null);
    try {
      const payload = normalizePayload(form);
      if (editingId) {
        await updateManualComponent(project.id, editingId, payload);
      } else {
        await createManualComponent(project.id, { ...payload, created_by: "ui" });
      }
      closeForm();
      onChanged();
    } catch {
      setError("No se pudo guardar el componente manual.");
    } finally {
      setSaving(false);
    }
  };

  const remove = async (component: ManualComponentRead) => {
    if (!project || saving) return;
    setSaving(true);
    setError(null);
    try {
      await deleteManualComponent(project.id, component.id);
      onChanged();
    } catch {
      setError("No se pudo eliminar el componente manual.");
    } finally {
      setSaving(false);
    }
  };

  const toggleEnabled = async (component: ManualComponentRead) => {
    if (!project || saving) return;
    setSaving(true);
    setError(null);
    try {
      await updateManualComponent(project.id, component.id, { enabled: !component.enabled });
      onChanged();
    } catch {
      setError("No se pudo actualizar el estado del componente.");
    } finally {
      setSaving(false);
    }
  };

  return (
    <article className={styles.panel}>
      <div className={styles.panelHead}>
        <div>
          <span className={styles.eyebrow}>Vendor manifest</span>
          <h2>Catálogo manual</h2>
        </div>
        <button className={styles.iconButton} type="button" disabled={!project} onClick={startCreate}>
          <Plus size={14} aria-hidden="true" />
          Añadir
        </button>
      </div>

      <p className={styles.help}>
        {activeCount} componentes activos se exportan a CycloneDX para Grype y monitorización mensual.
      </p>
      {exportUrl ? <code className={styles.exportUrl}>{exportUrl}</code> : null}
      {loading ? <p className={styles.note}>Cargando catálogo...</p> : null}
      {error ? <p className={styles.error}>{error}</p> : null}

      {formOpen ? (
        <div className={styles.form}>
          <label>
            <span>Nombre</span>
            <input
              value={form.name}
              onChange={(event) => setForm({ ...form, name: event.target.value })}
              placeholder="sqlite"
            />
          </label>
          <label>
            <span>Version</span>
            <input
              value={form.version || ""}
              onChange={(event) => setForm({ ...form, version: event.target.value })}
              placeholder="3.39.1"
            />
          </label>
          <label>
            <span>pURL</span>
            <input
              value={form.purl || ""}
              onChange={(event) => setForm({ ...form, purl: event.target.value })}
              placeholder="pkg:generic/sqlite@3.39.1"
            />
          </label>
          <label>
            <span>CPE</span>
            <input
              value={form.cpe || ""}
              onChange={(event) => setForm({ ...form, cpe: event.target.value })}
              placeholder="cpe:2.3:a:sqlite:sqlite:3.39.1:*:*:*:*:*:*:*"
            />
          </label>
          <label>
            <span>Rol</span>
            <select
              value={form.component_role}
              onChange={(event) => setForm({ ...form, component_role: event.target.value as ComponentRole })}
            >
              {roleOptions.map((role) => (
                <option key={role} value={role}>{formatComponentRole(role)}</option>
              ))}
            </select>
          </label>
          <label>
            <span>Notas</span>
            <input
              value={form.notes || ""}
              onChange={(event) => setForm({ ...form, notes: event.target.value })}
              placeholder="Justificación o evidencia"
            />
          </label>
          <div className={styles.checks}>
            <label>
              <input
                type="checkbox"
                checked={form.included_in_product_build}
                onChange={(event) => setForm({ ...form, included_in_product_build: event.target.checked })}
              />
              Build
            </label>
            <label>
              <input
                type="checkbox"
                checked={form.included_in_runtime_artifact}
                onChange={(event) => setForm({ ...form, included_in_runtime_artifact: event.target.checked })}
              />
              Runtime
            </label>
            <label>
              <input
                type="checkbox"
                checked={form.enabled}
                onChange={(event) => setForm({ ...form, enabled: event.target.checked })}
              />
              Activo
            </label>
          </div>
          <div className={styles.formActions}>
            <button type="button" className={styles.ghostButton} onClick={closeForm}>
              <X size={14} aria-hidden="true" />
              Cancelar
            </button>
            <button type="button" className={styles.primaryButton} disabled={saving || !form.name.trim()} onClick={save}>
              <Save size={14} aria-hidden="true" />
              Guardar
            </button>
          </div>
        </div>
      ) : null}

      <div className={styles.list}>
        {components.length === 0 && !loading ? <p className={styles.note}>Sin componentes manuales.</p> : null}
        {components.map((component) => (
          <article className={!component.enabled ? styles.disabledItem : ""} key={component.id}>
            <div>
              <strong>{component.name}</strong>
              <span>{formatComponentVersion(component.version, 24)} · {formatComponentRole(component.component_role)}</span>
            </div>
            <div className={styles.rowActions}>
              <button type="button" onClick={() => toggleEnabled(component)} title={component.enabled ? "Desactivar" : "Activar"}>
                <Check size={13} aria-hidden="true" />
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
