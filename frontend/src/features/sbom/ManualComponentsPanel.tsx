import { CheckCircle2, ChevronLeft, ChevronRight, Pencil, Plus, Trash2, XCircle } from "lucide-react";
import { useMemo, useState } from "react";
import { EmptyState } from "../../components/ui/EmptyState";
import type {
  ComponentFilters,
  ManualComponentPayload,
  ManualComponentRead,
  ProjectRead,
} from "../../types/api";
import { formatNumber } from "../../utils/format";
import { useManualComponentActions } from "./hooks/useManualComponentActions";
import { useManualComponentOverlaps } from "./hooks/useManualComponentOverlaps";
import { formatComponentRole, formatComponentVersion } from "./lib/sbomSelectors";
import { ManualComponentOverlapIndicator } from "./ManualComponentOverlapIndicator";
import { ManualComponentModal } from "./ManualComponentModal";
import styles from "./ManualComponentsPanel.module.css";
import tableStyles from "./SbomComponentsTable.module.css";

interface ManualComponentsPanelProps {
  components: ManualComponentRead[];
  filters: ComponentFilters;
  loading: boolean;
  project: ProjectRead | null;
  onChanged: () => void;
  onFiltersChange: (filters: ComponentFilters) => void;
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
  filters,
  loading,
  project,
  onChanged,
  onFiltersChange,
}: ManualComponentsPanelProps) {
  const [formOpen, setFormOpen] = useState(false);
  const [editingId, setEditingId] = useState<string | null>(null);
  const [modalInitialValue, setModalInitialValue] = useState<ManualComponentPayload>(emptyForm);
  const manualActions = useManualComponentActions(project, onChanged);
  const overlaps = useManualComponentOverlaps(project, components);
  const activeCount = useMemo(() => components.filter((component) => component.enabled).length, [components]);
  const filteredComponents = useMemo(
    () => filterManualComponents(components, filters),
    [components, filters],
  );
  const pageSize = filters.page_size || 10;
  const totalPages = Math.max(1, Math.ceil(filteredComponents.length / pageSize));
  const currentPage = Math.min(filters.page || 1, totalPages);
  const visibleComponents = filteredComponents.slice((currentPage - 1) * pageSize, currentPage * pageSize);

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
      {loading ? <p className={styles.note}>Cargando catálogo...</p> : null}
      {manualActions.error ? <p className={styles.error}>{manualActions.error}</p> : null}

      {formOpen ? (
        <ManualComponentModal
          existingComponents={components}
          excludeComponentId={editingId}
          initialValue={modalInitialValue}
          mode={editingId ? "edit" : "create"}
          saving={manualActions.saving}
          onCheckOverlap={manualActions.checkOverlap}
          onClose={closeForm}
          onSave={save}
        />
      ) : null}

      {!loading && components.length === 0 ? (
        <EmptyState title="Sin componentes manuales" detail="Aun no hay entradas en el catalogo manual." />
      ) : null}

      {!loading && components.length > 0 && filteredComponents.length === 0 ? (
        <EmptyState title="Sin componentes" detail="No hay componentes manuales para los filtros seleccionados." />
      ) : null}

      {filteredComponents.length > 0 ? (
        <section className={tableStyles.panel}>
          <div className={tableStyles.header}>
            <div>
              <strong>{formatNumber(filteredComponents.length)} componentes manuales</strong>
              <span>Pagina {currentPage} de {totalPages}</span>
            </div>
            <div className={tableStyles.pagination}>
              <button
                type="button"
                disabled={currentPage <= 1}
                onClick={() => onFiltersChange({ ...filters, page: currentPage - 1 })}
              >
                <ChevronLeft size={16} aria-hidden="true" />
              </button>
              <button
                type="button"
                disabled={currentPage >= totalPages}
                onClick={() => onFiltersChange({ ...filters, page: currentPage + 1 })}
              >
                <ChevronRight size={16} aria-hidden="true" />
              </button>
            </div>
          </div>

          <div className={`${tableStyles.table} ${styles.manualTable}`} role="table" aria-label="Catalogo manual SBOM">
            <div className={`${tableStyles.row} ${tableStyles.headRow} ${styles.manualRow}`} role="row">
              <span>Componente</span>
              <span>Version</span>
              <span>Rol</span>
              <span>PURL</span>
              <span>CPE</span>
              <span>Estado</span>
              <span>Acciones</span>
            </div>
            {visibleComponents.map((component) => (
              <article
                className={`${tableStyles.row} ${styles.manualRow} ${!component.enabled ? styles.disabledItem : ""}`}
                key={component.id}
                role="row"
              >
                <span className={tableStyles.component}>
                  <strong>{component.name}</strong>
                  <ManualComponentOverlapIndicator overlap={overlaps[component.id]} />
                </span>
                <span className={tableStyles.mono} title={formatComponentVersion(component.version, 80)}>
                  {formatComponentVersion(component.version)}
                </span>
                <span>
                  <b className={tableStyles.chip}>{formatComponentRole(component.component_role)}</b>
                </span>
                <span className={tableStyles.identifier} title={component.purl || "-"}>
                  {component.purl || "-"}
                </span>
                <span className={tableStyles.identifier} title={component.cpe || "-"}>
                  {component.cpe || "-"}
                </span>
                <span className={component.enabled ? styles.enabledLabel : tableStyles.muted}>
                  {component.enabled ? "Activo" : "Inactivo"}
                </span>
                <span className={styles.rowActions}>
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
                </span>
              </article>
            ))}
          </div>
        </section>
      ) : null}
    </article>
  );
}

function filterManualComponents(
  components: ManualComponentRead[],
  filters: ComponentFilters,
): ManualComponentRead[] {
  const name = normalizeFilter(filters.name);
  const identifier = normalizeFilter(filters.purl);
  const role = filters.component_role || "";

  return components.filter((component) => {
    if (name && !`${component.name} ${component.version || ""}`.toLowerCase().includes(name)) {
      return false;
    }
    if (
      identifier &&
      !`${component.purl || ""} ${component.cpe || ""}`.toLowerCase().includes(identifier)
    ) {
      return false;
    }
    if (role && component.component_role !== role) {
      return false;
    }
    return true;
  });
}

function normalizeFilter(value: string | null | undefined): string {
  return (value || "").trim().toLowerCase();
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
