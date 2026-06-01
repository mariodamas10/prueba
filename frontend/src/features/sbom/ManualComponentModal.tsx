import { Save, X } from "lucide-react";
import { useEffect, useId, useMemo, useRef, useState } from "react";
import type {
  ComponentRole,
  ManualComponentOverlap,
  ManualComponentPayload,
  ManualComponentRead,
} from "../../types/api";
import { componentRoleOptions } from "./lib/sbomDomain";
import {
  findManualComponentDuplicate,
  type ManualComponentDuplicate,
} from "./lib/manualComponentIdentity";
import styles from "./ManualComponentModal.module.css";

interface ManualComponentModalProps {
  existingComponents?: ManualComponentRead[];
  excludeComponentId?: string | null;
  initialValue: ManualComponentPayload;
  mode: "create" | "edit";
  saving: boolean;
  onCheckOverlap?: (payload: ManualComponentPayload, signal?: AbortSignal) => Promise<ManualComponentOverlap>;
  onClose: () => void;
  onSave: (payload: ManualComponentPayload) => void;
}

export function ManualComponentModal({
  existingComponents = [],
  excludeComponentId = null,
  initialValue,
  mode,
  saving,
  onCheckOverlap,
  onClose,
  onSave,
}: ManualComponentModalProps) {
  const [form, setForm] = useState<ManualComponentPayload>(initialValue);
  const [overlap, setOverlap] = useState<ManualComponentOverlap | null>(null);
  const [checkingOverlap, setCheckingOverlap] = useState(false);
  const titleId = useId();
  const modalRef = useRef<HTMLElement | null>(null);
  const manualDuplicate = useMemo(
    () => findManualComponentDuplicate(form, existingComponents, excludeComponentId),
    [excludeComponentId, existingComponents, form],
  );

  useEffect(() => {
    setForm(initialValue);
    setOverlap(null);
  }, [initialValue]);

  useEffect(() => {
    if (!onCheckOverlap || !form.name.trim()) {
      setOverlap(null);
      return;
    }

    const controller = new AbortController();
    const timeout = window.setTimeout(() => {
      setCheckingOverlap(true);
      onCheckOverlap(form, controller.signal)
        .then(setOverlap)
        .catch((reason: unknown) => {
          if (!(reason instanceof DOMException && reason.name === "AbortError")) {
            setOverlap(null);
          }
        })
        .finally(() => setCheckingOverlap(false));
    }, 450);

    return () => {
      window.clearTimeout(timeout);
      controller.abort();
    };
  }, [form, onCheckOverlap]);

  useEffect(() => {
    const handleKeyDown = (event: KeyboardEvent) => {
      if (event.key === "Escape") {
        event.preventDefault();
        onClose();
        return;
      }
      if (event.key !== "Tab" || !modalRef.current) return;

      const focusable = getFocusableElements(modalRef.current);
      if (focusable.length === 0) return;
      const first = focusable[0];
      const last = focusable[focusable.length - 1];

      if (event.shiftKey && document.activeElement === first) {
        event.preventDefault();
        last.focus();
      } else if (!event.shiftKey && document.activeElement === last) {
        event.preventDefault();
        first.focus();
      }
    };

    document.addEventListener("keydown", handleKeyDown);
    return () => document.removeEventListener("keydown", handleKeyDown);
  }, [onClose]);

  return (
    <div className={styles.backdrop} role="presentation" onMouseDown={onClose}>
      <section
        className={styles.modal}
        ref={modalRef}
        role="dialog"
        aria-modal="true"
        aria-labelledby={titleId}
        onMouseDown={(event) => event.stopPropagation()}
      >
        <header className={styles.header}>
          <div>
            <span>Vendor manifest</span>
            <h2 id={titleId}>
              {mode === "edit" ? "Editar componente manual" : "Añadir componente manual"}
            </h2>
          </div>
          <button type="button" className={styles.iconButton} onClick={onClose} aria-label="Cerrar">
            <X size={15} aria-hidden="true" />
          </button>
        </header>

        <div className={styles.form}>
          <label>
            <span>Nombre</span>
            <input
              autoFocus
              value={form.name}
              onChange={(event) => setForm({ ...form, name: event.target.value })}
              placeholder="sqlite"
            />
          </label>
          <label>
            <span>Versión</span>
            <input
              value={form.version || ""}
              onChange={(event) => setForm({ ...form, version: event.target.value })}
              placeholder="3.39.1"
            />
          </label>
          <label className={styles.wide}>
            <span>pURL</span>
            <input
              value={form.purl || ""}
              onChange={(event) => setForm({ ...form, purl: event.target.value })}
              placeholder="pkg:generic/sqlite@3.39.1"
            />
          </label>
          <label className={styles.wide}>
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
              {componentRoleOptions.map((role) => (
                <option key={role.value} value={role.value}>{role.label}</option>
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

          {checkingOverlap ? (
            <p className={styles.overlapNote}>Comprobando inventario de la última ejecución...</p>
          ) : overlap?.exists ? (
            <div className={styles.overlapWarning} role="status">
              <strong>Ya existe en el inventario de la última ejecución.</strong>
              <span>
                Coincidencia por {formatMatchType(overlap.match_type)}: {overlap.name}
                {overlap.version ? ` ${overlap.version}` : ""}. Puedes mantenerlo manualmente si quieres
                forzar su monitorización futura.
              </span>
            </div>
          ) : null}

          {manualDuplicate ? (
            <div className={styles.overlapWarning} role="status">
              <strong>Ya existe en el catálogo manual.</strong>
              <span>
                Coincidencia por {formatManualMatchType(manualDuplicate.matchType)}: {manualDuplicate.component.name}
                {manualDuplicate.component.version ? ` ${manualDuplicate.component.version}` : ""}.
                Edita el componente existente para evitar duplicados en el manifiesto manual.
              </span>
            </div>
          ) : null}
        </div>

        <footer className={styles.actions}>
          <button type="button" className={styles.ghostButton} onClick={onClose}>
            <X size={14} aria-hidden="true" />
            Cancelar
          </button>
          <button
            type="button"
            className={styles.primaryButton}
            disabled={saving || !form.name.trim() || Boolean(manualDuplicate)}
            onClick={() => onSave(form)}
          >
            <Save size={14} aria-hidden="true" />
            Guardar
          </button>
        </footer>
      </section>
    </div>
  );
}

function formatMatchType(matchType: ManualComponentOverlap["match_type"]): string {
  if (matchType === "purl") return "pURL";
  if (matchType === "cpe") return "CPE";
  if (matchType === "name_version") return "nombre y versión";
  return "identidad";
}

function formatManualMatchType(matchType: ManualComponentDuplicate["matchType"]): string {
  if (matchType === "purl") return "pURL";
  if (matchType === "cpe") return "CPE";
  return "nombre y versión";
}

function getFocusableElements(container: HTMLElement): HTMLElement[] {
  return Array.from(
    container.querySelectorAll<HTMLElement>(
      "button, [href], input, select, textarea, [tabindex]:not([tabindex='-1'])",
    ),
  ).filter((element) => !element.hasAttribute("disabled") && element.tabIndex !== -1);
}
