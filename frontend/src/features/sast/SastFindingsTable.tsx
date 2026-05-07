import { ChevronLeft, ChevronRight } from "lucide-react";
import { EmptyState } from "../../components/ui/EmptyState";
import { SeverityPill } from "../../components/ui/SeverityPill";
import { StatusPill } from "../../components/ui/StatusPill";
import type { Page, SastFindingRead } from "../../types/api";
import { compactPath, formatNumber } from "../../utils/format";

interface SastFindingsTableProps {
  page: Page<SastFindingRead>;
  onPageChange: (page: number) => void;
}

export function SastFindingsTable({ page, onPageChange }: SastFindingsTableProps) {
  const totalPages = Math.max(1, Math.ceil(page.total / page.page_size));

  if (page.items.length === 0) {
    return <EmptyState title="Sin hallazgos SAST" detail="No hay resultados para los filtros seleccionados." />;
  }

  return (
    <section className="table-panel">
      <div className="table-panel__header">
        <div>
          <strong>{formatNumber(page.total)} hallazgos</strong>
          <span>
            Página {page.page} de {totalPages}
          </span>
        </div>
        <div className="pagination">
          <button type="button" disabled={page.page <= 1} onClick={() => onPageChange(page.page - 1)}>
            <ChevronLeft size={16} aria-hidden="true" />
          </button>
          <button type="button" disabled={page.page >= totalPages} onClick={() => onPageChange(page.page + 1)}>
            <ChevronRight size={16} aria-hidden="true" />
          </button>
        </div>
      </div>

      <div className="findings-table" role="table" aria-label="Hallazgos SAST">
        <div className="findings-table__row findings-table__row--head" role="row">
          <span>Severidad</span>
          <span>Regla</span>
          <span>Mensaje</span>
          <span>Localización</span>
          <span>Tool</span>
          <span>Estado</span>
        </div>
        {page.items.map((finding) => {
          const location = finding.locations[0];
          return (
            <article className="findings-table__row" key={finding.id} role="row">
              <span>
                <SeverityPill severity={finding.severity} />
              </span>
              <span className="mono">{finding.rule_id}</span>
              <span className="finding-message">
                <strong>{finding.rule_name}</strong>
                <small>{finding.message}</small>
              </span>
              <span className="finding-location">
                {location ? (
                  <>
                    <strong title={location.file_path}>{compactPath(location.file_path)}</strong>
                    <small>
                      L{location.start_line}
                      {location.start_column ? `:${location.start_column}` : ""}
                    </small>
                  </>
                ) : (
                  "-"
                )}
              </span>
              <span className="mono">{finding.tool_name}</span>
              <span>
                <StatusPill status={finding.status} />
              </span>
            </article>
          );
        })}
      </div>
    </section>
  );
}
