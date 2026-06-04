import { AlertCircle, Check, CheckCircle2, LoaderCircle, Play, XCircle } from "lucide-react";
import { useEffect, useMemo, useState } from "react";
import { Drawer } from "../../components/drawer/Drawer";
import { useApiQuery } from "../../hooks/useApiQuery";
import { ApiError } from "../../services/apiClient";
import { listPipelineJobs, listPipelineJobStatuses, triggerPipelineRun } from "../../services/devsecopsApi";
import type {
  PipelineJobKey,
  PipelineJobRead,
  PipelineJobStatusRead,
  PipelineParameterRead,
  PipelineRunPayloadPreview,
  PipelineRunQueued,
  PipelineRunState,
} from "../../types/api";
import { type PipelineRunWatchRecord, usePipelineRunNotifications } from "./PipelineRunNotifications";
import styles from "./PipelineRunDrawer.module.css";

interface PipelineRunDrawerProps {
  onClose: () => void;
}

type ParameterValueMap = Record<string, boolean | string>;
type PipelineDrawerTab = "setup" | "status";

const parameterGroupLabels: Record<string, string> = {
  project: "Proyecto",
  execution: "Ejecución",
  ingestion: "Persistencia",
};

export function PipelineRunDrawer({ onClose }: PipelineRunDrawerProps) {
  const jobsState = useApiQuery((signal) => listPipelineJobs({ signal }));
  const jobStatusesState = useApiQuery((signal) => listPipelineJobStatuses({ signal }));
  const { latestRuns, watchRun } = usePipelineRunNotifications();
  const jobs = jobsState.data?.jobs || [];
  const [selectedJobKey, setSelectedJobKey] = useState<PipelineJobKey | null>(null);
  const [parameterValues, setParameterValues] = useState<ParameterValueMap>({});
  const [submitting, setSubmitting] = useState(false);
  const [submitError, setSubmitError] = useState<string | null>(null);
  const [queuedRun, setQueuedRun] = useState<PipelineRunQueued | null>(null);
  const [activeTab, setActiveTab] = useState<PipelineDrawerTab>("setup");

  const selectedJob = useMemo(
    () => jobs.find((job) => job.key === selectedJobKey) || jobs.find((job) => job.configured) || jobs[0] || null,
    [jobs, selectedJobKey],
  );

  useEffect(() => {
    if (!selectedJobKey && selectedJob) {
      setSelectedJobKey(selectedJob.key);
    }
  }, [selectedJob, selectedJobKey]);

  useEffect(() => {
    if (!selectedJob) return;
    setParameterValues(defaultParameterValues(selectedJob.parameters));
  }, [selectedJob?.key]);

  const payload = useMemo<PipelineRunPayloadPreview | null>(() => {
    if (!selectedJob) return null;
    return {
      job_key: selectedJob.key,
      parameters: buildPayloadParameters(selectedJob.parameters, parameterValues),
    };
  }, [parameterValues, selectedJob]);

  const toolParameters = selectedJob?.parameters.filter(isToolParameter) || [];
  const configParameters = selectedJob?.parameters.filter((parameter) => !isToolParameter(parameter)) || [];
  const canSubmit = Boolean(payload && selectedJob?.configured && !submitting);
  const jobStatuses = useMemo(
    () =>
      (jobStatusesState.data?.jobs || []).reduce<Partial<Record<PipelineJobKey, PipelineJobStatusRead>>>(
        (statuses, status) => {
          statuses[status.job_key] = status;
          return statuses;
        },
        {},
      ),
    [jobStatusesState.data],
  );

  const updateParameter = (name: string, value: boolean | string) => {
    setSubmitError(null);
    setQueuedRun(null);
    setParameterValues((current) => ({ ...current, [name]: value }));
  };

  const handleJobChange = (jobKey: PipelineJobKey) => {
    setSubmitError(null);
    setQueuedRun(null);
    setSelectedJobKey(jobKey);
  };

  const handleSubmit = async () => {
    if (!payload || !selectedJob?.configured || submitting) return;
    setSubmitting(true);
    setSubmitError(null);
    setQueuedRun(null);

    try {
      const result = await triggerPipelineRun(payload);
      setQueuedRun(result);
      if (result.queue_id !== null) {
        watchRun({
          jobKey: selectedJob.key,
          jobLabel: selectedJob.label,
          jenkinsJobName: result.jenkins_job_name,
          queueId: result.queue_id,
          queueUrl: result.queue_url,
          pollIntervalSeconds: selectedJob.status_poll_interval_seconds,
        });
      }
    } catch (reason) {
      setSubmitError(errorMessage(reason));
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <Drawer
      title="Ejecutar análisis"
      subtitle={selectedJob?.jenkins_job_name || "Jenkins pendiente de configurar"}
      icon={Play}
      tabs={[
        { id: "setup", label: "Configuración" },
        { id: "status", label: "Estado" },
      ]}
      activeTab={activeTab}
      onTabChange={(tabId) => setActiveTab(tabId as PipelineDrawerTab)}
      footer={
        <div className={styles.footer}>
          <span>{queuedRun ? "Job enviado a Jenkins." : "Payload preparado para Jenkins."}</span>
          <div className={styles.footerActions}>
            <button
              className={styles.button}
              disabled={!canSubmit}
              onClick={handleSubmit}
              type="button"
              title={selectedJob?.configured ? "Enviar job a Jenkins" : "Job no configurado"}
            >
              <Play size={14} aria-hidden="true" />
              {submitting ? "Enviando" : "Ejecutar ahora"}
            </button>
          </div>
        </div>
      }
      onClose={onClose}
    >
      {jobsState.loading ? <LoadingState /> : null}
      {jobsState.error ? <ErrorState onRetry={jobsState.reload} /> : null}
      {!jobsState.loading && !jobsState.error && selectedJob && activeTab === "setup" ? (
        <>
          <section className={styles.summaryGrid}>
            <article>
              <span>Job</span>
              <strong>{selectedJob.key}</strong>
              <small>{selectedJob.configured ? "configurado" : "sin configurar"}</small>
            </article>
            <article>
              <span>Herramientas</span>
              <strong>{toolParameters.length}</strong>
              <small>seleccionables</small>
            </article>
            <article>
              <span>Parámetros</span>
              <strong>{selectedJob.parameters.length}</strong>
              <small>enviados a Jenkins</small>
            </article>
          </section>

          <section className={styles.section}>
            <span className={styles.eyebrow}>Job de Jenkins</span>
            <div className={styles.pills}>
              <span className={selectedJob.configured ? styles.okChip : styles.warnChip}>
                {selectedJob.configured ? "listo" : "pendiente"}
              </span>
              <span className={styles.chip}>{selectedJob.jenkins_job_name || "sin nombre"}</span>
            </div>
            <div className={styles.jobGrid}>
              {jobs.map((job) => (
                <button
                  aria-pressed={selectedJob.key === job.key}
                  className={`${styles.jobCard} ${selectedJob.key === job.key ? styles.jobCardActive : ""}`}
                  disabled={!job.configured}
                  key={job.key}
                  onClick={() => handleJobChange(job.key)}
                  type="button"
                >
                  <span className={styles.jobTitle}>
                    {job.configured ? <Check size={14} aria-hidden="true" /> : <AlertCircle size={14} aria-hidden="true" />}
                    {job.label}
                  </span>
                  <small>{job.jenkins_job_name || "Sin nombre configurado"}</small>
                </button>
              ))}
            </div>
          </section>

          {toolParameters.length ? (
            <section className={styles.section}>
              <span className={styles.eyebrow}>Herramientas y estándares</span>
              <div className={styles.checkList}>
                {toolParameters.map((parameter) => (
                  <BooleanParameter
                    key={parameter.name}
                    parameter={parameter}
                    value={Boolean(parameterValues[parameter.name])}
                    onChange={(value) => updateParameter(parameter.name, value)}
                  />
                ))}
              </div>
            </section>
          ) : null}

          {configParameters.length ? (
            <section className={styles.section}>
              <span className={styles.eyebrow}>Parámetros del job</span>
              <div className={styles.fieldGrid}>
                {configParameters.map((parameter) => (
                  <ParameterField
                    key={parameter.name}
                    parameter={parameter}
                    value={parameterValues[parameter.name] ?? parameter.default}
                    onChange={(value) => updateParameter(parameter.name, value)}
                  />
                ))}
              </div>
            </section>
          ) : null}

          {submitError ? (
            <section className={`${styles.state} ${styles.stateError}`}>
              <span className={styles.eyebrow}>Jenkins</span>
              <p>{submitError}</p>
            </section>
          ) : null}

        </>
      ) : null}

      {!jobsState.loading && !jobsState.error && activeTab === "status" ? (
        <PipelineStatusTable
          jobs={jobs}
          latestRuns={latestRuns}
          jobStatuses={jobStatuses}
          loading={jobStatusesState.loading}
          error={Boolean(jobStatusesState.error)}
          onRetry={jobStatusesState.reload}
        />
      ) : null}
    </Drawer>
  );
}

function PipelineStatusTable({
  jobs,
  latestRuns,
  jobStatuses,
  loading,
  error,
  onRetry,
}: {
  jobs: PipelineJobRead[];
  latestRuns: Partial<Record<PipelineJobKey, PipelineRunWatchRecord>>;
  jobStatuses: Partial<Record<PipelineJobKey, PipelineJobStatusRead>>;
  loading: boolean;
  error: boolean;
  onRetry: () => void;
}) {
  return (
    <>
      <section className={styles.section}>
        <span className={styles.eyebrow}>Últimas ejecuciones de Jenkins</span>
      <div className={styles.statusTable} role="table" aria-label="Estado de jobs Jenkins">
        <div className={styles.statusHeader} role="row">
          <span role="columnheader">Job</span>
          <span role="columnheader">Build</span>
          <span role="columnheader">Estado</span>
          <span role="columnheader">Duración</span>
        </div>
        {jobs.map((job) => {
          const run = buildDisplayRun(latestRuns[job.key], jobStatuses[job.key]);
          return (
            <div className={styles.statusRow} role="row" key={job.key}>
              <span role="cell">
                <strong>{job.label}</strong>
                <small>{job.jenkins_job_name || "Sin configurar"}</small>
              </span>
              <span className={styles.monoCell} role="cell">
                {run?.buildNumber !== null && run?.buildNumber !== undefined ? `#${run.buildNumber}` : "-"}
              </span>
              <span role="cell">
                <StatusBadge run={run} configured={job.configured} loading={loading && !run} />
              </span>
              <span className={styles.monoCell} role="cell">
                {run?.state === "finished" && run.durationSeconds !== null
                  ? formatDurationSeconds(run.durationSeconds)
                  : "-"}
              </span>
            </div>
          );
        })}
      </div>
      </section>
      {error ? (
        <section className={styles.state}>
          <span className={styles.eyebrow}>Jenkins</span>
          <p>No se pudieron consultar las últimas ejecuciones.</p>
          <button className={styles.buttonGhost} onClick={onRetry} type="button">
            Reintentar
          </button>
        </section>
      ) : null}
    </>
  );
}

interface PipelineStatusDisplay {
  state: PipelineRunState;
  result: string | null;
  buildNumber: number | null;
  durationSeconds: number | null;
}

function StatusBadge({
  configured,
  run,
  loading,
}: {
  configured: boolean;
  run?: PipelineStatusDisplay;
  loading: boolean;
}) {
  if (!configured) {
    return (
      <span className={styles.statusMuted}>
        <AlertCircle size={14} aria-hidden="true" />
        Sin configurar
      </span>
    );
  }
  if (loading) {
    return (
      <span className={styles.statusRunning}>
        <LoaderCircle size={14} aria-hidden="true" />
        Consultando
      </span>
    );
  }
  if (!run) {
    return <span className={styles.statusMuted}>Sin ejecución</span>;
  }
  if (run.state === "queued" || run.state === "running") {
    return (
      <span className={styles.statusRunning}>
        <LoaderCircle size={14} aria-hidden="true" />
        {run.state === "queued" ? "En cola" : "En ejecución"}
      </span>
    );
  }
  if (run.state === "unknown") {
    return <span className={styles.statusMuted}>{run.buildNumber === null ? "Sin ejecución" : "Desconocido"}</span>;
  }
  if (run.result === "SUCCESS") {
    return (
      <span className={styles.statusOk}>
        <CheckCircle2 size={14} aria-hidden="true" />
        Correcto
      </span>
    );
  }
  return (
    <span className={styles.statusBad}>
      <XCircle size={14} aria-hidden="true" />
      {run.result || "Falló"}
    </span>
  );
}

function buildDisplayRun(
  watchedRun?: PipelineRunWatchRecord,
  jenkinsStatus?: PipelineJobStatusRead,
): PipelineStatusDisplay | undefined {
  if (watchedRun) {
    return {
      state: watchedRun.state,
      result: watchedRun.result,
      buildNumber: watchedRun.buildNumber,
      // El evento de notificación puede no traer duración; si falta, se usa la
      // del estado en vivo de Jenkins para no perder el dato tras finalizar.
      durationSeconds: watchedRun.durationSeconds ?? jenkinsStatus?.duration_seconds ?? null,
    };
  }
  if (jenkinsStatus) {
    return {
      state: jenkinsStatus.state,
      result: jenkinsStatus.result,
      buildNumber: jenkinsStatus.build_number,
      durationSeconds: jenkinsStatus.duration_seconds,
    };
  }
  return undefined;
}

function BooleanParameter({
  parameter,
  value,
  onChange,
}: {
  parameter: PipelineParameterRead;
  value: boolean;
  onChange: (value: boolean) => void;
}) {
  return (
    <label className={styles.checkItem}>
      <input checked={value} onChange={(event) => onChange(event.target.checked)} type="checkbox" />
      <span>
        <strong>{parameter.label}</strong>
        <small>{parameter.description}</small>
      </span>
    </label>
  );
}

function ParameterField({
  parameter,
  value,
  onChange,
}: {
  parameter: PipelineParameterRead;
  value: boolean | string;
  onChange: (value: boolean | string) => void;
}) {
  if (parameter.type === "boolean") {
    return (
      <label className={styles.switchField}>
        <span>
          <strong>{parameter.label}</strong>
          <small>{parameterGroupLabels[parameter.group] || parameter.group}</small>
        </span>
        <input checked={Boolean(value)} onChange={(event) => onChange(event.target.checked)} type="checkbox" />
      </label>
    );
  }

  if (parameter.type === "choice") {
    return (
      <label className={styles.field}>
        <span>{parameter.label}</span>
        <select value={String(value)} onChange={(event) => onChange(event.target.value)}>
          {parameter.options.map((option) => (
            <option key={option.value} value={option.value}>
              {option.label}
            </option>
          ))}
        </select>
      </label>
    );
  }

  return (
    <label className={styles.field}>
      <span>{parameter.label}</span>
      <input value={String(value)} onChange={(event) => onChange(event.target.value)} type="text" />
    </label>
  );
}

function LoadingState() {
  return (
    <section className={styles.state}>
      <span className={styles.eyebrow}>Cargando</span>
      <p>Consultando jobs configurados.</p>
    </section>
  );
}

function ErrorState({ onRetry }: { onRetry: () => void }) {
  return (
    <section className={styles.state}>
      <span className={styles.eyebrow}>Jenkins</span>
      <p>No se pudo consultar el contrato de jobs.</p>
      <button className={styles.buttonGhost} onClick={onRetry} type="button">
        Reintentar
      </button>
    </section>
  );
}

function isToolParameter(parameter: PipelineParameterRead): boolean {
  return parameter.type === "boolean" && (parameter.group === "tool" || parameter.group === "compliance");
}

function errorMessage(reason: unknown): string {
  if (reason instanceof ApiError) return reason.message;
  if (reason instanceof Error) return reason.message;
  return "No se pudo enviar el job a Jenkins.";
}

function formatDurationSeconds(value: number): string {
  const totalSeconds = Math.max(0, Math.round(value));
  const hours = Math.floor(totalSeconds / 3600);
  const minutes = Math.floor((totalSeconds % 3600) / 60);
  const seconds = totalSeconds % 60;
  if (hours > 0) return `${hours}h ${minutes}m`;
  if (minutes > 0) return `${minutes}m ${seconds}s`;
  return `${seconds}s`;
}

function defaultParameterValues(parameters: PipelineParameterRead[]): ParameterValueMap {
  return parameters.reduce<ParameterValueMap>((values, parameter) => {
    values[parameter.name] = parameter.default;
    return values;
  }, {});
}

function buildPayloadParameters(
  parameters: PipelineParameterRead[],
  values: ParameterValueMap,
): Record<string, boolean | string> {
  return parameters.reduce<Record<string, boolean | string>>((payload, parameter) => {
    payload[parameter.name] = values[parameter.name] ?? parameter.default;
    return payload;
  }, {});
}
