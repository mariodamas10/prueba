export type PipelineJobKey = "general" | "monitoring";
export type PipelineParameterType = "boolean" | "string" | "choice";
export type PipelineParameterGroup = "project" | "tool" | "compliance" | "execution" | "ingestion";

export interface PipelineParameterOption {
  value: string;
  label: string;
}

export interface PipelineParameterRead {
  name: string;
  label: string;
  description: string;
  type: PipelineParameterType;
  group: PipelineParameterGroup;
  default: boolean | string;
  options: PipelineParameterOption[];
}

export interface PipelineJobRead {
  key: PipelineJobKey;
  label: string;
  description: string;
  jenkins_job_name: string | null;
  configured: boolean;
  status_poll_interval_seconds: number;
  parameters: PipelineParameterRead[];
}

export interface PipelineJobsRead {
  jobs: PipelineJobRead[];
}

export interface PipelineJobStatusRead {
  job_key: PipelineJobKey;
  jenkins_job_name: string | null;
  configured: boolean;
  state: PipelineRunState;
  result: string | null;
  build_number: number | null;
  build_url: string | null;
  duration_seconds: number | null;
  message: string;
}

export interface PipelineJobStatusesRead {
  jobs: PipelineJobStatusRead[];
}

export interface PipelineRunPayloadPreview {
  job_key: PipelineJobKey;
  parameters: Record<string, boolean | string>;
}

export type PipelineRunCreate = PipelineRunPayloadPreview;

export interface PipelineRunQueued {
  job_key: PipelineJobKey;
  jenkins_job_name: string;
  queue_id: number | null;
  queue_url: string | null;
  status_code: number;
  message: string;
}

export type PipelineRunState = "queued" | "running" | "finished" | "canceled" | "unknown";

export interface PipelineRunStatusRead {
  state: PipelineRunState;
  result: string | null;
  build_number: number | null;
  build_url: string | null;
  duration_seconds: number | null;
  queue_id: number | null;
  queue_url: string | null;
  message: string;
}
