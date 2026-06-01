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
  parameters: PipelineParameterRead[];
}

export interface PipelineJobsRead {
  jobs: PipelineJobRead[];
}

export interface PipelineRunPayloadPreview {
  job_key: PipelineJobKey;
  parameters: Record<string, boolean | string>;
}

export type PipelineRunCreate = PipelineRunPayloadPreview;

export interface PipelineRunQueued {
  job_key: PipelineJobKey;
  jenkins_job_name: string;
  queue_url: string | null;
  status_code: number;
  message: string;
}
