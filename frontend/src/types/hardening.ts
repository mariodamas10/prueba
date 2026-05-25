import type { UUID } from "./common";

export interface HardeningResultRead {
  id: UUID;
  tool_name: string;
  binary_path: string;
  arch: string;
  nx: boolean;
  pie: boolean;
  relro: string;
  canary: boolean;
  fortify_source: boolean;
  stripped: boolean;
  passed: boolean;
}

export interface HardeningControlSummary {
  passing: number;
  total: number;
  percent: number;
}

export interface HardeningSummary {
  total_binaries: number;
  passed: number;
  failed: number;
  score: number;
  controls: Record<string, HardeningControlSummary>;
  tools: string[];
  architectures: string[];
}

export interface HardeningFilters {
  binary?: string;
  passed?: boolean;
  page?: number;
  page_size?: number;
}
