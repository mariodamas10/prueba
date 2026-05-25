import type { UUID } from "./common";

export interface FuzzingResultRead {
  id: UUID;
  tool_name: string;
  harness_name: string;
  corpus_count: number;
  persistent_corpus_used: boolean;
  persistent_synced: boolean;
  execs_total: number;
  execs_per_sec: number | null;
  coverage_units: number | null;
  peak_rss_mb: number | null;
  status: string;
  crash_count: number;
}

export interface FuzzingCrashRead {
  id: UUID;
  fuzzing_result_id: UUID;
  harness_name: string;
  tool_name: string;
  signal: string | null;
  sanitizer: string | null;
  crash_type: string;
  stacktrace_hash: string | null;
  status: string;
}

export interface FuzzingTrendPoint {
  date: string;
  execution_id: UUID;
  build_number: number | null;
  harnesses: number;
  crashes: number;
  coverage_units: number;
  corpus_count: number;
  execs_total: number;
}

export interface FuzzingSummary {
  total_harnesses: number;
  successful_harnesses: number;
  failed_harnesses: number;
  total_crashes: number;
  total_execs: number;
  average_execs_per_sec: number | null;
  total_corpus: number;
  total_coverage_units: number;
  peak_rss_mb: number | null;
  persistent_synced: number;
  tools: string[];
  status_counts: Record<string, number>;
  top_harnesses: FuzzingResultRead[];
  trend: FuzzingTrendPoint[];
}

export interface FuzzingFilters {
  harness?: string;
  status?: string;
  page?: number;
  page_size?: number;
}
