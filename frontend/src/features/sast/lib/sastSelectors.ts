import type { SastFindingLocationRead, SastFindingRead } from "../../../types/api";
import { compactPath } from "../../../utils/format";

export function getTopCwes(findings: SastFindingRead[]) {
  const counts = new Map<string, number>();
  findings.forEach((finding) => {
    const rawCwes = finding.cwe_ids?.trim();
    const values = rawCwes ? rawCwes.split(/[,\s]+/).filter(Boolean) : ["Sin CWE"];
    values.forEach((value) => {
      const normalized = value.replace("EXTERNAL/CWE/", "");
      counts.set(normalized, (counts.get(normalized) || 0) + 1);
    });
  });

  return Array.from(counts.entries())
    .map(([label, value]) => ({ label, value }))
    .sort((a, b) => b.value - a.value)
    .slice(0, 6);
}

export function getTopFiles(findings: SastFindingRead[]) {
  const counts = new Map<string, number>();
  findings.forEach((finding) => {
    finding.locations.forEach((location) => counts.set(location.file_path, (counts.get(location.file_path) || 0) + 1));
  });

  return Array.from(counts.entries())
    .map(([label, value]) => ({ label: compactPath(label, 2), value, sub: label }))
    .sort((a, b) => b.value - a.value)
    .slice(0, 6);
}

export function buildSastSparkline(current: number): number[] {
  return Array.from({ length: 14 }, (_, index) => Math.max(0, Math.round(current * (1.18 - index * 0.014))));
}

export function formatLineRange(location: SastFindingLocationRead): string {
  const start = `L${location.start_line}${location.start_column ? `:${location.start_column}` : ""}`;
  if (!location.end_line) return start;
  return `${start} - L${location.end_line}${location.end_column ? `:${location.end_column}` : ""}`;
}
