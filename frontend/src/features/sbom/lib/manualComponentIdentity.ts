import type { ManualComponentPayload, ManualComponentRead } from "../../../types/api";

export type ManualComponentIdentityType = "purl" | "cpe" | "name_version";

export interface ManualComponentIdentity {
  type: ManualComponentIdentityType;
  value: string;
}

export interface ManualComponentDuplicate {
  component: ManualComponentRead;
  matchType: ManualComponentIdentityType;
}

export function findManualComponentDuplicate(
  payload: ManualComponentPayload,
  components: ManualComponentRead[],
  excludeComponentId: string | null,
): ManualComponentDuplicate | null {
  const candidate = buildManualComponentIdentity(payload);
  if (!candidate) return null;

  for (const component of components) {
    if (component.id === excludeComponentId) continue;
    const existing = buildManualComponentIdentity(component);
    if (existing && existing.type === candidate.type && existing.value === candidate.value) {
      return { component, matchType: candidate.type };
    }
  }
  return null;
}

export function buildManualComponentIdentity(
  component: ManualComponentPayload | ManualComponentRead,
): ManualComponentIdentity | null {
  const purl = normalizePurl(component.purl);
  if (purl) return { type: "purl", value: purl };

  const cpe = normalizeCpe(component.cpe);
  if (cpe) return { type: "cpe", value: cpe };

  const name = normalizeName(component.name);
  if (!name) return null;
  return { type: "name_version", value: `${name}@${normalizeOptional(component.version) || "unknown"}` };
}

function normalizeName(value: string | null | undefined): string {
  return String(value || "").split(/\s+/).filter(Boolean).join(" ").toLowerCase();
}

function normalizeOptional(value: string | null | undefined): string | null {
  const normalized = String(value || "").trim();
  return normalized || null;
}

function normalizePurl(value: string | null | undefined): string | null {
  const normalized = normalizeOptional(value);
  if (!normalized) return null;
  return normalized
    .replace(/^['"]|['"]$/g, "")
    .toLowerCase()
    .split("?", 1)[0]
    .split("#", 1)[0]
    .replace(/[ .;,]+$/g, "") || null;
}

function normalizeCpe(value: string | null | undefined): string | null {
  const normalized = normalizeOptional(value);
  if (!normalized) return null;
  return normalized.replace(/^['"]|['"]$/g, "").toLowerCase().replace(/[ .;,]+$/g, "") || null;
}
