export type AppRoute =
  | "overview"
  | "secrets"
  | "sast"
  | "sbom"
  | "sca"
  | "fuzzing"
  | "hardening"
  | "monitor"
  | "audit";

export function routeFromHash(hash = window.location.hash): AppRoute {
  if (hash === "#/secrets") return "secrets";
  if (hash === "#/sast") return "sast";
  if (hash === "#/sbom") return "sbom";
  if (hash === "#/sca") return "sca";
  if (hash === "#/fuzzing") return "fuzzing";
  if (hash === "#/hardening") return "hardening";
  if (hash === "#/monitor") return "monitor";
  if (hash === "#/audit") return "audit";
  return "overview";
}

export function hashFromRoute(route: AppRoute): string {
  if (route === "secrets") return "#/secrets";
  if (route === "sast") return "#/sast";
  if (route === "sbom") return "#/sbom";
  if (route === "sca") return "#/sca";
  if (route === "fuzzing") return "#/fuzzing";
  if (route === "hardening") return "#/hardening";
  if (route === "monitor") return "#/monitor";
  if (route === "audit") return "#/audit";
  return "#/";
}
