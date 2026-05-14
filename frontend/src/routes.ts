export type AppRoute = "overview" | "sast" | "sbom";

export function routeFromHash(hash = window.location.hash): AppRoute {
  if (hash === "#/sast") return "sast";
  if (hash === "#/sbom") return "sbom";
  return "overview";
}

export function hashFromRoute(route: AppRoute): string {
  if (route === "sast") return "#/sast";
  if (route === "sbom") return "#/sbom";
  return "#/";
}
