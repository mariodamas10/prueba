export type AppRoute = "overview" | "sast";

export function routeFromHash(hash = window.location.hash): AppRoute {
  return hash === "#/sast" ? "sast" : "overview";
}

export function hashFromRoute(route: AppRoute): string {
  return route === "overview" ? "#/" : "#/sast";
}

