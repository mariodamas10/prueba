import { useEffect, useState } from "react";
import { hashFromRoute, routeFromHash, type AppRoute } from "../routes";

/**
 * Sincroniza la navegación interna con el hash de la URL.
 *
 * @returns Ruta activa y función de navegación tipada.
 */
export function useHashRoute() {
  const [route, setRoute] = useState<AppRoute>(() => routeFromHash());

  useEffect(() => {
    const onHashChange = () => setRoute(routeFromHash());
    window.addEventListener("hashchange", onHashChange);
    return () => window.removeEventListener("hashchange", onHashChange);
  }, []);

  const navigate = (nextRoute: AppRoute) => {
    window.location.hash = hashFromRoute(nextRoute);
    setRoute(nextRoute);
  };

  return { route, navigate };
}

