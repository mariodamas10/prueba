/**
 * Cliente HTTP base para la API DevSecOps.
 *
 * Centraliza serialización de query params, errores funcionales y descargas de
 * PDF para que las pantallas no dupliquen contratos de transporte.
 */
export const apiBaseUrl = import.meta.env.VITE_API_BASE_URL || "/api/v1";

export type ApiQueryParams = Record<string, string | number | boolean | null | undefined>;

export interface ApiRequestOptions<P extends ApiQueryParams = ApiQueryParams> {
  params?: P;
  signal?: AbortSignal;
}

export interface DownloadResponse {
  blob: Blob;
  filename: string | null;
}

export class ApiError extends Error {
  /** Error normalizado de API mostrado por hooks y componentes de dominio. */
  constructor(
    public readonly status: number,
    public readonly operation: "consultar" | "actualizar",
    public readonly path: string,
  ) {
    super(errorMessageForStatus(status, operation));
  }
}

function errorMessageForStatus(status: number, operation: "consultar" | "actualizar"): string {
  if (status === 401 || status === 403) {
    return "No tienes permisos para realizar esta acción.";
  }
  if (status === 404) {
    return "El recurso solicitado ya no está disponible.";
  }
  if (status === 409) {
    return "No se pudo guardar el cambio porque los datos han cambiado.";
  }
  if (status >= 500) {
    return "El servidor no pudo procesar la solicitud. Inténtalo de nuevo más tarde.";
  }
  return `No se pudo ${operation} la información.`;
}

export function appendQueryParams<P extends ApiQueryParams>(url: URL, params?: P): URL {
  /** Añade parámetros definidos evitando enviar valores nulos o cadenas vacías. */
  Object.entries(params || {}).forEach(([key, value]) => {
    if ((typeof value === "string" || typeof value === "number" || typeof value === "boolean") && value !== "") {
      url.searchParams.set(key, String(value));
    }
  });
  return url;
}

export function apiUrl(path: string): string {
  return new URL(`${apiBaseUrl}${path}`, window.location.origin).toString();
}

export async function apiGet<T, P extends ApiQueryParams = ApiQueryParams>(
  path: string,
  options: ApiRequestOptions<P> = {},
): Promise<T> {
  /**
   * Ejecuta una consulta GET JSON.
   *
   * @throws ApiError Si el backend devuelve una respuesta no satisfactoria.
   */
  const url = new URL(`${apiBaseUrl}${path}`, window.location.origin);
  appendQueryParams(url, options.params);

  const response = await fetch(url.toString(), {
    headers: { Accept: "application/json" },
    signal: options.signal,
  });

  if (!response.ok) {
    throw new ApiError(response.status, "consultar", path);
  }

  return response.json() as Promise<T>;
}

export async function apiPatch<T, B = unknown>(
  path: string,
  body: B,
  options: { signal?: AbortSignal } = {},
): Promise<T> {
  /**
   * Ejecuta una actualización parcial JSON.
   *
   * @throws ApiError Si la actualización es rechazada por la API.
   */
  const url = new URL(`${apiBaseUrl}${path}`, window.location.origin);

  const response = await fetch(url.toString(), {
    body: JSON.stringify(body),
    headers: { Accept: "application/json", "Content-Type": "application/json" },
    method: "PATCH",
    signal: options.signal,
  });

  if (!response.ok) {
    throw new ApiError(response.status, "actualizar", path);
  }

  return response.json() as Promise<T>;
}

export async function apiPost<T, B = unknown>(
  path: string,
  body: B,
  options: { signal?: AbortSignal } = {},
): Promise<T> {
  const url = new URL(`${apiBaseUrl}${path}`, window.location.origin);

  const response = await fetch(url.toString(), {
    body: JSON.stringify(body),
    headers: { Accept: "application/json", "Content-Type": "application/json" },
    method: "POST",
    signal: options.signal,
  });

  if (!response.ok) {
    throw new ApiError(response.status, "actualizar", path);
  }

  return response.json() as Promise<T>;
}

export async function apiPut<T, B = unknown>(
  path: string,
  body: B,
  options: { signal?: AbortSignal } = {},
): Promise<T> {
  const url = new URL(`${apiBaseUrl}${path}`, window.location.origin);

  const response = await fetch(url.toString(), {
    body: JSON.stringify(body),
    headers: { Accept: "application/json", "Content-Type": "application/json" },
    method: "PUT",
    signal: options.signal,
  });

  if (!response.ok) {
    throw new ApiError(response.status, "actualizar", path);
  }

  return response.json() as Promise<T>;
}

export async function apiDelete(path: string, options: { signal?: AbortSignal } = {}): Promise<void> {
  const url = new URL(`${apiBaseUrl}${path}`, window.location.origin);

  const response = await fetch(url.toString(), {
    headers: { Accept: "application/json" },
    method: "DELETE",
    signal: options.signal,
  });

  if (!response.ok) {
    throw new ApiError(response.status, "actualizar", path);
  }
}

export async function apiDownload(
  path: string,
  options: { accept?: string; signal?: AbortSignal } = {},
): Promise<DownloadResponse> {
  /**
   * Descarga un fichero y extrae el nombre si el backend lo informa.
   *
   * @throws ApiError Si el recurso no puede consultarse.
   */
  const url = new URL(`${apiBaseUrl}${path}`, window.location.origin);

  const response = await fetch(url.toString(), {
    headers: { Accept: options.accept || "application/pdf" },
    signal: options.signal,
  });

  if (!response.ok) {
    throw new ApiError(response.status, "consultar", path);
  }

  return {
    blob: await response.blob(),
    filename: filenameFromContentDisposition(response.headers.get("Content-Disposition")),
  };
}

export async function apiDownloadPost<B = unknown>(
  path: string,
  body: B,
  options: { signal?: AbortSignal } = {},
): Promise<DownloadResponse> {
  const url = new URL(`${apiBaseUrl}${path}`, window.location.origin);

  const response = await fetch(url.toString(), {
    body: JSON.stringify(body),
    headers: { Accept: "application/pdf", "Content-Type": "application/json" },
    method: "POST",
    signal: options.signal,
  });

  if (!response.ok) {
    throw new ApiError(response.status, "consultar", path);
  }

  return {
    blob: await response.blob(),
    filename: filenameFromContentDisposition(response.headers.get("Content-Disposition")),
  };
}

function filenameFromContentDisposition(value: string | null): string | null {
  if (!value) return null;
  const utf8Match = value.match(/filename\*=UTF-8''([^;]+)/i);
  if (utf8Match) return decodeURIComponent(utf8Match[1]);
  const match = value.match(/filename="?([^";]+)"?/i);
  return match?.[1] || null;
}
