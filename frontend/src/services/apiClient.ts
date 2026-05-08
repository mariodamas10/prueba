const apiBaseUrl = import.meta.env.VITE_API_BASE_URL || "/api/v1";

export type ApiQueryParams = Record<string, string | number | boolean | null | undefined>;

export interface ApiRequestOptions<P extends ApiQueryParams = ApiQueryParams> {
  params?: P;
  signal?: AbortSignal;
}

export class ApiError extends Error {
  constructor(
    message: string,
    public readonly status: number,
  ) {
    super(message);
  }
}

export function appendQueryParams<P extends ApiQueryParams>(url: URL, params?: P): URL {
  Object.entries(params || {}).forEach(([key, value]) => {
    if ((typeof value === "string" || typeof value === "number" || typeof value === "boolean") && value !== "") {
      url.searchParams.set(key, String(value));
    }
  });
  return url;
}

export async function apiGet<T, P extends ApiQueryParams = ApiQueryParams>(
  path: string,
  options: ApiRequestOptions<P> = {},
): Promise<T> {
  const url = new URL(`${apiBaseUrl}${path}`, window.location.origin);
  appendQueryParams(url, options.params);

  const response = await fetch(url.toString(), {
    headers: { Accept: "application/json" },
    signal: options.signal,
  });

  if (!response.ok) {
    throw new ApiError(`HTTP ${response.status} al consultar ${path}`, response.status);
  }

  return response.json() as Promise<T>;
}
