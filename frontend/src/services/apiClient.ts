const apiBaseUrl = import.meta.env.VITE_API_BASE_URL || "/api/v1";

export class ApiError extends Error {
  constructor(
    message: string,
    public readonly status: number,
  ) {
    super(message);
  }
}

export async function apiGet<T, P extends object = Record<string, string | number | undefined>>(
  path: string,
  params?: P,
): Promise<T> {
  const url = new URL(`${apiBaseUrl}${path}`, window.location.origin);

  Object.entries(params || {}).forEach(([key, value]) => {
    if ((typeof value === "string" || typeof value === "number") && value !== "") {
      url.searchParams.set(key, String(value));
    }
  });

  const response = await fetch(url.toString(), {
    headers: { Accept: "application/json" },
  });

  if (!response.ok) {
    throw new ApiError(`HTTP ${response.status} al consultar ${path}`, response.status);
  }

  return response.json() as Promise<T>;
}
