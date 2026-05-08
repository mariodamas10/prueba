import { useCallback, useEffect, useState } from "react";

interface ApiQueryState<T> {
  data: T | null;
  error: Error | null;
  loading: boolean;
  reload: () => void;
}

interface ApiQueryOptions {
  enabled?: boolean;
  keepPreviousData?: boolean;
}

export function useApiQuery<T>(
  loader: (signal: AbortSignal) => Promise<T>,
  dependencies: unknown[] = [],
  options: ApiQueryOptions = {},
): ApiQueryState<T> {
  const { enabled = true, keepPreviousData = false } = options;
  const [data, setData] = useState<T | null>(null);
  const [error, setError] = useState<Error | null>(null);
  const [loading, setLoading] = useState(enabled);
  const [reloadToken, setReloadToken] = useState(0);

  const reload = useCallback(() => setReloadToken((value) => value + 1), []);

  useEffect(() => {
    if (!enabled) {
      setLoading(false);
      setError(null);
      if (!keepPreviousData) setData(null);
      return;
    }

    const controller = new AbortController();
    setLoading(true);
    setError(null);
    if (!keepPreviousData) setData(null);

    loader(controller.signal)
      .then((result) => setData(result))
      .catch((reason: unknown) => {
        if (controller.signal.aborted) return;
        setError(reason instanceof Error ? reason : new Error(String(reason)));
      })
      .finally(() => {
        if (!controller.signal.aborted) setLoading(false);
      });

    return () => controller.abort();
  }, [...dependencies, enabled, keepPreviousData, reloadToken]);

  return { data, error, loading, reload };
}

