import { useCallback, useEffect, useState } from "react";
import { describeError } from "../api/errors";

export type AsyncState<T> = {
  data: T | undefined;
  error: string | null;
  loading: boolean;
  reload: () => void;
};

/**
 * Runs `load` on mount and whenever it changes (memoize it with useCallback).
 * Errors are converted to safe user-facing messages.
 */
export function useAsync<T>(load: () => Promise<T>): AsyncState<T> {
  const [data, setData] = useState<T | undefined>(undefined);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [tick, setTick] = useState(0);

  useEffect(() => {
    let active = true;
    load().then(
      (d) => {
        if (!active) return;
        setData(d);
        setError(null);
        setLoading(false);
      },
      (e) => {
        if (!active) return;
        setError(describeError(e));
        setLoading(false);
      },
    );
    return () => {
      active = false;
    };
  }, [load, tick]);

  const reload = useCallback(() => setTick((t) => t + 1), []);
  return { data, error, loading, reload };
}
