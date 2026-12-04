import { useEffect, useState } from "react";
import { HealthService, type CheckResponse } from "../gen/ifms/v1/health_pb";
import { client } from "../api/transport";
import { describeError } from "../api/errors";

const health = client(HealthService);

type State =
  | { kind: "loading" }
  | { kind: "ok"; data: CheckResponse; latencyMs: number }
  | { kind: "error"; message: string };

async function runCheck(): Promise<State> {
  const started = performance.now();
  try {
    const data = await health.check({});
    return { kind: "ok", data, latencyMs: Math.round(performance.now() - started) };
  } catch (err) {
    return { kind: "error", message: describeError(err) };
  }
}

/** Verifies React -> gRPC-Web -> Tonic -> SQLx -> PostgreSQL (public RPC). */
export function HealthCard() {
  const [state, setState] = useState<State>({ kind: "loading" });

  useEffect(() => {
    let active = true;
    void runCheck().then((s) => {
      if (active) setState(s);
    });
    return () => {
      active = false;
    };
  }, []);

  const recheck = () => {
    setState({ kind: "loading" });
    void runCheck().then(setState);
  };

  return (
    <section className="rounded-lg border border-slate-200 bg-white p-4 shadow-sm">
      <h2 className="font-medium">System health</h2>
      {state.kind === "loading" && <p className="mt-2 text-slate-500">Checking…</p>}
      {state.kind === "error" && (
        <p className="mt-2 text-red-700" data-testid="health-error">
          {state.message}
        </p>
      )}
      {state.kind === "ok" && (
        <dl className="mt-2 grid grid-cols-2 gap-y-1 text-sm" data-testid="health-ok">
          <dt className="text-slate-500">Status</dt>
          <dd className={state.data.status === "SERVING" ? "text-green-700" : "text-amber-700"}>
            {state.data.status}
          </dd>
          <dt className="text-slate-500">Database</dt>
          <dd>{state.data.databaseOk ? "OK" : "unavailable"}</dd>
          <dt className="text-slate-500">Schema version</dt>
          <dd>{state.data.schemaVersion.toString()}</dd>
          <dt className="text-slate-500">Server time (UTC)</dt>
          <dd>{state.data.serverTime}</dd>
          <dt className="text-slate-500">Round trip</dt>
          <dd>{state.latencyMs} ms</dd>
        </dl>
      )}
      <button
        type="button"
        onClick={recheck}
        className="mt-4 rounded bg-slate-800 px-3 py-1.5 text-sm text-white hover:bg-slate-700"
      >
        Check again
      </button>
    </section>
  );
}
