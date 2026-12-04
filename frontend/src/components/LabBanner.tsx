import { useEffect, useState } from "react";
import { HealthService } from "../gen/ifms/v1/health_pb";
import { client } from "../api/transport";

const health = client(HealthService);

// Shows a prominent warning when connected to the intentionally insecure lab build.
// On the production stack the health response carries no lab vulnerabilities, so nothing renders.
export function LabBanner() {
  const [vulns, setVulns] = useState<string[]>([]);

  useEffect(() => {
    let active = true;
    health.check({}).then(
      (res) => {
        if (active) setVulns(res.labVulnerabilities);
      },
      () => {},
    );
    return () => {
      active = false;
    };
  }, []);

  if (vulns.length === 0) return null;
  return (
    <div className="bg-red-700 px-4 py-2 text-center text-sm font-semibold text-white" role="alert">
      ⚠ VULNERABLE LAB — insecure demonstration build. Active: {vulns.join(", ")}. Do not expose beyond localhost.
    </div>
  );
}
