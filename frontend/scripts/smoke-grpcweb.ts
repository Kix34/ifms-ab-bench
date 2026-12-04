// Smoke test of the gRPC-Web path using the SAME client stack as the browser
// (@connectrpc/connect-web gRPC-Web transport over fetch).
// Usage: node scripts/smoke-grpcweb.ts http://localhost:8080
import { createClient } from "@connectrpc/connect";
import { createGrpcWebTransport } from "@connectrpc/connect-web";
import { HealthService } from "../src/gen/ifms/v1/health_pb.ts";

const baseUrl = process.argv[2] ?? "http://localhost:8080";
const transport = createGrpcWebTransport({ baseUrl, useBinaryFormat: true });
const health = createClient(HealthService, transport);

const started = Date.now();
const res = await health.check({});
const result = {
  baseUrl,
  rpc: "ifms.v1.HealthService/Check",
  protocol: "grpc-web+proto",
  status: res.status,
  databaseOk: res.databaseOk,
  schemaVersion: res.schemaVersion.toString(),
  serverTime: res.serverTime,
  latencyMs: Date.now() - started,
};
console.log(JSON.stringify(result, null, 2));
if (res.status !== "SERVING" || !res.databaseOk) process.exit(1);
