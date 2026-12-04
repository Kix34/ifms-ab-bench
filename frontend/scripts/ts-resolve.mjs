// Node ESM resolve hook for the e2e scripts only: generated protobuf modules import siblings
// without an extension ("./auth_pb"), which Vite resolves but plain Node does not. Retry such
// relative specifiers with ".ts". Usage: node --import ./scripts/ts-resolve.mjs ...
import { registerHooks } from "node:module";

registerHooks({
  resolve(specifier, context, nextResolve) {
    try {
      return nextResolve(specifier, context);
    } catch (err) {
      if (err?.code === "ERR_MODULE_NOT_FOUND" && /^\.\.?\//.test(specifier) && !/\.[cm]?[jt]s$/.test(specifier)) {
        return nextResolve(`${specifier}.ts`, context);
      }
      throw err;
    }
  },
});
