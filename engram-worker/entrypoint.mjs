import { WorkerEntrypoint } from "cloudflare:workers";
import { AccountEraseRpc, CleanupControlRpc } from "./build/worker/shim.mjs";

export { default, EngramAccountDo } from "./build/worker/shim.mjs";

// workers-rs generates the default Worker entrypoint but cannot name a separate
// service-binding entrypoint. Keep the Rust bridge off the default RPC surface.
export class AccountErase extends WorkerEntrypoint {
  erase(order) {
    return AccountEraseRpc.erase(order, this.env);
  }
}

// Look at an account's daily cleanup and lift a halt (CLOUD_PLANE_V3.md,
// "When the sweep halts"). Reachable only through a service binding made with
// access to the Cloudflare account; scripts/cleanup-control.mjs uses one.
export class CleanupControl extends WorkerEntrypoint {
  show(request) {
    return CleanupControlRpc.show(request, this.env);
  }

  resume(request) {
    return CleanupControlRpc.resume(request, this.env);
  }
}
