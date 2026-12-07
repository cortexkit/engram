import { WorkerEntrypoint } from "cloudflare:workers";
import { AccountEraseRpc } from "./build/worker/shim.mjs";

export { default, EngramAccountDo } from "./build/worker/shim.mjs";

// workers-rs generates the default Worker entrypoint but cannot name a separate
// service-binding entrypoint. Keep the Rust bridge off the default RPC surface.
export class AccountErase extends WorkerEntrypoint {
  erase(order) {
    return AccountEraseRpc.erase(order, this.env);
  }
}
