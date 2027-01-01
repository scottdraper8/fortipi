import { projectRegistryLinuxSelection } from "./registry-linux-projection.ts";
import { assertTrustedRuntimeClosure, type RuntimeClosure } from "./runtime-closure.ts";

export {
  projectRegistryLinuxSelection,
  type RegistryLinuxSelection,
} from "./registry-linux-projection.ts";
export { readRegistryLinuxSharpMembers } from "./runtime-closure.ts";

/** Source-bound expectation only; a serialized closure cannot pass the in-process gate. */
export function deriveRegistryLinuxSelection(closure: RuntimeClosure, sourceName: string) {
  assertTrustedRuntimeClosure(closure);
  return {
    sourceCommit: closure.sourceCommit,
    lockSha256: closure.inputs.lockSha256,
    reviewSha256: closure.inputs.reviewSha256,
    selection: projectRegistryLinuxSelection(closure, sourceName),
  };
}
