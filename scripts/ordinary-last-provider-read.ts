import { createHash } from "node:crypto";
import { projectOrdinarySecretMetadata } from "./deployment-observation.ts";
import {
  prepareRecoveryFRolloutRead,
  type RecoveryFRolloutFenceInput,
} from "./recovery-f-rollout-fence.ts";

type ScopeSlot = "production" | "paid-validation";
type ProviderPath =
  | `/workers/scripts/${string}/deployments`
  | `/workers/scripts/${string}/versions/${string}`;

/** Fingerprint validated name/type metadata only, never secret values. */
export function ordinarySecretMetadataSha256(
  version: unknown,
  expectedVersionId: string,
  requireModelOAuthKey: boolean,
): string | undefined {
  const namesAndTypes = projectOrdinarySecretMetadata(
    version,
    expectedVersionId,
    requireModelOAuthKey,
  );
  return namesAndTypes
    ? createHash("sha256").update(JSON.stringify(namesAndTypes)).digest("hex")
    : undefined;
}

/** Recheck the previously authenticated name/type metadata and unsplit B, in that order. */
export async function matchesOrdinaryProviderBeforeLaunch(
  input: Readonly<{
    fence: Extract<RecoveryFRolloutFenceInput, { phase: "b" }>;
    slot: ScopeSlot;
    secretMetadataSha256: string;
    requireModelOAuthKey: boolean;
  }>,
  provider: Readonly<{
    accountBindingSha256: string;
    slot: ScopeSlot;
    read: (path: ProviderPath) => Promise<unknown>;
  }>,
): Promise<boolean> {
  try {
    const { fence, slot, secretMetadataSha256, requireModelOAuthKey } = input;
    if (
      fence.phase !== "b" ||
      (slot !== "production" && slot !== "paid-validation") ||
      provider.slot !== slot ||
      typeof secretMetadataSha256 !== "string" ||
      !/^[a-f0-9]{64}$/.test(secretMetadataSha256) ||
      typeof requireModelOAuthKey !== "boolean"
    )
      return false;
    const prepared = prepareRecoveryFRolloutRead(fence, provider.accountBindingSha256);
    if (!prepared) return false;
    const metadata = await provider.read(
      `/workers/scripts/${prepared.workerName}/versions/${prepared.workerVersionId}`,
    );
    if (
      ordinarySecretMetadataSha256(metadata, prepared.workerVersionId, requireModelOAuthKey) !==
      secretMetadataSha256
    )
      return false;
    return prepared.matches(await provider.read(prepared.path));
  } catch {
    return false;
  }
}
