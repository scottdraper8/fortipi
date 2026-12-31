import { types } from "node:util";
import { projectUnwrappedUnsplitRollout } from "./deployment-observation.ts";
import type { DeploymentIdentity } from "./verify-release-gates.ts";

type Phase = "a" | "b" | "f";
type Scope = Readonly<
  Pick<DeploymentIdentity, "candidateSha256" | "accountBindingSha256" | "workerName">
>;
type PhaseObservation = Readonly<
  Scope & Pick<DeploymentIdentity, "workerVersionId" | "deploymentId"> & { targetSha256: string }
>;
type PhaseBindings<P extends Phase> = Readonly<{
  context: Scope & { readonly targets: Readonly<Record<P, string>> };
  observed: Readonly<Record<P, PhaseObservation>>;
}>;

export type RecoveryFRolloutFenceInput =
  | (Readonly<{ phase: "b" }> & PhaseBindings<"b">)
  | (Readonly<{ phase: "f" }> & PhaseBindings<Phase>);

type RolloutReader = Readonly<{
  accountBindingSha256: string;
  /** Existing bounded account-scoped GET reader; returns the unwrapped provider result. */
  read: (path: `/workers/scripts/${string}/deployments`) => Promise<unknown>;
}>;

const digest = /^[a-f0-9]{64}$/;
const uuid = /^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/;

function matchesObservation(
  value: PhaseObservation | undefined,
  context: Scope,
  targetSha256: string,
): boolean {
  return (
    typeof targetSha256 === "string" &&
    digest.test(targetSha256) &&
    value?.targetSha256 === targetSha256 &&
    value.candidateSha256 === context.candidateSha256 &&
    value.accountBindingSha256 === context.accountBindingSha256 &&
    value.workerName === context.workerName &&
    typeof value.workerVersionId === "string" &&
    uuid.test(value.workerVersionId) &&
    typeof value.deploymentId === "string" &&
    uuid.test(value.deploymentId)
  );
}

function ownValue(value: unknown, key: PropertyKey): unknown {
  if (value && typeof value === "object" && !types.isProxy(value))
    return Object.getOwnPropertyDescriptor(value, key)?.value;
}

/** Bind the caller-authenticated B or F coordinates before issuing the fixed rollout read. */
export function prepareRecoveryFRolloutRead(
  input: RecoveryFRolloutFenceInput,
  accountBindingSha256: string,
) {
  const { context } = input;
  if (
    typeof context.candidateSha256 !== "string" ||
    !digest.test(context.candidateSha256) ||
    typeof context.accountBindingSha256 !== "string" ||
    !digest.test(context.accountBindingSha256) ||
    accountBindingSha256 !== context.accountBindingSha256 ||
    typeof context.workerName !== "string" ||
    !/^[a-z0-9][a-z0-9-]{0,62}$/.test(context.workerName) ||
    !matchesObservation(input.observed.b, context, context.targets.b)
  )
    return undefined;

  let expected = input.observed.b;
  if (input.phase === "f") {
    const { a, b, f } = input.observed;
    const { targets } = input.context;
    if (
      !matchesObservation(a, context, targets.a) ||
      !matchesObservation(f, context, targets.f) ||
      new Set([a.workerVersionId, b.workerVersionId, f.workerVersionId]).size !== 3 ||
      new Set([a.deploymentId, b.deploymentId, f.deploymentId]).size !== 3
    )
      return undefined;
    expected = f;
  } else if (input.phase !== "b") {
    return undefined;
  }

  const { workerVersionId, deploymentId } = expected;
  const path = `/workers/scripts/${context.workerName}/deployments` as const;
  return Object.freeze({
    path,
    workerName: context.workerName,
    workerVersionId,
    matches(result: unknown) {
      const active = projectUnwrappedUnsplitRollout(result);
      const deployments = ownValue(result, "deployments");
      if (
        active?.workerVersionId !== workerVersionId ||
        active.deploymentId !== deploymentId ||
        !Array.isArray(deployments)
      )
        return false;

      // History is allowed, but the current deployment must not occur twice.
      for (let index = 1; index < deployments.length; index++)
        if (ownValue(deployments[index], "id") === active.deploymentId) return false;
      return true;
    },
  });
}

/** Observe B or F; this is not provider CAS or permission to start, replay or publish. */
export async function matchesRecoveryFRollout(
  input: RecoveryFRolloutFenceInput,
  provider: RolloutReader,
): Promise<boolean> {
  const prepared = prepareRecoveryFRolloutRead(input, provider.accountBindingSha256);
  return prepared ? prepared.matches(await provider.read(prepared.path)) : false;
}
