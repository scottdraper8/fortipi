import type * as D from "../../../src/boundary/dto.js";
import { failedWorkspaceReclaimAuthorizationMac } from "../../../src/reclaim-authority.js";
import { outcome } from "../../../src/workspace/errors.js";
import { WorkspaceStorage } from "../../../src/workspace/storage.js";
import {
  WorkspaceObject,
  workspaceRefreshStorage,
} from "../../../src/workspace/workspace-object.js";

export { default, TestControlPlane, TestRecipient } from "./worker.js";

/** Real Source3 binding/lease/prepare; only its return scheduling is controlled. */
export class TestWorkspace extends WorkspaceObject {
  #gate: Promise<void> | undefined;
  #release: (() => void) | undefined;
  #entered = false;
  #captured: D.AuthContext | undefined;
  #bindingContext: D.ResourceAuthContext | undefined;
  #alarmObservationGate: ReturnType<typeof Promise.withResolvers<void>> | undefined;
  #alarmObservationClaimed = false;
  #alarmObservationEntered = false;
  #alarmObservationMode: "quota" | "ack" | undefined;
  #alarmAcknowledged = false;
  #alarmBinding: { ctx: D.ResourceAuthContext; input: D.WorkspaceBindingApplication } | undefined;
  #alarmAcknowledgement: D.Outcome<D.WorkspaceBinding> | undefined;
  #reclaimReturnGate: ReturnType<typeof Promise.withResolvers<void>> | undefined;
  #reclaimReturnClaimed = false;
  #reclaimTombstoned = false;
  #observedReclaimAuthorities: D.FailedWorkspaceReclaimAuthority[] = [];
  #mutationRace:
    | {
        kind: "reserve" | "storage" | "export" | "execution";
        gate: ReturnType<typeof Promise.withResolvers<void>>;
        claimed: boolean;
        entered: boolean;
      }
    | undefined;
  async armBindingReclaimRace(mode: "none" | "quota" | "ack" = "quota"): Promise<void> {
    this.#alarmObservationGate = mode === "none" ? undefined : Promise.withResolvers<void>();
    this.#alarmObservationClaimed = false;
    this.#alarmObservationEntered = false;
    this.#alarmObservationMode = mode === "none" ? undefined : mode;
    this.#alarmAcknowledged = false;
    this.#alarmBinding = undefined;
    this.#alarmAcknowledgement = undefined;
    this.#reclaimReturnGate = Promise.withResolvers<void>();
    this.#reclaimReturnClaimed = false;
    this.#reclaimTombstoned = false;
  }
  async bindingReclaimRaceState(): Promise<{
    alarmObservationEntered: boolean;
    alarmAcknowledged: boolean;
    reclaimTombstoned: boolean;
  }> {
    return {
      alarmObservationEntered: this.#alarmObservationEntered,
      alarmAcknowledged: this.#alarmAcknowledged,
      reclaimTombstoned: this.#reclaimTombstoned,
    };
  }
  async armWorkspaceMutationRace(
    kind: "reserve" | "storage" | "export" | "execution",
  ): Promise<void> {
    this.#mutationRace = {
      kind,
      gate: Promise.withResolvers<void>(),
      claimed: false,
      entered: false,
    };
  }
  async workspaceMutationRaceEntered(): Promise<boolean> {
    return this.#mutationRace?.entered ?? false;
  }
  async releaseWorkspaceMutationRace(): Promise<void> {
    this.#mutationRace?.gate.resolve();
  }
  private async holdWorkspaceMutationRace(
    ctx: D.AuthContext,
    kind: "reserve" | "storage" | "export" | "execution",
  ): Promise<void> {
    const race = this.#mutationRace;
    if (!race || race.kind !== kind || race.claimed || ctx.requestId !== `reclaim-race-${kind}`)
      return;
    race.claimed = true;
    race.entered = true;
    await race.gate.promise;
  }
  override async authority(ctx: D.AuthContext, workspaceId: string, action = "workspace.read") {
    const authority = await super.authority(ctx, workspaceId, action);
    const kind = this.#mutationRace?.kind;
    if (kind && kind !== "reserve") await this.holdWorkspaceMutationRace(ctx, kind);
    return authority;
  }
  protected override async [workspaceRefreshStorage](ctx: D.AuthContext): Promise<void> {
    if (this.#mutationRace?.kind === "reserve") {
      await this.holdWorkspaceMutationRace(ctx, "reserve");
      return;
    }
    await super[workspaceRefreshStorage](ctx);
  }
  async sampleStorageReclaimRace(
    ctx: D.AuthContext,
    workspaceId: string,
  ): Promise<D.Outcome<boolean>> {
    return outcome(async () => {
      await this.authority(ctx, workspaceId, "workspace.read");
      await new WorkspaceStorage(this).sample(ctx, {
        kind: "authority",
        sampleId: "reclaim-race-storage",
        policyVersion: this.policy.version,
      });
      return true;
    }, ctx.requestId);
  }
  async executionObservationReclaimRace(
    ctx: D.AuthContext,
    workspaceId: string,
  ): Promise<D.Outcome<boolean>> {
    return outcome(async () => {
      await this.authority(ctx, workspaceId, "workspace.write");
      const identity = { executionId: "reclaim-race-execution" } as D.ExecutionIdentity;
      const allocation = {
        allocationId: "reclaim-race-execution",
      } as D.StoreAllocation;
      await this.execution.observed(
        new Request("https://workspace.internal/__fortipi/execution/observed", {
          method: "POST",
          body: JSON.stringify({ identity, proof: "reclaim-race-execution" }),
        }),
        allocation,
        ctx,
      );
      return true;
    }, ctx.requestId);
  }
  async workspaceAuth(): Promise<D.ResourceAuthContext> {
    if (!this.#bindingContext) throw new Error("Workspace binding authority was not captured");
    return this.#bindingContext;
  }
  override async applyBinding(
    ctx: D.ResourceAuthContext,
    input: D.WorkspaceBindingApplication,
  ): Promise<D.Outcome<D.WorkspaceBinding>> {
    this.#bindingContext = ctx;
    return super.applyBinding(ctx, input);
  }
  async produceBindingReclaimAcknowledgement(): Promise<void> {
    const binding = this.#alarmBinding;
    if (!binding) throw new Error("Controlled binding observation is not paused");
    const acknowledged = await super.applyBinding(
      { ...binding.ctx, deadline: Date.now() + 5000 },
      binding.input,
    );
    if (!acknowledged.ok)
      throw new Error(`Controlled binding acknowledgement failed: ${acknowledged.code}`);
    this.#alarmAcknowledgement = acknowledged;
    this.#alarmAcknowledged = true;
  }
  async releaseBindingReclaimRace(stage: "alarm" | "reclaim"): Promise<void> {
    if (stage === "alarm") this.#alarmObservationGate?.resolve();
    else this.#reclaimReturnGate?.resolve();
  }
  async ageReclaimAuthorityPastDeadline(): Promise<void> {
    const key = "failed-initialization-reclaim";
    const prior = this.state.get<{
      authority: D.FailedWorkspaceReclaimAuthority;
      receipt: D.WorkspaceReclaimReceipt;
    }>(key);
    if (!prior) throw new Error("Workspace reclaim tombstone is missing");
    const { authorizationMac: _authorizationMac, ...identity } = prior.authority;
    const unsigned = { ...identity, deadline: Date.now() - 1 };
    this.state.put(key, {
      ...prior,
      authority: {
        ...unsigned,
        authorizationMac: await failedWorkspaceReclaimAuthorizationMac(
          this.env.FORTIPI_ADMIN_TOKEN,
          unsigned,
        ),
      },
    });
  }
  async observedReclaimAuthorities(): Promise<D.FailedWorkspaceReclaimAuthority[]> {
    return structuredClone(this.#observedReclaimAuthorities);
  }
  override async observeBinding(
    ctx: D.ResourceAuthContext,
    input: D.WorkspaceBindingApplication,
  ): Promise<D.Outcome<D.WorkspaceBinding | null>> {
    const gate = this.#alarmObservationGate;
    if (gate && !this.#alarmObservationClaimed) {
      this.#alarmObservationClaimed = true;
      const mode = this.#alarmObservationMode;
      if (mode === "ack") {
        this.#alarmBinding = { ctx, input };
        this.#alarmObservationEntered = true;
        await gate.promise;
        this.#alarmObservationGate = undefined;
        const acknowledged = this.#alarmAcknowledgement;
        if (!acknowledged) throw new Error("Controlled binding acknowledgement was not produced");
        return acknowledged;
      }
      this.#alarmObservationEntered = true;
      await gate.promise;
      this.#alarmObservationGate = undefined;
      return {
        ok: false,
        code: "quota_exceeded",
        message: "Synthetic gated binding observation pressure",
        requestId: ctx.requestId,
        retryable: false,
        details: {
          retryAfterMs: 60000,
          pressure: {
            resource: "storage",
            scope: { kind: "object", id: input.binding.workspaceId },
            source: "provider",
            measurement: "observed",
            reason: "Synthetic gated binding observation pressure",
            action: "reclaim-storage",
          },
        },
      };
    }
    return super.observeBinding(ctx, input);
  }
  override async observeFailedInitializationReclaim(
    authority: D.FailedWorkspaceReclaimAuthority,
  ): Promise<D.Outcome<D.WorkspaceReclaimReceipt | null>> {
    this.#observedReclaimAuthorities.push(structuredClone(authority));
    return super.observeFailedInitializationReclaim(authority);
  }
  override async reclaimFailedInitialization(
    authority: D.FailedWorkspaceReclaimAuthority,
    bindingContext: D.ResourceAuthContext,
    input: D.WorkspaceBindingApplication,
  ): Promise<D.Outcome<D.WorkspaceReclaimReceipt>> {
    const result = await super.reclaimFailedInitialization(authority, bindingContext, input);
    const gate = this.#reclaimReturnGate;
    if (result.ok && gate && !this.#reclaimReturnClaimed) {
      this.#reclaimReturnClaimed = true;
      this.#reclaimTombstoned = true;
      await gate.promise;
      this.#reclaimReturnGate = undefined;
    }
    return result;
  }
  async seedReclaimFault(
    kind:
      | "unknown"
      | "nonempty"
      | "secondary"
      | "lease"
      | "registration"
      | "upload"
      | "export"
      | "fact"
      | "artifact"
      | "execution"
      | "extra-authority",
  ): Promise<void> {
    if (kind === "unknown") this.state.put("unknown-reclaim-row", { value: true });
    else if (kind === "secondary") this.state.put("child", { state: "unexpected-secondary" });
    else if (kind === "extra-authority") this.state.put("authority:extra", { value: true });
    else if (kind !== "nonempty") this.state.put(`${kind}:reclaim`, { value: true });
    else {
      const authority = this.state.get<{ binding: D.WorkspaceBinding }>("authority");
      if (!authority) throw new Error("Workspace authority missing");
      const key = `revision:${authority.binding.revision}`;
      const revision = this.state.get<{ manifest: D.Manifest }>(key);
      if (!revision) throw new Error("Workspace revision missing");
      this.state.put(key, {
        ...revision,
        manifest: { version: 1, entries: [{ type: "directory", path: "retained", mode: 493 }] },
      });
    }
  }
  async reclaimKeys(): Promise<string[]> {
    return this.state.entries().map((row) => row.key);
  }
  async reclaimReceipt(): Promise<D.WorkspaceReclaimReceipt | undefined> {
    return this.state.get<{ receipt: D.WorkspaceReclaimReceipt }>("failed-initialization-reclaim")
      ?.receipt;
  }
  async reclaimAuthority(): Promise<D.FailedWorkspaceReclaimAuthority | undefined> {
    return this.state.get<{ authority: D.FailedWorkspaceReclaimAuthority }>(
      "failed-initialization-reclaim",
    )?.authority;
  }
  override async prepareLocalCommit(
    ctx: D.AuthContext,
    input: Parameters<WorkspaceObject["prepareLocalCommit"]>[1],
  ) {
    const result = await super.prepareLocalCommit(ctx, input);
    this.#captured = ctx;
    if (result.ok && this.#gate) {
      this.#entered = true;
      await this.#gate;
    }
    return result;
  }
  override async fetch(request: Request): Promise<Response> {
    if (new URL(request.url).pathname === "/fixture/prepare") {
      if (request.method === "POST") {
        if ((await request.text()) === "hold") {
          this.#entered = false;
          this.#gate = new Promise<void>((resolve) => {
            this.#release = resolve;
          });
        } else {
          this.#release?.();
          this.#gate = undefined;
          this.#release = undefined;
        }
      }
      return Response.json({ entered: this.#entered, auth: this.#captured });
    }
    return super.fetch(request);
  }
}
