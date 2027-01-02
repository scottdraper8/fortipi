import type * as D from "../../../src/boundary/dto.js";
import { check } from "../../../src/control/store.js";
import { WorkspaceObject } from "../../../src/workspace/workspace-object.js";
import { TestControlPlane as BaseControl, type FixtureControl } from "./worker.js";

export { default, TestRecipient } from "./worker.js";

type BindingReturn = "exact" | "changed" | "drop";
export class TestControlPlane extends BaseControl {
  #bindingReturns = new Map<string, PromiseWithResolvers<BindingReturn>[]>();

  async armBindingReturns(requestId: string): Promise<void> {
    check(!this.#bindingReturns.has(requestId), "conflict", "Binding return gate already armed");
    this.#bindingReturns.set(requestId, []);
    // This fixture orders direct callbacks, not alarm-driven repair.
    this.store.put("repair_pause", "control", { until: Date.now() + 60_000 });
    this.ctx.storage.sql.exec(
      "CREATE TABLE IF NOT EXISTS fixture_binding_publications (id INTEGER)",
    );
    for (const event of ["INSERT", "UPDATE"])
      this.ctx.storage.sql.exec(
        `CREATE TRIGGER IF NOT EXISTS fixture_binding_${event} AFTER ${event} ON cp_records
         WHEN NEW.kind='binding' BEGIN INSERT INTO fixture_binding_publications VALUES (1); END`,
      );
  }
  async holdBindingReturn(requestId: string): Promise<BindingReturn> {
    const waiting = this.#bindingReturns.get(requestId);
    check(waiting, "not_found", "Binding return gate was not armed");
    const hold = Promise.withResolvers<BindingReturn>();
    waiting.push(hold);
    return hold.promise;
  }
  async bindingReturnsEntered(requestId: string): Promise<number> {
    return this.#bindingReturns.get(requestId)?.length ?? 0;
  }
  async releaseBindingReturn(requestId: string, index: number, mode: BindingReturn): Promise<void> {
    const hold = this.#bindingReturns.get(requestId)?.[index];
    check(hold, "not_found", "Binding return did not enter the gate");
    hold.resolve(mode);
  }
  async releaseAllBindingReturns(): Promise<void> {
    for (const waiting of this.#bindingReturns.values())
      for (const hold of waiting) hold.resolve("drop");
    this.#bindingReturns.clear();
  }
  async bindingPublications(): Promise<number> {
    return this.ctx.storage.sql
      .exec<{ n: number }>("SELECT COUNT(*) n FROM fixture_binding_publications")
      .one().n;
  }
}
export type BindingControl = FixtureControl &
  Pick<
    TestControlPlane,
    | "armBindingReturns"
    | "holdBindingReturn"
    | "bindingReturnsEntered"
    | "releaseBindingReturn"
    | "releaseAllBindingReturns"
    | "bindingPublications"
  >;

export class TestWorkspace extends WorkspaceObject {
  override async applyBinding(
    ctx: D.ResourceAuthContext,
    input: D.WorkspaceBindingApplication,
  ): Promise<D.Outcome<D.WorkspaceBinding>> {
    const result = await super.applyBinding(ctx, input);
    if (!result.ok) return result;
    const control = this.control() as unknown as DurableObjectStub<BindingControl>;
    const mode = await control.holdBindingReturn(input.requestId);
    if (mode === "drop") throw new Error("Synthetic lost binding acknowledgement");
    if (mode === "changed")
      return { ...result, value: { ...result.value, availability: "unavailable" } };
    return result;
  }
}
