import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { resolve } from "node:path";
import test from "node:test";
import { parse } from "yaml";
import { repository } from "../../build-workspaces.ts";
import { assertRunnerHardeningPolicy } from "../../runner-hardening-policy.ts";
import { object } from "../../verify-release-gates.ts";

test("native hardening keeps all platform oracles and final read-only health under the supported mode", async () => {
  for (const [file, name, required] of [
    [
      "ci",
      "native-executor",
      [
        "pnpm run test:executor",
        "node --test scripts/test/release/artifact-payload-portability.test.ts",
      ],
    ],
    [
      "release",
      "native",
      ["node scripts/install-dependencies.ts", "node scripts/build-workspaces.ts build:evidence"],
    ],
  ] as const) {
    const workflow = object(
      parse(await readFile(resolve(repository, `.github/workflows/${file}.yml`), "utf8")),
    );
    for (const [jobName, job] of Object.entries(object(workflow.jobs)))
      assertRunnerHardeningPolicy(
        `.github/workflows/${file}.yml`,
        workflow.permissions,
        workflow.env,
        jobName,
        job,
      );
    const job = object(object(workflow.jobs)[name]);
    assert.ok(Array.isArray(job.steps));
    const steps = job.steps.map(object);
    for (const command of required) {
      const matching = steps.filter((step) => step.run === command);
      assert.equal(matching.length, 1);
      assert.equal(matching[0]?.if, undefined);
    }
    if (file === "release") {
      const evidence = steps.filter((step) =>
        String(step.run).startsWith("node scripts/prepare-release.ts evidence --mode native "),
      );
      assert.equal(evidence.length, 1);
      assert.equal(evidence[0]?.if, undefined);
    }
  }
});

test("compatibility workflows keep PR scope explicit and installed release gates strict", async () => {
  const [watch, ci, release] = await Promise.all(
    ["compatibility-watch", "ci", "release"].map(async (name) =>
      object(parse(await readFile(resolve(repository, `.github/workflows/${name}.yml`), "utf8"))),
    ),
  );
  assert.ok(watch && ci && release);
  const events = object(watch.on);
  for (const event of ["pull_request", "schedule", "workflow_dispatch"])
    assert.ok(Object.hasOwn(events, event));
  assert.deepEqual(watch.permissions, { contents: "read" });
  const command = "node tools/compatibility-watch/watch.ts";
  const steps = (job: Record<string, unknown>) => {
    assert.equal(job["continue-on-error"] ?? false, false);
    assert.ok(Array.isArray(job.steps));
    return job.steps.map(object);
  };
  const observations = (values: Record<string, unknown>[]) =>
    values.filter((step) => String(step.run ?? "").includes("tools/compatibility-watch/watch.ts"));
  const review = object(object(watch.jobs).review);
  assert.equal(review.if, undefined);
  const reviewSteps = steps(review);
  for (const step of reviewSteps) assert.equal(step["continue-on-error"] ?? false, false);
  const watchSteps = observations(reviewSteps);
  assert.deepEqual(
    watchSteps.map((step) => ({ run: step.run, if: step.if })),
    [
      { run: `${command} --required-current`, if: undefined },
      {
        run: command,
        if: "$" + "{{ !cancelled() && github.event_name != 'pull_request' }}",
      },
    ],
  );
  for (const step of watchSteps)
    assert.deepEqual(step.env, { GITHUB_TOKEN: "$" + "{{ github.token }}" });
  for (const [workflow, name, condition] of [
    [ci, "policy-and-integration", "github.event_name != 'workflow_dispatch'"],
    [release, "candidate", undefined],
  ] as const) {
    const gates = observations(steps(object(object(workflow.jobs)[name])));
    assert.equal(gates.length, 1);
    const gate = gates[0];
    assert.ok(gate);
    assert.equal(gate.run, `${command} --release`);
    assert.equal(gate.if, condition);
    assert.equal(gate["continue-on-error"] ?? false, false);
  }
});

test("access dispatch preserves informational bootstrap and authenticates recorded candidates before scoped keys", async () => {
  const access = object(
    parse(await readFile(resolve(repository, ".github/workflows/access-preflight.yml"), "utf8")),
  );
  const inputs = object(object(object(access.on).workflow_dispatch).inputs);
  assert.deepEqual(object(inputs.purpose).options, ["informational", "deployment", "publication"]);
  assert.equal(object(inputs.purpose).default, "informational");
  assert.equal(object(inputs.candidate).default, "{}");
  const jobs = object(access.jobs);
  assert.equal(object(jobs.npm).needs, "cloudflare");
  assert.match(String(object(jobs.npm).if), /inputs\.purpose == 'informational'/);
  assert.match(
    String(object(jobs.npm).if),
    /inputs\.purpose == 'publication' && needs\.cloudflare\.result == 'success'/,
  );
  const validate = (value: Record<string, unknown>) => {
    for (const [name, raw] of Object.entries(object(value.jobs))) {
      const job = object(raw);
      assert.equal(job.environment, name === "cloudflare" ? "production" : "npm-release");
      assert.ok(Array.isArray(job.steps));
      const steps = job.steps.map(object);
      assert.match(String(steps[0]?.uses), /^step-security\/harden-runner@[a-f0-9]{40}$/);
      assert.equal(object(steps[0]?.with)["egress-policy"], "block");
      const condition =
        name === "cloudflare"
          ? "inputs.purpose != 'informational'"
          : "inputs.purpose == 'publication'";
      const authenticated = steps.findIndex((s) =>
        String(s.run).includes("access-evidence.ts authenticate"),
      );
      const recorded = steps.findIndex((s) =>
        String(s.run).includes(
          `access-evidence.ts ${name === "cloudflare" ? "cloudflare" : "publication"} `,
        ),
      );
      assert.ok(authenticated >= 0 && recorded > authenticated);
      assert.equal(steps[authenticated]?.if, condition);
      for (const key of ["CLOUDFLARE_ACCOUNT_ID", "CLOUDFLARE_API_TOKEN", "NPM_TOKEN"])
        assert.equal(object(steps[authenticated]?.env)[key], undefined);
      assert.equal(steps[recorded]?.if, condition);
      assert.equal(object(steps[recorded]?.env).GITHUB_TOKEN, "$" + "{{ github.token }}");
      const probe = steps.find((s) => String(s.run) === `node scripts/check-access.ts ${name}`);
      assert.ok(probe);
      assert.equal(probe.if, "inputs.purpose == 'informational'");
      const uploads = steps.filter((s) => String(s.uses).startsWith("actions/upload-artifact@"));
      assert.equal(uploads.length, 1);
      assert.equal(uploads[0]?.if, condition);
      assert.equal(object(uploads[0]?.with)["if-no-files-found"], "error");
      assert.equal(object(uploads[0]?.with)["retention-days"], 30);
      const checkout = steps.find((s) => String(s.uses).startsWith("actions/checkout@"));
      assert.equal(object(checkout?.with)["persist-credentials"], false);
    }
  };
  validate(access);
  const bad = structuredClone(access);
  const steps = object(object(bad.jobs).cloudflare).steps;
  assert.ok(Array.isArray(steps));
  const auth = steps
    .map(object)
    .find((s) => String(s.run).includes("access-evidence.ts authenticate"));
  assert.ok(auth);
  object(auth.env).CLOUDFLARE_API_TOKEN = "synthetic-only";
  assert.throws(() => validate(bad));
  const deploySource = await readFile(resolve(repository, "scripts/deploy-smoke.ts"), "utf8");
  const operation = deploySource.slice(
    deploySource.indexOf("export async function operateDeployment("),
  );
  assert.ok(
    operation.indexOf("assertTarget(target)") < operation.indexOf("const gate = await execute("),
  );
  assert.match(operation, /"--account-binding-sha256",\s+target\.accountBindingSha256/);
  assert.match(
    operation,
    /"--proofs",\s+typeof proofSources === "string" \? proofSources : proofSources\.deployment/,
  );
  assert.match(operation, /\["--proofs-sha256", proofSources\.deploymentSha256\]/);
  assert.match(operation, /const proofsPath = .*proofSources\.lineage/);
  assert.match(operation, /const \{ proofs \} = await readProofBundle\(proofsPath\)/);
  const refresh = deploySource.slice(
    deploySource.indexOf("export async function refreshReadiness("),
  );
  assert.match(refresh, /operateDeployment\(\s*"verify",/);
  assert.match(
    refresh,
    /lineage: string\(context\.proofsPath\),\s+deployment: string\(context\.deploymentProofsPath\),\s+deploymentSha256,/,
  );
});

test("workflow topology keeps target credentials in fixed slots, publication after readiness, and finalization after publication", async () => {
  const release = object(
    parse(await readFile(resolve(repository, ".github/workflows/release.yml"), "utf8")),
  );
  const deploy = object(
    parse(await readFile(resolve(repository, ".github/workflows/deploy.yml"), "utf8")),
  );
  const jobs = object(release.jobs);
  assert.equal(
    object(release.env).FORTIPI_CANDIDATE_REFERENCE,
    "$" + "{{ inputs.operation == 'publish' && inputs.candidate || '' }}",
  );
  assert.equal(object(deploy.env).FORTIPI_CANDIDATE_REFERENCE, "$" + "{{ inputs.candidate }}");
  const finalSteps = object(jobs.finalize).steps;
  assert.ok(Array.isArray(finalSteps));
  assert.ok(
    String(object(object(finalSteps[0]).with)["allowed-endpoints"])
      .split(/\s+/)
      .includes("uploads.github.com:443"),
  );
  assert.deepEqual(object(jobs.publish).needs, ["proofs", "readiness"]);
  assert.deepEqual(object(jobs["final-readiness"]).needs, ["proofs", "publish"]);
  assert.deepEqual(object(jobs.finalize).needs, ["proofs", "publish", "final-readiness"]);
  assert.deepEqual(object(jobs["native-receipt"]).needs, ["candidate", "native"]);
  const assertJobs = (workflow: Record<string, unknown>, workflowPath: string) => {
    for (const [name, raw] of Object.entries(object(workflow.jobs))) {
      const job = object(raw);
      assert.ok(Array.isArray(job.steps));
      const steps = job.steps.map(object);
      assertRunnerHardeningPolicy(workflowPath, workflow.permissions, workflow.env, name, job);
      const permissions = object(job.permissions ?? {});
      if (permissions["id-token"] === "write") assert.equal(name, "publish");
      if (permissions.contents === "write") assert.equal(name, "finalize");
      for (const step of steps) {
        if (step.uses) assert.match(String(step.uses), /@[a-f0-9]{40}$/);
        if (String(step.uses).startsWith("actions/checkout"))
          assert.equal(object(step.with)["persist-credentials"], false);
        if (String(step.uses).startsWith("actions/upload-artifact"))
          assert.ok(Number(object(step.with)["retention-days"]) >= 30);
        const env = object(step.env ?? {});
        if (env.NPM_TOKEN) {
          assert.equal(name, "publish");
          assert.equal(job.environment, "npm-release");
        }
        if (env.CLOUDFLARE_API_TOKEN || env.CLOUDFLARE_ACCOUNT_ID) {
          assert.ok(
            [
              "readiness",
              "final-readiness",
              "initial-installed-deployment",
              "live-device-a",
              "live-device-b",
              "operate",
            ].includes(name),
          );
          assert.match(
            String(job.environment),
            /== 'paid-validation' && 'paid-validation' \|\| 'production'/,
          );
        }
        if (env.FORTIPI_ADMIN_TOKEN) {
          assert.ok(
            [
              "readiness",
              "final-readiness",
              "initial-installed-deployment",
              "live-device-a",
              "live-device-b",
              "live-device-cleanup",
              "operate",
            ].includes(name),
          );
          assert.match(
            String(job.environment),
            /== 'paid-validation' && 'paid-validation' \|\| 'production'/,
          );
        }
      }
      if (
        [
          "initial-installed-deployment",
          "live-device-a",
          "live-device-b",
          "live-device-cleanup",
          "operate",
        ].includes(name)
      ) {
        const installed = steps.findIndex((step) =>
          String(step.run).includes("live-device-evidence.ts install "),
        );
        const exposed = steps.findIndex((step) => {
          const env = object(step.env ?? {});
          return Boolean(
            env.FORTIPI_ADMIN_TOKEN || env.CLOUDFLARE_API_TOKEN || env.CLOUDFLARE_ACCOUNT_ID,
          );
        });
        assert.ok(
          installed >= 0 && exposed > installed,
          "Own credential-free install must precede every protected device call",
        );
      }
      if (name === "readiness" || name === "final-readiness") {
        assert.ok(object(object(job.strategy).matrix).target);
        const install = steps.findIndex((s) => String(s.run).includes("prepare-readiness"));
        const protectedCall = steps.findIndex((s) => object(s.env ?? {}).CLOUDFLARE_API_TOKEN);
        assert.ok(
          install >= 0 && protectedCall > install,
          "Retained distribution must install before credentials are exposed",
        );
        assert.equal(object(steps[install]?.env).GITHUB_TOKEN, "$" + "{{ github.token }}");
        const prepare = String(steps[install]?.run);
        const root = /--directory "([^"]+)"/.exec(prepare)?.[1];
        assert.ok(root?.startsWith("$RUNNER_TEMP/"));
        const path = `${root}/readiness-context.json`;
        assert.equal(/--out "([^"]+)"/.exec(prepare)?.[1], path);
        const refresh = String(steps[protectedCall]?.run);
        assert.match(refresh, /^node scripts\/deploy-smoke\.ts readiness /);
        assert.equal(/--context "([^"]+)"/.exec(refresh)?.[1], path);
        const upload = steps.find((s) => String(s.uses).startsWith("actions/upload-artifact"));
        assert.ok(upload);
        assert.match(String(object(upload.with).name), /matrix.target.target.backend/);
      }
    }
  };
  assertJobs(release, ".github/workflows/release.yml");
  assertJobs(deploy, ".github/workflows/deploy.yml");
  const assertDeviceDag = (workflow: Record<string, unknown>) => {
    const jobs = object(workflow.jobs);
    assert.equal(object(jobs["initial-installed-deployment"]).needs, "proofs");
    assert.equal(object(jobs["live-device-a"]).needs, "initial-installed-deployment");
    assert.equal(object(jobs["live-device-b"]).needs, "live-device-a");
    assert.deepEqual(object(jobs["live-device-cleanup"]).needs, [
      "initial-installed-deployment",
      "live-device-a",
      "live-device-b",
    ]);
    assert.match(String(object(jobs["live-device-cleanup"]).if), /always\(\)/);
    const initialSteps = object(jobs["initial-installed-deployment"]).steps;
    assert.ok(Array.isArray(initialSteps));
    const cutoverUpload = initialSteps
      .map(object)
      .find((step) => String(object(step.with ?? {}).name).startsWith("control-cutover-"));
    assert.ok(cutoverUpload);
    assert.equal(cutoverUpload.if, "always() && inputs.operation != 'recover'");
    assert.equal(object(cutoverUpload.with)["if-no-files-found"], "warn");
    const cutoverPaths = String(object(cutoverUpload.with).path).split("\n");
    const runnerTemp = "$" + "{{ runner.temp }}";
    for (const path of [
      `${runnerTemp}/cutover-intent.json`,
      `${runnerTemp}/cutover-receipt.json`,
      `${runnerTemp}/selection/cutover-intent.json`,
      `${runnerTemp}/selection/cutover-receipt.json`,
    ])
      assert.ok(cutoverPaths.includes(path));
    const recoveryState = initialSteps
      .map(object)
      .find((step) =>
        String(object(step.with ?? {}).name).startsWith("post-cutover-recovery-state-"),
      );
    assert.ok(recoveryState);
    const recoveryPaths = String(object(recoveryState.with).path).split("\n");
    assert.equal(
      recoveryPaths.some((path) => path.includes("cutover-receipt.json")),
      false,
    );
    assert.ok(recoveryPaths.includes(`${runnerTemp}/devices`));
    assert.deepEqual(object(jobs.operate).needs, [
      "proofs",
      "initial-installed-deployment",
      "live-device-a",
      "live-device-b",
      "live-device-cleanup",
    ]);
    for (const phase of [
      "proofs",
      "initial-installed-deployment",
      "live-device-a",
      "live-device-b",
      "live-device-cleanup",
    ])
      assert.ok(String(object(jobs.operate).if).includes(`needs.${phase}.result == 'success'`));
  };
  assertDeviceDag(deploy);
  const premature = structuredClone(deploy);
  const deviceJob = object(object(premature.jobs)["live-device-a"]);
  assert.ok(Array.isArray(deviceJob.steps));
  object(deviceJob.steps[0]).env = { FORTIPI_ADMIN_TOKEN: "synthetic-test-value" };
  assert.throws(
    () => assertJobs(premature, ".github/workflows/deploy.yml"),
    /credential-free install/,
  );
  const missingCleanup = structuredClone(deploy);
  object(object(missingCleanup.jobs).operate).needs = [
    "proofs",
    "initial-installed-deployment",
    "live-device-a",
    "live-device-b",
  ];
  assert.throws(() => assertDeviceDag(missingCleanup));
  const fault = structuredClone(release);
  object(object(fault.jobs).readiness).environment = "$" + "{{ matrix.target.target.slot }}";
  assert.throws(() => assertJobs(fault, ".github/workflows/release.yml"), /paid-validation/);
});

test("read-only readiness jobs build evidence imports before consuming them", async () => {
  const release = object(
    parse(await readFile(resolve(repository, ".github/workflows/release.yml"), "utf8")),
  );
  for (const job of ["readiness", "final-readiness"]) {
    const rawSteps = object(object(release.jobs)[job]).steps;
    assert.ok(Array.isArray(rawSteps));
    const steps = rawSteps.map(object);
    const frozen = steps.findIndex((step) => step.run === "node scripts/install-dependencies.ts");
    const build = steps.findIndex(
      (step) => step.run === "node scripts/build-workspaces.ts build:evidence",
    );
    const consume = steps.findIndex((step) =>
      String(step.run).startsWith("node scripts/prepare-release.ts descriptor --kind targets "),
    );
    assert.ok(frozen >= 0 && build > frozen && consume > build, `${job} needs the evidence build`);
    assert.equal(steps[build]?.if, undefined);
    assert.equal(steps[build]?.["continue-on-error"] ?? false, false);
    assert.deepEqual(steps[build]?.env ?? {}, {});
    assert.ok(!steps.some((step) => String(step.run).includes("playwright install")));
  }
});

test("fresh deployment operate provisions pinned Chromium before credentials with reviewed egress", async () => {
  const deploy = object(
    parse(await readFile(resolve(repository, ".github/workflows/deploy.yml"), "utf8")),
  );
  const release = object(
    parse(await readFile(resolve(repository, ".github/workflows/release.yml"), "utf8")),
  );
  const command =
    "printf '%s\\n' 'http://archive.ubuntu.com/ubuntu' | sudo tee /etc/apt/apt-mirrors.txt >/dev/null && timeout --signal=TERM --kill-after=30s 10m pnpm exec playwright install --with-deps chromium";
  const requiredEndpoints = [
    "cdn.playwright.dev:443",
    "playwright.download.prss.microsoft.com:443",
    "archive.ubuntu.com:80",
    "packages.microsoft.com:443",
  ];
  const assertEndpoints = (workflow: Record<string, unknown>, jobName: string) => {
    const steps = object(object(workflow.jobs)[jobName]).steps;
    assert.ok(Array.isArray(steps));
    const endpoints = String(object(object(steps[0]).with)["allowed-endpoints"]).split(/\s+/);
    assert.deepEqual(
      endpoints.filter((endpoint) => /playwright|microsoft|ubuntu/.test(endpoint)).sort(),
      [...requiredEndpoints].sort(),
      "Use only reviewed provisioning endpoints",
    );
  };
  const assertPrerequisite = (workflow: Record<string, unknown>) => {
    const job = object(object(workflow.jobs).operate);
    assert.ok(Array.isArray(job.steps));
    const steps = job.steps.map(object);
    const frozen = steps.findIndex((step) => step.run === "node scripts/install-dependencies.ts");
    const browser = steps.findIndex((step) => step.run === command);
    assert.ok(frozen >= 0 && browser > frozen, "Pinned Chromium must follow frozen dependencies");
    assert.equal(steps.filter((step) => step.run === command).length, 1);
    assert.equal(steps[browser]?.if, undefined, "Required browser provisioning cannot be skipped");
    assert.deepEqual(steps[browser]?.env ?? {}, {});
    const credentials = steps.findIndex((step) => {
      const env = object(step.env ?? {});
      return Boolean(
        env.CLOUDFLARE_API_TOKEN || env.CLOUDFLARE_ACCOUNT_ID || env.FORTIPI_ADMIN_TOKEN,
      );
    });
    assert.ok(credentials > browser, "Chromium must be provisioned before credentials");
    const authorizations = steps
      .map((step, index) => ({ index, step }))
      .filter(({ step }) => String(step.run ?? "").includes("live-device-evidence.ts authorize"));
    assert.equal(authorizations.length, 3);
    const firstAuthorization = authorizations[0];
    assert.ok(firstAuthorization);
    assert.ok(firstAuthorization.index > browser);
    for (const { step } of authorizations) {
      const env = object(step.env);
      assert.ok(env.GITHUB_TOKEN);
      assert.equal(env.CLOUDFLARE_API_TOKEN, undefined);
      assert.equal(env.CLOUDFLARE_ACCOUNT_ID, undefined);
      assert.equal(env.FORTIPI_ADMIN_TOKEN, undefined);
    }
    const providerRecovery = steps.find((step) =>
      String(step.run ?? "").includes("live-recovery-evidence.ts provider"),
    );
    assert.ok(providerRecovery);
    assert.equal(
      object(providerRecovery.env).FORTIPI_CURRENT_DEVICE_JOB_PATH,
      "$" + "{{ runner.temp }}/current-device-job-recovery.json",
    );
    const applicationEvidence = steps.find((step) =>
      String(step.run ?? "").includes("deploy-smoke.ts evidence"),
    );
    assert.ok(applicationEvidence);
    assert.equal(
      object(applicationEvidence.env).FORTIPI_CURRENT_DEVICE_JOB_PATH,
      "$" + "{{ runner.temp }}/current-device-job-evidence.json",
    );
    assert.match(String(steps[0]?.uses), /^step-security\/harden-runner@[a-f0-9]{40}$/);
    const hardener = object(steps[0]?.with);
    assert.equal(hardener["egress-policy"], "block");
    assertEndpoints(workflow, "operate");
  };
  const candidate = object(object(release.jobs).candidate);
  assert.ok(Array.isArray(candidate.steps));
  assert.ok(candidate.steps.some((step) => object(step).run === command));
  assertEndpoints(release, "candidate");
  const ci = object(parse(await readFile(resolve(repository, ".github/workflows/ci.yml"), "utf8")));
  assertEndpoints(ci, "policy-and-integration");
  assertPrerequisite(deploy);
  const missing = structuredClone(deploy);
  const missingSteps = object(object(missing.jobs).operate).steps;
  assert.ok(Array.isArray(missingSteps));
  missingSteps.splice(
    missingSteps.findIndex((step) => object(step).run === command),
    1,
  );
  assert.throws(() => assertPrerequisite(missing), /Pinned Chromium/);
  const exposed = structuredClone(deploy);
  const exposedSteps = object(object(exposed.jobs).operate).steps;
  assert.ok(Array.isArray(exposedSteps));
  object(exposedSteps[0]).env = { CLOUDFLARE_API_TOKEN: "synthetic-test-value" };
  assert.throws(() => assertPrerequisite(exposed), /before credentials/);
  for (const endpoint of ["*.playwright.dev:443", "*.ubuntu.com:80", "*.microsoft.com:443"]) {
    for (const [workflow, job] of [
      [deploy, "operate"],
      [release, "candidate"],
      [ci, "policy-and-integration"],
    ] as const) {
      const broad = structuredClone(workflow);
      const broadSteps = object(object(broad.jobs)[job]).steps;
      assert.ok(Array.isArray(broadSteps));
      object(object(broadSteps[0]).with)["allowed-endpoints"] += ` ${endpoint}`;
      assert.throws(() => assertEndpoints(broad, job), /reviewed provisioning endpoints/);
    }
  }
});

test("CI authenticates a retained candidate without repacking and source CI requires the qualified image port", async () => {
  const ci = object(parse(await readFile(resolve(repository, ".github/workflows/ci.yml"), "utf8")));
  const release = object(
    parse(await readFile(resolve(repository, ".github/workflows/release.yml"), "utf8")),
  );
  assert.ok(object(object(ci.on).workflow_dispatch).inputs);
  const job = object(object(ci.jobs)["policy-and-integration"]);
  assert.match(String(job.if), /refs\/heads\/main/);
  assert.deepEqual(job.permissions, { contents: "read", actions: "read" });
  assert.ok(Array.isArray(job.steps));
  const steps = job.steps.map(object);
  const run = (s: Record<string, unknown>) => String(s.run ?? "");
  const dispatch = steps.filter((s) => s.if === "github.event_name == 'workflow_dispatch'");
  assert.ok(dispatch.some((s) => run(s).includes("build:evidence")));
  assert.ok(dispatch.some((s) => run(s).includes("retained-evidence")));
  assert.equal(
    dispatch.some((s) => /candidate:local|--scope|pnpm run build\b/.test(run(s))),
    false,
  );
  const verify = steps.findIndex((s) => run(s).includes("retained-evidence"));
  const prove = steps.findIndex((s) => run(s).includes("evidence --mode local"));
  const upload = steps.findIndex((s) => String(s.uses).startsWith("actions/upload-artifact"));
  assert.ok(verify > 0 && prove > verify && upload > prove);
  assert.equal(object(steps[upload]?.with)["if-no-files-found"], "error");
  assert.equal(object(steps[upload]?.with)["retention-days"], 30);
  assert.equal(object(steps[upload]?.with).name, "$" + "{{ steps.retained.outputs.artifact }}");
  assert.ok(
    steps.some(
      (s) => object(s.env ?? {}).IMAGE_REFERENCE === "$" + "{{ vars.FORTIPI_IMAGE_REFERENCE }}",
    ),
  );
  assert.ok(steps.some((s) => run(s).includes("prepare-release.ts image")));
  assert.equal(
    object(object(ci.jobs)["native-executor"]).if,
    "github.event_name != 'workflow_dispatch'",
  );
  const candidateSteps = object(object(release.jobs).candidate).steps;
  assert.ok(Array.isArray(candidateSteps));
  assert.equal(
    candidateSteps.map(object).some((s) => run(s).includes("evidence --mode local")),
    false,
  );
  const aliases = await readFile(resolve(repository, "scripts/build-workspaces.ts"), "utf8");
  assert.ok(
    aliases.includes('["scripts/prepare-release.ts", "evidence", "--mode", "local", ...extra]'),
  );
  assert.equal(aliases.includes('["tests/clients/run-evidence.ts", "local", ...extra]'), false);
});

test("selection cleanup recovery authenticates historical custody without becoming release authority", async () => {
  const path = ".github/workflows/selection-cleanup-recovery.yml",
    workflow = object(parse(await readFile(resolve(repository, path), "utf8"))),
    inputs = object(object(object(workflow.on).workflow_dispatch).inputs),
    job = object(object(workflow.jobs)["selection-cleanup-recovery"]);
  assert.deepEqual(Object.keys(inputs).sort(), [
    "candidate",
    "confirm",
    "custody",
    "ownership",
    "target",
  ]);
  assert.deepEqual(workflow.permissions, { contents: "read", actions: "read" });
  assert.deepEqual(workflow.env, { CI: "true", OPERATION: "recover" });
  assert.equal(job.environment, "production");
  assert.equal(job["timeout-minutes"], 10);
  assert.match(String(job.if), /refs\/heads\/main/);
  assertRunnerHardeningPolicy(
    path,
    workflow.permissions,
    workflow.env,
    "selection-cleanup-recovery",
    job,
  );
  assert.ok(Array.isArray(job.steps));
  const steps = job.steps.map(object),
    authorization = steps.findIndex((step) =>
      String(step.run).includes("selection-cleanup-recovery.ts authorize"),
    ),
    recovery = steps.findIndex((step) =>
      String(step.run).includes("selection-cleanup-recovery.ts recover"),
    ),
    upload = steps.findIndex((step) => String(step.uses).startsWith("actions/upload-artifact@"));
  assert.ok(authorization > 0 && recovery > authorization && upload > recovery);
  assert.equal(object(steps[authorization]?.env).GITHUB_TOKEN, "$" + "{{ github.token }}");
  assert.equal(object(steps[authorization]?.env).FORTIPI_ADMIN_TOKEN, undefined);
  assert.equal(object(steps[recovery]?.env).GITHUB_TOKEN, "");
  assert.equal(
    object(steps[recovery]?.env).FORTIPI_ADMIN_TOKEN,
    "$" + "{{ secrets.FORTIPI_ADMIN_TOKEN }}",
  );
  for (const step of steps.slice(0, recovery)) {
    const env = object(step.env ?? {});
    assert.equal(env.FORTIPI_ADMIN_TOKEN, undefined);
    assert.equal(env.CLOUDFLARE_API_TOKEN, undefined);
    assert.equal(env.CLOUDFLARE_ACCOUNT_ID, undefined);
  }
  assert.match(String(object(steps[upload]?.with).name), /^selection-recovery-/);
  assert.equal(object(steps[upload]?.with)["if-no-files-found"], "error");
  assert.equal(object(steps[upload]?.with)["retention-days"], 30);
  assert.equal(
    steps.some((step) =>
      /operateSelection|operateDeployment|live-device-evidence\.ts phase/.test(
        String(step.run ?? ""),
      ),
    ),
    false,
  );
  const source = await readFile(
      resolve(repository, "scripts/selection-cleanup-recovery.ts"),
      "utf8",
    ),
    execute = source.slice(
      source.indexOf("export async function executeAuthorizedSelectionCleanup"),
    );
  assert.match(source, /request\.verifyArtifact\(candidateReference, "candidate\.json"\)/);
  assert.doesNotMatch(source, /verifyArtifactMembers\(\s*candidateReference/);
  assert.ok(execute.indexOf("canonicalAuthorization(authorizationPath)") >= 0);
  assert.ok(
    execute.indexOf("canonicalAuthorization(authorizationPath)") <
      execute.indexOf("process.env.FORTIPI_ADMIN_TOKEN"),
  );
  assert.match(execute, /recoveryOnly: true/);
  assert.match(execute, /qualified: false/);
});

test("recovery artifacts are live, verify artifacts independent, and recovery emits no cutover output", async () => {
  const deploy = object(
    parse(await readFile(resolve(repository, ".github/workflows/deploy.yml"), "utf8")),
  );
  const operate = object(object(deploy.jobs).operate);
  assert.ok(Array.isArray(operate.steps));
  const steps = operate.steps.map(object);
  const retain = steps.find((step) =>
    String(step.run).includes("deploy-smoke.ts retain-operation"),
  );
  assert.ok(retain);
  assert.match(
    String(retain.run),
    /--kind "\$\{\{ inputs\.operation == 'verify' && 'independent' \|\| 'live' \}\}"/,
  );
  const upload = steps.find((step) =>
    String(object(step.with ?? {}).name).includes(
      "inputs.operation != 'verify' && 'live' || 'independent'",
    ),
  );
  assert.ok(upload);
  const initial = object(object(deploy.jobs)["initial-installed-deployment"]);
  assert.ok(Array.isArray(initial.steps));
  const cutover = initial.steps
    .map(object)
    .find((step) => String(object(step.with ?? {}).name).startsWith("control-cutover-"));
  assert.equal(cutover?.if, "always() && inputs.operation != 'recover'");
  const source = await readFile(resolve(repository, "scripts/deploy-smoke.ts"), "utf8");
  assert.match(source, /retainedOperation === "verify"\s*\? "independent"\s*:\s*"live"/);
  const live = await readFile(resolve(repository, "scripts/live-recovery-evidence.ts"), "utf8");
  assert.match(live, /process\.env\.OPERATION === "recover"/);
  assert.match(live, /if \(operation !== "verify"\)/);
});

test("deployment workflow and command entrypoints reject credential co-hold", async () => {
  const deploy = object(
    parse(await readFile(resolve(repository, ".github/workflows/deploy.yml"), "utf8")),
  );
  const workflowEnv = object(deploy.env ?? {});
  const assertSeparated = (workflow: Record<string, unknown>) => {
    for (const [jobName, rawJob] of Object.entries(object(workflow.jobs))) {
      const job = object(rawJob);
      const jobEnv = { ...workflowEnv, ...object(job.env ?? {}) };
      assert.equal(
        Boolean(jobEnv.FORTIPI_ADMIN_TOKEN) &&
          Boolean(jobEnv.CLOUDFLARE_API_TOKEN || jobEnv.CLOUDFLARE_ACCOUNT_ID),
        false,
        `${jobName} job environment co-holds provider and application authority`,
      );
      assert.ok(Array.isArray(job.steps));
      for (const [index, rawStep] of job.steps.entries()) {
        const step = object(rawStep);
        const env = { ...jobEnv, ...object(step.env ?? {}) };
        assert.equal(
          Boolean(env.FORTIPI_ADMIN_TOKEN) &&
            Boolean(env.CLOUDFLARE_API_TOKEN || env.CLOUDFLARE_ACCOUNT_ID),
          false,
          `${jobName} step ${index} co-holds provider and application authority`,
        );
      }
    }
  };
  assertSeparated(deploy);
  for (const [jobName, rawJob] of Object.entries(object(deploy.jobs))) {
    const job = object(rawJob);
    assert.ok(Array.isArray(job.steps));
    for (const [index, rawStep] of job.steps.entries()) {
      const step = object(rawStep);
      const env = object(step.env ?? {});
      if (!env.CLOUDFLARE_API_TOKEN && !env.CLOUDFLARE_ACCOUNT_ID && !env.FORTIPI_ADMIN_TOKEN)
        continue;
      const fault = structuredClone(deploy);
      const faultJob = object(object(fault.jobs)[jobName]);
      assert.ok(Array.isArray(faultJob.steps));
      const faultStep = object(faultJob.steps[index]);
      if (faultStep.env === undefined) faultStep.env = {};
      const faultEnv = object(faultStep.env);
      if (env.FORTIPI_ADMIN_TOKEN) faultEnv.CLOUDFLARE_API_TOKEN = "synthetic-provider";
      else faultEnv.FORTIPI_ADMIN_TOKEN = "synthetic-application";
      assert.throws(() => assertSeparated(fault), /co-holds/);
    }
  }
  const providerCommands = [
    "live-selection-evidence.ts provider",
    "live-device-evidence.ts observe-phase",
    "live-device-evidence.ts observe ",
    "live-recovery-evidence.ts provider",
    "deploy-smoke.ts observe-installed",
  ];
  const applicationCommands = [
    "live-selection-evidence.ts application",
    "live-device-evidence.ts initial ",
    "live-device-evidence.ts phase ",
    "live-recovery-evidence.ts prepare",
    "deploy-smoke.ts evidence",
    "deploy-smoke.ts authenticate-installed",
  ];
  for (const rawJob of Object.values(object(deploy.jobs))) {
    const job = object(rawJob);
    assert.ok(Array.isArray(job.steps));
    for (const rawStep of job.steps) {
      const step = object(rawStep);
      const run = String(step.run ?? "");
      const env = object(step.env ?? {});
      if (providerCommands.some((command) => run.includes(command))) {
        assert.ok(env.CLOUDFLARE_API_TOKEN && env.CLOUDFLARE_ACCOUNT_ID, run);
        assert.equal(env.FORTIPI_ADMIN_TOKEN, undefined, run);
      }
      if (applicationCommands.some((command) => run.includes(command))) {
        assert.ok(env.FORTIPI_ADMIN_TOKEN, run);
        assert.equal(env.CLOUDFLARE_API_TOKEN, undefined, run);
        assert.equal(env.CLOUDFLARE_ACCOUNT_ID, undefined, run);
      }
      if (run.includes("deploy-smoke.ts retain-operation")) {
        assert.equal(env.FORTIPI_ADMIN_TOKEN, undefined, run);
        assert.equal(env.CLOUDFLARE_API_TOKEN, undefined, run);
        assert.equal(env.CLOUDFLARE_ACCOUNT_ID, undefined, run);
      }
    }
  }
  for (const path of [
    "scripts/deploy-smoke.ts",
    "scripts/live-device-evidence.ts",
    "scripts/live-selection-evidence.ts",
    "scripts/live-recovery-evidence.ts",
  ]) {
    const source = await readFile(resolve(repository, path), "utf8");
    assert.doesNotMatch(
      source,
      /process\.env\.(?:CLOUDFLARE_API_TOKEN|CLOUDFLARE_ACCOUNT_ID|FORTIPI_ADMIN_TOKEN)/,
    );
  }
  const deploySource = await readFile(resolve(repository, "scripts/deploy-smoke.ts"), "utf8");
  assert.doesNotMatch(deploySource, /LegacyAdmin|legacyAdmin|legacyCheckpoint/);
  const recoverySource = await readFile(
    resolve(repository, "scripts/platform-recovery.ts"),
    "utf8",
  );
  assert.doesNotMatch(recoverySource, /application(?:AdminToken|Transport)/);
  const authority = await import("../../credential-authority.ts");
  const original = { ...process.env };
  try {
    process.env.CLOUDFLARE_API_TOKEN = "provider";
    process.env.CLOUDFLARE_ACCOUNT_ID = "a".repeat(32);
    process.env.FORTIPI_ADMIN_TOKEN = "application-admin-token-at-least-32-bytes";
    assert.throws(() => authority.assertProviderAuthorityOnly(), /application admin authority/);
    assert.throws(() => authority.assertApplicationAuthorityOnly(), /provider authority/);
    assert.throws(() => authority.assertTokenFreeAuthority(), /deployment authority/);
  } finally {
    for (const key of ["CLOUDFLARE_API_TOKEN", "CLOUDFLARE_ACCOUNT_ID", "FORTIPI_ADMIN_TOKEN"]) {
      if (original[key] === undefined) delete process.env[key];
      else process.env[key] = original[key];
    }
  }
});

test("post-cutover recovery executes stage-safe commands with immediate authenticated uploads", async () => {
  const deploy = object(
    parse(await readFile(resolve(repository, ".github/workflows/deploy.yml"), "utf8")),
  );
  const inputs = object(object(object(deploy.on).workflow_dispatch).inputs);
  assert.deepEqual(object(inputs.operation).options, ["deploy", "recover", "verify"]);
  assert.equal(object(inputs.recovery).default, "{}");
  assert.equal(object(deploy.env).FORTIPI_POST_CUTOVER_RECOVERY, "$" + "{{ inputs.recovery }}");
  const jobs = object(deploy.jobs);
  const cleanupCondition = String(object(jobs["live-device-cleanup"]).if);
  assert.ok(cleanupCondition.includes("inputs.operation != 'recover'"));
  assert.ok(cleanupCondition.includes("needs.initial-installed-deployment.result == 'success'"));
  const rawSteps = object(jobs["initial-installed-deployment"]).steps;
  assert.ok(Array.isArray(rawSteps));
  const steps = rawSteps.map(object);
  const command = (needle: string) => {
    const matches = steps
      .map((step, index) => ({ step, index }))
      .filter(({ step }) => String(step.run ?? "").includes(needle));
    assert.equal(matches.length, 1, `Expected one ${needle} command`);
    const match = matches[0];
    assert.ok(match);
    return match;
  };
  const upload = (prefix: string) => {
    const matches = steps
      .map((step, index) => ({ step, index }))
      .filter(
        ({ step }) =>
          String(step.uses ?? "").startsWith("actions/upload-artifact@") &&
          String(object(step.with).name).startsWith(prefix),
      );
    assert.equal(matches.length, 1, `Expected one ${prefix} upload`);
    const match = matches[0];
    assert.ok(match);
    return match;
  };
  const preflight = command("post-cutover-deploy-recovery.ts preflight");
  assert.deepEqual(object(preflight.step.env), { GITHUB_TOKEN: "$" + "{{ github.token }}" });
  assert.ok(String(preflight.step.run).includes("--proofs"));
  const artifactReferences = steps.filter(({ run }) =>
    String(run ?? "").includes("post-cutover-deploy-recovery.ts artifact-reference"),
  );
  assert.equal(artifactReferences.length, 7);
  for (const step of artifactReferences)
    assert.match(
      String(step.run),
      /--artifact-digest 'sha256:\$\{\{ steps\.[^}]+\.outputs\.artifact-digest \}\}'/,
    );
  const intentDigest = command("post-cutover-deploy-recovery.ts intent-digest");
  const intentUpload = upload("post-cutover-recovery-intent-");
  const intentBind = command("--kind intent");
  assert.ok(preflight.index < intentDigest.index);
  assert.ok(intentDigest.index < intentUpload.index);
  assert.ok(intentUpload.index < intentBind.index);
  assert.match(String(intentBind.step.run), /post-cutover-deploy-recovery\.ts intent-environment/);
  assert.match(String(intentBind.step.run), /--reference .*artifact-intent\.json/);
  assert.match(String(intentBind.step.run), /--github-environment "\$GITHUB_ENV"/);
  const custody = command("post-cutover-deploy-recovery.ts custody");
  const phaseA = command("post-cutover-deploy-recovery.ts phase-a");
  const reclaim = command("post-cutover-deploy-recovery.ts reclaim");
  const phaseB = command("provider-phase --phase b");
  const application = command("recovery-application");
  const phaseF = command("provider-phase --phase f");
  const finalization = command("recovery-finalize");
  const stageCommands = [phaseB, application, phaseF, finalization];
  assert.deepEqual(
    stageCommands.map(({ index }) => index),
    stageCommands.map(({ index }) => index).toSorted((a, b) => a - b),
  );
  const providerStages = [phaseA, phaseB, phaseF];
  for (const { step } of providerStages) {
    const env = object(step.env);
    assert.ok(env.CLOUDFLARE_API_TOKEN && env.CLOUDFLARE_ACCOUNT_ID);
    assert.equal(env.FORTIPI_ADMIN_TOKEN, undefined);
    assert.equal(env.GITHUB_TOKEN, "");
    assert.equal(env.FORTIPI_FORBID_GITHUB_REQUESTS, "true");
    assert.equal(
      env.FORTIPI_CURRENT_DEVICE_JOB_PATH,
      "$" + "{{ runner.temp }}/current-device-job.json",
    );
    assert.equal(
      env.FORTIPI_POST_CUTOVER_RECOVERY_DIRECTORY,
      "$" + "{{ runner.temp }}/post-cutover-recovery",
    );
  }
  const applicationStages = [application, finalization];
  for (const { step } of applicationStages) {
    const env = object(step.env);
    assert.ok(env.FORTIPI_ADMIN_TOKEN);
    assert.equal(env.CLOUDFLARE_API_TOKEN, undefined);
    assert.equal(env.CLOUDFLARE_ACCOUNT_ID, undefined);
    assert.equal(env.GITHUB_TOKEN, "");
    assert.equal(env.FORTIPI_FORBID_GITHUB_REQUESTS, "true");
    assert.equal(
      env.FORTIPI_CURRENT_DEVICE_JOB_PATH,
      "$" + "{{ runner.temp }}/current-device-job.json",
    );
    assert.equal(
      env.FORTIPI_POST_CUTOVER_RECOVERY_DIRECTORY,
      "$" + "{{ runner.temp }}/post-cutover-recovery",
    );
  }
  assert.equal(object(custody.step.env).GITHUB_TOKEN, "");
  assert.equal(
    object(custody.step.env).FORTIPI_POST_CUTOVER_RECOVERY_DIRECTORY,
    "$" + "{{ runner.temp }}/post-cutover-recovery",
  );
  const reclaimEnv = object(reclaim.step.env);
  assert.equal(reclaimEnv.GITHUB_TOKEN, "");
  assert.ok(reclaimEnv.FORTIPI_ADMIN_TOKEN);
  assert.equal(
    reclaimEnv.FORTIPI_CURRENT_DEVICE_JOB_PATH,
    "$" + "{{ runner.temp }}/current-device-job.json",
  );
  assert.equal(
    reclaimEnv.FORTIPI_POST_CUTOVER_RECOVERY_DIRECTORY,
    "$" + "{{ runner.temp }}/post-cutover-recovery",
  );
  const phaseBUpload = upload("post-cutover-recovery-phase-b-");
  const partialUpload = upload("post-cutover-recovery-application-partial-");
  const phaseFUpload = upload("post-cutover-recovery-phase-f-");
  const completeUpload = upload("post-cutover-recovery-selection-state-");
  assert.ok(phaseBUpload.index > phaseB.index);
  assert.ok(partialUpload.index > application.index);
  assert.equal(partialUpload.step.if, "always() && inputs.operation == 'recover'");
  assert.ok(phaseFUpload.index > phaseF.index);
  assert.ok(completeUpload.index > finalization.index);
  const checkpointBinds = steps
    .map((step, index) => ({ step, index }))
    .filter(({ step }) => String(step.run ?? "").includes("bind-artifacts"));
  assert.equal(checkpointBinds.length, 2);
  for (const bind of checkpointBinds)
    assert.ok(
      String(bind.step.run).includes('--selection "$RUNNER_TEMP/selection/selection.json"'),
    );
  assert.ok(checkpointBinds[0] && checkpointBinds[0].index > finalization.index);
  assert.ok(checkpointBinds[0] && checkpointBinds[0].index < completeUpload.index);
  assert.ok(checkpointBinds[1] && checkpointBinds[1].index > completeUpload.index);
  const recoveryDeviceMatches = steps
    .map((step, index) => ({ step, index }))
    .filter(
      ({ step }) =>
        step.name ===
        "Provision or reconstruct recovery device state with application authority only",
    );
  assert.equal(recoveryDeviceMatches.length, 1);
  const recoveryDevice = recoveryDeviceMatches[0];
  assert.ok(recoveryDevice);
  const terminalUpload = upload("post-cutover-recovery-terminal-");
  assert.equal(terminalUpload.index, recoveryDevice.index + 1);
  assert.equal(terminalUpload.step.if, "inputs.operation == 'recover'");
  assert.equal(object(terminalUpload.step.with)["if-no-files-found"], "error");
  const runnerTemp = "$" + "{{ runner.temp }}";
  assert.deepEqual(String(object(terminalUpload.step.with).path).split("\n").filter(Boolean), [
    `${runnerTemp}/post-cutover-recovery/post-cutover-recovery-receipt.json`,
    `${runnerTemp}/deployment.json`,
    `${runnerTemp}/selection/selection.json`,
    `${runnerTemp}/devices/ownership/ownership.json`,
    `${runnerTemp}/devices/custody/custody.json`,
    `${runnerTemp}/devices/initial/deployment.json`,
    `${runnerTemp}/devices/initial/deployment.cli.json`,
    `${runnerTemp}/devices/initial/seed.json`,
    `${runnerTemp}/devices/initial/ownership.json`,
    `${runnerTemp}/devices/initial/selection.json`,
  ]);
  const terminalBind = command("--kind terminal");
  assert.equal(terminalBind.index, terminalUpload.index + 1);
  const terminalStatus = steps
    .map((step, index) => ({ step, index }))
    .find(({ step }) => step.name === "Persist token-free recovery terminal status");
  assert.ok(terminalStatus && terminalStatus.index > terminalBind.index);
  assert.equal(terminalStatus.step.if, "always() && inputs.operation == 'recover'");
  const recoverySource = await readFile(
    resolve(repository, "scripts/post-cutover-deploy-recovery.ts"),
    "utf8",
  );
  assert.doesNotMatch(recoverySource, /loadWorkflowCandidate/);
  assert.match(recoverySource, /loadLiveDeviceInstallation/);
});
