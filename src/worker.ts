import { parentPort, workerData } from "node:worker_threads";
import { diffContracts, type AccessContract, type ContractDrift } from "rls-check/dist/src/contract.js";
import { parseRlsToml } from "rls-check/dist/src/config.js";
import { runRlsCheckFromFiles, type MigrationFile, type ProbeReport } from "rls-check/dist/src/prober.js";

export interface WorkerInput {
  migrationDir: string;
  files: MigrationFile[];
  rlsTomlContent?: string;
  baseContractJson?: string;
}

export interface WorkerOutput {
  ok: true;
  migrationDir: string;
  report: ProbeReport;
  drifts: ContractDrift[];
  hasBaseContract: boolean;
  unacceptedFindings: ProbeReport["findings"];
  hasWidening: boolean;
}

export interface WorkerError {
  ok: false;
  error: string;
}

async function run() {
  const input = workerData as WorkerInput;
  const cfg = input.rlsTomlContent
    ? parseRlsToml(input.rlsTomlContent)
    : { anonAllowed: [], ignoreTables: ["schema_migrations", "spatial_ref_sys"], failOn: "high" as const };

  const report = await runRlsCheckFromFiles(input.files, {
    anonAllowedTables: cfg.anonAllowed,
    ignoreTables: cfg.ignoreTables,
  });

  let drifts: ContractDrift[] = [];
  let hasBaseContract = false;
  let accepted = new Set<string>();

  if (input.baseContractJson) {
    const base = JSON.parse(input.baseContractJson) as AccessContract;
    if (base && base.version === 1) {
      hasBaseContract = true;
      drifts = diffContracts(base, report.contract);
      accepted = new Set(base.acceptedFindings || []);
    }
  }

  const blocking =
    cfg.failOn === "critical"
      ? new Set(["CRITICAL"])
      : cfg.failOn === "medium"
        ? new Set(["CRITICAL", "HIGH", "MEDIUM"])
        : new Set(["CRITICAL", "HIGH"]);

  const unacceptedFindings = report.findings.filter(
    (f) => blocking.has(f.severity) && !accepted.has(`${f.ruleId}:${f.table}`)
  );
  const hasWidening = drifts.some((d) => d.kind === "widening");

  const out: WorkerOutput = {
    ok: true,
    migrationDir: input.migrationDir,
    report,
    drifts,
    hasBaseContract,
    unacceptedFindings,
    hasWidening,
  };
  parentPort?.postMessage(out);
}

run().catch((err) => {
  const msg: WorkerError = { ok: false, error: err instanceof Error ? err.message : String(err) };
  parentPort?.postMessage(msg);
});
