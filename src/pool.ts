import path from "node:path";
import { fileURLToPath } from "node:url";
import { Worker } from "node:worker_threads";
import type { WorkerError, WorkerInput, WorkerOutput } from "./worker.js";

const DEFAULT_WORKER_PATH = path.join(path.dirname(fileURLToPath(import.meta.url)), "worker.js");

export class WorkerPool {
  private active = 0;
  private queue: Array<() => void> = [];

  constructor(
    private readonly maxConcurrency = 1,
    private readonly maxQueue = 16,
    private readonly timeoutMs = 8_000,
    private readonly workerPath = DEFAULT_WORKER_PATH,
    private readonly maxOldGenerationSizeMb = 512
  ) {}

  run(input: WorkerInput): Promise<WorkerOutput> {
    if (this.queue.length >= this.maxQueue) {
      return Promise.reject(new Error("rls-check queue is full; please retry in a few seconds."));
    }
    return new Promise<WorkerOutput>((resolve, reject) => {
      const start = () => {
        this.active++;
        const worker = new Worker(this.workerPath, {
          workerData: input,
          resourceLimits: { maxOldGenerationSizeMb: this.maxOldGenerationSizeMb },
        });
        let outcomeSet = false;
        let released = false;
        let savedResolve: ((v: WorkerOutput) => void) | undefined;
        let savedReject: ((e: Error) => void) | undefined;
        let resultValue: WorkerOutput | undefined;
        let resultError: Error | undefined;

        const settleOutcome = (fn: () => void) => {
          if (outcomeSet) return;
          outcomeSet = true;
          clearTimeout(timer);
          fn();
        };

        // Only release the concurrency slot AFTER the worker thread has actually exited
        // so two terminated WASM heaps never overlap inside a 1Gi container.
        const releaseSlot = () => {
          if (released) return;
          released = true;
          clearTimeout(timer);
          this.active--;
          if (resultValue !== undefined && savedResolve) savedResolve(resultValue);
          else if (resultError && savedReject) savedReject(resultError);
          const next = this.queue.shift();
          if (next) next();
        };

        savedResolve = resolve;
        savedReject = reject;

        const timer = setTimeout(() => {
          settleOutcome(() => {
            resultError = new Error(`rls-check timed out after ${this.timeoutMs}ms (worker terminated)`);
          });
          void worker.terminate();
        }, this.timeoutMs);

        worker.once("message", (msg: WorkerOutput | WorkerError) => {
          settleOutcome(() => {
            if (msg && msg.ok) resultValue = msg;
            else resultError = new Error((msg as WorkerError)?.error || "Worker failed");
          });
          void worker.terminate();
        });

        worker.once("error", (err) => {
          settleOutcome(() => {
            resultError = err instanceof Error ? err : new Error(String(err));
          });
          void worker.terminate();
        });

        worker.once("exit", (code) => {
          if (!outcomeSet) {
            resultError = new Error(`Worker exited unexpectedly with code ${code}`);
            outcomeSet = true;
          }
          releaseSlot();
        });
      };

      if (this.active < this.maxConcurrency) {
        start();
      } else {
        this.queue.push(start);
      }
    });
  }
}
