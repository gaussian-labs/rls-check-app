import path from "node:path";
import { fileURLToPath } from "node:url";
import { Worker } from "node:worker_threads";
import type { WorkerError, WorkerInput, WorkerOutput } from "./worker.js";

const DEFAULT_WORKER_PATH = path.join(path.dirname(fileURLToPath(import.meta.url)), "worker.js");

export class WorkerPool {
  private active = 0;
  private queue: Array<() => void> = [];

  constructor(
    private readonly maxConcurrency = 2,
    private readonly maxQueue = 16,
    private readonly timeoutMs = 10_000,
    private readonly workerPath = DEFAULT_WORKER_PATH
  ) {}

  run(input: WorkerInput): Promise<WorkerOutput> {
    if (this.queue.length >= this.maxQueue) {
      return Promise.reject(new Error("rls-check queue is full; please retry in a few seconds."));
    }
    return new Promise<WorkerOutput>((resolve, reject) => {
      const start = () => {
        this.active++;
        const worker = new Worker(this.workerPath, { workerData: input });
        let settled = false;

        const finish = (fn: () => void) => {
          if (settled) return;
          settled = true;
          clearTimeout(timer);
          this.active--;
          fn();
          const next = this.queue.shift();
          if (next) next();
        };

        const timer = setTimeout(() => {
          void worker.terminate();
          finish(() => reject(new Error(`rls-check timed out after ${this.timeoutMs}ms (worker terminated)`)));
        }, this.timeoutMs);

        worker.once("message", (msg: WorkerOutput | WorkerError) => {
          void worker.terminate();
          if (msg && msg.ok) {
            finish(() => resolve(msg));
          } else {
            finish(() => reject(new Error((msg as WorkerError)?.error || "Worker failed")));
          }
        });

        worker.once("error", (err) => {
          void worker.terminate();
          finish(() => reject(err));
        });

        worker.once("exit", (code) => {
          if (!settled) {
            finish(() => reject(new Error(`Worker exited unexpectedly with code ${code}`)));
          }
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
