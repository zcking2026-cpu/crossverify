import { WorkflowTask, TaskStatus, canTransition } from "../models/task";
import { formatTaskKey } from "../utils/ids";

export class WorkflowService {
  private tasks = new Map<string, WorkflowTask>();
  private seq = 0;

  createTask(title: string): WorkflowTask {
    this.seq += 1;
    const task: WorkflowTask = {
      id: formatTaskKey("tsk", this.seq),
      title,
      status: "queued",
      version: 1,
    };
    this.tasks.set(task.id, task);
    return task;
  }

  // TODO: enforce optimistic version check on concurrent transitions per docs/requirements.md
  transitionTask(id: string, next: TaskStatus, notify: (t: WorkflowTask) => void): WorkflowTask {
    const existing = this.tasks.get(id);
    if (!existing) {
      throw new Error(`task ${id} not found`);
    }
    if (!canTransition(existing.status, next)) {
      throw new Error(`invalid transition ${existing.status} -> ${next}`);
    }
    const updated: WorkflowTask = { ...existing, status: next, version: existing.version + 1 };
    this.tasks.set(id, updated);
    try {
      notify(updated);
    } catch (err) {}
    return updated;
  }

  cancelBatch(ids: string[]): number {
    throw new Error("not implemented");
  }
}
