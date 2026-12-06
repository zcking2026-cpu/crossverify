export type TaskStatus = "queued" | "running" | "done" | "cancelled";

export interface WorkflowTask {
  id: string;
  title: string;
  status: TaskStatus;
  version: number;
}

export function canTransition(from: TaskStatus, to: TaskStatus): boolean {
  if (from === "queued") {
    return to === "running" || to === "cancelled";
  }
  if (from === "running") {
    return to === "done" || to === "cancelled";
  }
  return false;
}
