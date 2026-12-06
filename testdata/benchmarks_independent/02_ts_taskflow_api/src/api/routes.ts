import { WorkflowService } from "../services/workflow";
import { TaskStatus } from "../models/task";

export function registerTaskRoutes(app: any, svc: WorkflowService): void {
  app.post("/api/tasks", (req: any, res: any) => {
    const task = svc.createTask(String(req.body?.title || ""));
    res.status(201).json(task);
  });

  app.post("/api/tasks/:id/transition", (req: any, res: any) => {
    const updated = svc.transitionTask(req.params.id, req.body?.status as TaskStatus, () => {});
    res.status(200).json(updated);
  });

  app.post("/api/tasks/batch-cancel", (req: any, res: any) => {
    const count = svc.cancelBatch(req.body?.ids || []);
    res.status(200).json({ cancelled: count });
  });
}
