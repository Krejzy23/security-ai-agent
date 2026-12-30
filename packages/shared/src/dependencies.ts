import { z } from 'zod';

export const componentSchema = z.object({
  name: z.string().max(214), version: z.string().max(100),
  direct: z.boolean(), instances: z.number().int().positive(),
  licenses: z.array(z.string().max(80)), missing: z.boolean(), unrecognized: z.boolean(),
  matches: z.array(z.object({ id: z.uuid(), severity: z.string(), rule: z.string() })),
});
export type Component = z.infer<typeof componentSchema>;
export const inventoryRefSchema = z.object({
  scanId: z.uuid(), createdAt: z.string(), branch: z.string().nullable(), captured: z.boolean(),
});
export type InventoryRef = z.infer<typeof inventoryRefSchema>;
export const dependencySnapshotSchema = z.object({
  scanId: z.uuid(), components: z.array(componentSchema), omitted: z.number().int().nonnegative(),
});
export type DependencySnapshot = z.infer<typeof dependencySnapshotSchema>;
