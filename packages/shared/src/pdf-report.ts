import { z } from 'zod';

export const pdfOptionsSchema = z.object({
  kind: z.enum(['executive', 'technical']),
  privacy: z.enum(['anonymous', 'internal']),
  comparison: z.boolean(),
  priorities: z.boolean(),
  locations: z.boolean(),
}).strict();
export type PdfOptions = z.infer<typeof pdfOptionsSchema>;

export const pdfSectionSchema = z.object({
  heading: z.string(), rows: z.array(z.object({ title: z.string(), lines: z.array(z.string()) }).strict()),
}).strict();
export type PdfSection = z.infer<typeof pdfSectionSchema>;

// The preview receives display copy only, never raw report objects or findings.
export const pdfContentSchema = z.object({
  kind: pdfOptionsSchema.shape.kind, privacy: pdfOptionsSchema.shape.privacy,
  subject: z.string(), context: z.string(), coverage: z.string(), gate: z.string(),
  metrics: z.array(z.object({label:z.string(), value:z.number().int().nonnegative()}).strict()).length(4),
  sections: z.array(pdfSectionSchema),
}).strict();
export const pdfCommentarySchema = z.object({
  document: pdfContentSchema,
  sentences: z.array(z.object({
    selected: z.string().min(1).max(180),
    variants: z.array(z.string().min(1).max(180)).min(2).max(8),
  }).strict()).min(1).max(4),
}).strict();
export type PdfCommentary = z.infer<typeof pdfCommentarySchema>;
export type PdfContent = z.infer<typeof pdfContentSchema>;
