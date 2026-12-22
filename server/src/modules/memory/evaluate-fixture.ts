import { readFile } from 'node:fs/promises';
import { z } from 'zod';
import { prioritySchema } from '@appsec/shared';
import { evaluatePriorities } from './evaluation.js';

const labels = z.array(z.object({ id: z.string(), expected: prioritySchema, scenario: z.string() })).parse(
  JSON.parse(await readFile(new URL('../../../tests/fixtures/priority-evaluation.json', import.meta.url), 'utf8')),
);
const customPath = process.argv[2];
const predictions = z.array(z.object({ id: z.string(), baseline: prioritySchema, withMemory: prioritySchema })).parse(
  JSON.parse(await readFile(customPath ?? new URL('../../../tests/fixtures/priority-example-predictions.json', import.meta.url), 'utf8')),
);
const byId = new Map(predictions.map(item => [item.id, item]));
if (byId.size !== predictions.length || byId.size !== labels.length || labels.some(item => !byId.has(item.id))) throw new Error('Exactly one prediction per labeled fixture is required');

console.log(customPath ? 'Operator-supplied offline predictions (no inference invoked)' : 'Synthetic example predictions — metric regression only; not measured model performance');
for (const variant of ['baseline', 'withMemory'] as const) {
  const result = evaluatePriorities(labels.map(label => ({ expected: label.expected, predicted: byId.get(label.id)![variant] })));
  console.log(variant, result);
}
