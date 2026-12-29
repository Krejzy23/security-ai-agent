import type { AiAssessment } from '@appsec/shared';

type Priority = AiAssessment['priority'];
export type LabeledPrediction = { expected: Priority; predicted: Priority };

export function evaluatePriorities(pairs: LabeledPrediction[]) {
  const labeled = pairs.filter(pair => pair.expected !== 'unknown');
  const high = (value: Priority) => value === 'urgent' || value === 'high';
  let correct = 0;
  let abstained = 0;
  let truePositive = 0;
  let falsePositive = 0;
  let falseNegative = 0;
  let trueNegative = 0;
  for (const pair of labeled) {
    if (pair.expected === pair.predicted) correct++;
    if (pair.predicted === 'unknown') abstained++;
    if (high(pair.expected)) {
      if (high(pair.predicted)) truePositive++;
      else falseNegative++;
    } else if (high(pair.predicted)) falsePositive++;
    else trueNegative++;
  }
  const ratio = (numerator: number, denominator: number) => denominator ? numerator / denominator : null;
  return {
    underestimated: labeled.filter(({expected,predicted}) =>
      (expected === 'urgent' && predicted === 'high') || (high(expected) && !high(predicted) && predicted !== 'unknown')).length,
    labeled: labeled.length, correct, abstained,
    accuracy: ratio(correct, labeled.length),
    coverage: ratio(labeled.length - abstained, labeled.length),
    highPriorityPrecision: ratio(truePositive, truePositive + falsePositive),
    highPriorityRecall: ratio(truePositive, truePositive + falseNegative),
    truePositive, falsePositive, falseNegative, trueNegative,
  };
}
