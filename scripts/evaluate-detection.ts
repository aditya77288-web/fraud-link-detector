import { evaluateDetectionDataset } from '../src/utils/detectionEvaluation.js';

const report = evaluateDetectionDataset();

const fmt = (n: number) => `${(n * 100).toFixed(1)}%`;

console.log('=== Fraud Link Detector — Synthetic URL Heuristic Evaluation ===');
console.log(`Dataset: ${report.totalSamples} labelled synthetic URLs (${report.benignCount} benign, ${report.maliciousCount} malicious-pattern)`);
console.log('Note: Measures offline structural/lookalike heuristics only (no live reputation feeds, DNS, RDAP, or real-world phishing corpus).\n');

for (const m of [report.atMediumThreshold, report.atHighThreshold]) {
  console.log(`Threshold: ${m.thresholdLabel}`);
  console.log(`  TP=${m.tp}  FP=${m.fp}  TN=${m.tn}  FN=${m.fn}`);
  console.log(`  Precision=${fmt(m.precision)}  Recall=${fmt(m.recall)}  F1=${fmt(m.f1)}  Accuracy=${fmt(m.accuracy)}`);

  if (m.falsePositives.length > 0) {
    console.log('  False Positives:');
    for (const fp of m.falsePositives) {
      console.log(`    - [${fp.sample.id}] score=${fp.score} (${fp.level}) rules=[${fp.triggeredRules.join(',')}] ${fp.sample.url} — ${fp.sample.note}`);
    }
  }

  if (m.falseNegatives.length > 0) {
    console.log('  False Negatives:');
    for (const fn of m.falseNegatives) {
      console.log(`    - [${fn.sample.id}] score=${fn.score} (${fn.level}) rules=[${fn.triggeredRules.join(',')}] ${fn.sample.url} — ${fn.sample.note}`);
    }
  }
  console.log('');
}
