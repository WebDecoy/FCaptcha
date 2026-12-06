#!/usr/bin/env node
'use strict';

const fs = require('fs');
const path = require('path');

const { aggregateHandoffReports, analyzeHandoffReport } = require('../lib/handoff-calibration');

function parseArgs(argv) {
  const args = { reports: [], json: false };
  for (let i = 2; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === '--report') args.reports.push(argv[++i]);
    else if (arg === '--json') args.json = true;
    else if (arg === '--help' || arg === '-h') args.help = true;
    else throw new Error(`unknown argument: ${arg}`);
  }
  return args;
}

function usage() {
  return `Usage:
  node bench/tools/analyze-handoff-captures.js \\
    --report bench/test-results/<session>/report.json [--report ...] [--json]

Reports session classification, handoff direction, missed and extra handoffs,
and transition timing error. Mixed-session reports remain separate from the
ordinary human/agent benchmark corpus.
`;
}

function main() {
  const args = parseArgs(process.argv);
  if (args.help) return process.stdout.write(usage());
  if (!args.reports.length) throw new Error(`at least one --report is required\n\n${usage()}`);
  const results = args.reports.map((filename) => {
    const resolved = path.resolve(filename);
    return analyzeHandoffReport(JSON.parse(fs.readFileSync(resolved, 'utf8')), filename);
  });
  const output = { sessions: results, summary: aggregateHandoffReports(results) };
  if (args.json) {
    process.stdout.write(`${JSON.stringify(output, null, 2)}\n`);
  } else {
    for (const result of results) {
      const timing = result.timing.map((entry) => `${entry.direction}:${entry.timingErrorMs}ms`).join(', ') || '-';
      process.stdout.write(`${result.pass ? 'PASS' : 'FAIL'} ${result.scenario} ` +
        `classification=${result.classification} missed=${result.missedHandoffs} ` +
        `extra=${result.extraHandoffs} timingFailures=${result.timingFailures} timing=${timing}\n`);
    }
    process.stdout.write(`sessions=${output.summary.sessions} passed=${output.summary.passed} ` +
      `missed=${output.summary.missedHandoffs} extra=${output.summary.extraHandoffs} ` +
      `timingFailures=${output.summary.timingFailures} ` +
      `maxAbsTimingErrorMs=${output.summary.maxAbsoluteTimingErrorMs ?? '-'}\n`);
  }
  if (output.summary.failed) process.exitCode = 1;
}

if (require.main === module) {
  try {
    main();
  } catch (error) {
    console.error(error.message);
    process.exit(2);
  }
}

module.exports = { parseArgs };
