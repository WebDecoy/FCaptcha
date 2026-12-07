#!/usr/bin/env node
'use strict';

const fs = require('node:fs');
const path = require('node:path');
const { chromium, firefox, webkit } = require('playwright');
const { coarseOS, coherence, summarize, validEnvironmentLabel } = require('../../lib/font-alias-research');

const SCHEMA = 'system-font-alias-research-v1';
const launchers = { chromium, firefox, webkit };

function profiles(engine) {
  return [
    { id: 'native', options: {} },
    { id: 'ua-macos', options: { userAgent: 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 Chrome/156 Safari/537.36' } },
    { id: 'ua-windows', options: { userAgent: 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/156 Safari/537.36' } },
    { id: 'ua-linux', options: { userAgent: 'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/156 Safari/537.36' } },
    { id: 'mobile-emulation', options: {
      userAgent: 'Mozilla/5.0 (iPhone; CPU iPhone OS 15_0 like Mac OS X) AppleWebKit/605.1.15 Mobile/15E148',
      viewport: { width: 390, height: 844 },
      deviceScaleFactor: 3,
      hasTouch: true,
      ...(engine === 'chromium' ? { isMobile: true } : {}),
    } },
  ];
}

function parse(argv) {
  const result = {};
  for (let i = 2; i < argv.length; i++) {
    if (argv[i] === '--out') result.out = argv[++i];
    else if (argv[i] === '--environment') result.environment = argv[++i];
    else if (argv[i] === '--engine') result.engine = argv[++i];
    else throw new Error(`unknown argument: ${argv[i]}`);
  }
  if (!result.out || !result.environment || !result.engine) {
    throw new Error('--out, --environment and --engine are required');
  }
  if (!validEnvironmentLabel(result.environment)) {
    throw new Error('--environment must be a lowercase coarse label');
  }
  if (!launchers[result.engine]) throw new Error('--engine must be chromium, firefox or webkit');
  return result;
}

async function measure(page, customAlias) {
  return page.evaluate(async ({ customAlias }) => {
    const canvas = document.createElement('canvas');
    const context = canvas.getContext('2d');
    if (!context || typeof context.measureText !== 'function') {
      return { supported: false, aliases: {} };
    }
    if (customAlias) {
      const style = document.createElement('style');
      style.textContent = [
        '@font-face{font-family:BlinkMacSystemFont;src:local("Arial")}',
        '@font-face{font-family:-apple-system;src:local("Arial")}',
      ].join('');
      document.head.append(style);
      await document.fonts.ready;
    }
    const samples = ['mmmmmmmmmm', 'WWWWWWWWWW', 'iiiiiiiiii', '0123456789'];
    const vector = (family) => samples.map((text) => {
      context.font = `32px ${family}, sans-serif`;
      const metric = context.measureText(text);
      return [metric.width, metric.actualBoundingBoxLeft, metric.actualBoundingBoxRight];
    });
    const same = (left, right) => left.every((row, index) =>
      row.every((value, part) => Math.abs(value - right[index][part]) < 0.001));
    const system = vector('system-ui');
    const fallback = vector('sans-serif');
    const relation = (family) => {
      const alias = vector(family);
      if (same(system, fallback)) return 'ambiguous';
      if (same(alias, system)) return 'resolves-with-system';
      if (same(alias, fallback)) return 'falls-back';
      return 'distinct';
    };
    return {
      supported: true,
      claimedUserAgent: navigator.userAgent,
      aliases: {
        apple: relation('-apple-system'),
        blink: relation('BlinkMacSystemFont'),
      },
    };
  }, { customAlias });
}

async function run(options) {
  const browser = await launchers[options.engine].launch({ headless: true });
  const engineVersion = browser.version();
  const rows = [];
  try {
    for (const profile of profiles(options.engine)) {
      for (const customAlias of [false, true]) {
        const context = await browser.newContext(profile.options);
        try {
          const page = await context.newPage();
          await page.setContent('<!doctype html><meta charset="utf-8"><title>Font alias research</title>');
          const measured = await measure(page, customAlias);
          const claimedOS = coarseOS(measured.claimedUserAgent);
          const aliases = Object.fromEntries(Object.entries(measured.aliases).map(([id, relation]) => [id, {
            relation,
            coherence: coherence(claimedOS, relation),
          }]));
          rows.push({ profile: profile.id, customAlias, claimedOS, supported: measured.supported, aliases });
        } finally {
          await context.close();
        }
      }
    }
  } finally {
    await browser.close();
  }
  return {
    schema: SCHEMA,
    environment: options.environment,
    engine: options.engine,
    engineVersion,
    rows,
    summary: summarize(rows),
    safety: {
      productionTelemetry: false,
      scored: false,
      rawMeasurementsRetained: false,
      fontInventoryRetained: false,
    },
  };
}

if (require.main === module) {
  const options = parse(process.argv);
  run(options).then((result) => {
    const output = path.resolve(options.out);
    fs.mkdirSync(path.dirname(output), { recursive: true });
    fs.writeFileSync(output, `${JSON.stringify(result, null, 2)}\n`, { flag: 'wx' });
    process.stdout.write(`${JSON.stringify(result.summary)}\n`);
  }).catch((error) => {
    console.error(error.message);
    process.exitCode = 1;
  });
}

module.exports = { SCHEMA, measure, parse, run };
