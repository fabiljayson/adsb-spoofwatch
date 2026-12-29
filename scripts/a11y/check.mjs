// axe-core accessibility gate for the generated HTML report.
// Usage: node check.mjs <report.html>
// Fails (exit 1) on any serious or critical violation.
import { chromium } from 'playwright-core';
import { readFileSync } from 'node:fs';
import axe from 'axe-core';

const file = process.argv[2];
if (!file) {
  console.error('usage: node check.mjs <report.html>');
  process.exit(2);
}
const html = readFileSync(file, 'utf8');

// Prefer the system Chrome (GitHub runners and most dev machines have it);
// fall back to a Playwright-managed chromium if CHROMIUM_PATH is set.
const launchOptions = process.env.CHROMIUM_PATH
  ? { executablePath: process.env.CHROMIUM_PATH }
  : { channel: 'chrome' };

const browser = await chromium.launch({ ...launchOptions, args: ['--no-sandbox'] });
try {
  const context = await browser.newContext({ bypassCSP: true });
  const page = await context.newPage();
  await page.setContent(html, { waitUntil: 'load' });
  await page.addScriptTag({ content: axe.source });
  const results = await page.evaluate(() =>
    window.axe.run(document, { resultTypes: ['violations'] }),
  );
  const blocking = results.violations.filter((v) =>
    ['serious', 'critical'].includes(v.impact),
  );
  for (const v of results.violations) {
    console.log(`${v.impact ?? 'n/a'} ${v.id}: ${v.help}`);
  }
  if (blocking.length) {
    console.error(`FAIL: ${blocking.length} serious/critical violation(s)`);
    process.exit(1);
  }
  console.log(
    `OK: ${results.violations.length} violation(s), none serious/critical`,
  );
} finally {
  await browser.close();
}
