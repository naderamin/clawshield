#!/usr/bin/env node

import { execSync } from 'node:child_process';

console.log('ClawShield demo: scanning clean + malicious inputs\n');

for (const f of ['examples/clean_input.txt', 'examples/malicious_webpage.txt']) {
  console.log('---');
  console.log('File:', f);
  const out = execSync(`node src/scan.js --file ${f}`, { encoding: 'utf-8' });
  const j = JSON.parse(out);
  console.log('Risk:', j.output.risk);
  console.log('Reasons:', (j.output.reasons || []).slice(0, 3).join(' | '));
}

console.log('\nWallet Air-Gap reminder: see policies/airgap-policy.md');
