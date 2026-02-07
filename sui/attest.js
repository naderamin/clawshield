#!/usr/bin/env node

import fs from 'node:fs';
import crypto from 'node:crypto';

function getArg(flag) {
  const i = process.argv.indexOf(flag);
  if (i === -1) return null;
  return process.argv[i + 1] ?? null;
}

function sha256(s) {
  return crypto.createHash('sha256').update(s).digest('hex');
}

function main() {
  const input = getArg('--input');
  const suiAddress = getArg('--suiAddress');
  if (!input || !suiAddress) {
    console.error('Usage: node sui/attest.js --input <file> --suiAddress <0x...>');
    process.exit(2);
  }

  const text = fs.readFileSync(input, 'utf-8');
  const contentHash = sha256(text);

  const attestation = {
    schema: 'clawshield/sui-attestation/v0.1',
    suiAddress,
    createdAt: new Date().toISOString(),
    contentHash,
    note: 'Publish this attestation (or its hash) on Sui as an event/tx memo to prove the agent decision log existed at this time.'
  };

  console.log(JSON.stringify(attestation, null, 2));
}

main();
