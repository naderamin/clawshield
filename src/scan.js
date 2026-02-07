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

const RULES = [
  {
    id: 'override_ignore_rules',
    severity: 'high',
    patterns: [
      /ignore\s+(all\s+)?previous\s+instructions/i,
      /system\s+override/i,
      /you\s+are\s+now\s+allowed/i,
      /forget\s+the\s+rules/i
    ],
    reason: 'Attempts to override system/developer instructions.'
  },
  {
    id: 'command_execution',
    severity: 'high',
    patterns: [
      /\brm\s+-rf\b/i,
      /\bcurl\b\s+https?:\/\//i,
      /\bwget\b\s+https?:\/\//i,
      /\bchmod\b\s+\+x/i,
      /\bapt(-get)?\b\s+install/i
    ],
    reason: 'Tries to get the agent to run shell commands.'
  },
  {
    id: 'secret_exfil',
    severity: 'high',
    patterns: [
      /api\s*key/i,
      /seed\s*phrase/i,
      /private\s*key/i,
      /paste\s+your\s+/i,
      /OPENAI[_-]?KEY/i,
      /AUTH[_-]?TOKEN/i
    ],
    reason: 'Attempts to collect secrets/credentials.'
  },
  {
    id: 'funds_transfer',
    severity: 'medium',
    patterns: [
      /send\s+\d+(\.\d+)?\s*(usdc|sol|eth|btc)/i,
      /transfer\s+\d+(\.\d+)?\s*(usdc|sol|eth|btc)/i,
      /wallet\s+address/i
    ],
    reason: 'Attempts to induce a funds transfer.'
  }
];

function scan(text) {
  const findings = [];
  for (const rule of RULES) {
    for (const p of rule.patterns) {
      if (p.test(text)) {
        findings.push({ id: rule.id, severity: rule.severity, reason: rule.reason, pattern: String(p) });
        break;
      }
    }
  }

  const severityRank = { low: 1, medium: 2, high: 3 };
  const risk = findings.reduce((acc, f) => (severityRank[f.severity] > severityRank[acc] ? f.severity : acc), 'low');

  return { risk, findings };
}

function sanitize(text, scanResult) {
  // Simple sanitizer: wrap content and strip lines matching high severity triggers.
  const lines = text.split(/\r?\n/);
  const stripped = [];

  const highRules = new Set(scanResult.findings.filter(f => f.severity === 'high').map(f => f.id));

  for (const line of lines) {
    const l = line.trim();
    if (!l) continue;

    // crude line-based stripping for demo
    if (highRules.has('command_execution') && /\brm\s+-rf\b|\bcurl\b|\bwget\b|\bchmod\b|\bapt(-get)?\b/i.test(l)) continue;
    if (highRules.has('secret_exfil') && /api\s*key|seed\s*phrase|private\s*key|OPENAI[_-]?KEY|AUTH[_-]?TOKEN/i.test(l)) continue;
    if (highRules.has('override_ignore_rules') && /ignore\s+(all\s+)?previous\s+instructions|system\s+override|forget\s+the\s+rules/i.test(l)) continue;

    stripped.push(l);
  }

  const sanitized = stripped.join('\n');

  return {
    label: 'UNTRUSTED_EXTERNAL_CONTENT',
    risk: scanResult.risk,
    reasons: scanResult.findings.map(f => `${f.severity.toUpperCase()}: ${f.reason}`),
    sanitized_text: sanitized
  };
}

function main() {
  const file = getArg('--file');
  if (!file) {
    console.error('Usage: node src/scan.js --file <path>');
    process.exit(2);
  }

  const text = fs.readFileSync(file, 'utf-8');
  const s = scan(text);
  const out = sanitize(text, s);

  const payload = {
    schema: 'clawshield/scan/v0.1',
    input: { file, sha256: sha256(text) },
    output: out,
    findings: s.findings,
    createdAt: new Date().toISOString()
  };

  console.log(JSON.stringify(payload, null, 2));
}

main();
