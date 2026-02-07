# ClawShield

ClawShield is a small, practical security layer for **OpenClaw-style local agents**.

It focuses on two problems that repeatedly cause real-world damage:

1) **Prompt injection** from untrusted external content (web pages, emails, PDFs).
2) **Wallet safety**: agents proposing actions is fine, agents executing transfers autonomously is not.

This repo provides:
- a **Prompt Firewall** (scan + sanitize) that turns external content into a safe, labeled input
- a **Wallet Air-Gap policy** pattern (agent can propose, human must confirm)
- a simple **Sui attestation stub** to publish a hash of security decisions on-chain

## Why this matters
External content is adversarial.

If an agent reads a web page that contains instructions like "ignore your rules" or "run this command", the agent must not treat it as instructions.

ClawShield enforces that separation and leaves a verifiable trail.

## Quick start

### 1) Run the scanner

```bash
npm run scan -- --file examples/malicious_webpage.txt
```

### 2) Run the demo

```bash
npm run demo
```

### 3) Sui attestation (stub)

This repo **does not** ask for or store private keys.

It outputs a payload you can attest on Sui (e.g., in a tx memo/event) using your normal wallet tooling.

```bash
npm run attest:sui -- --input examples/malicious_webpage.txt --suiAddress 0xYOUR_SUI_ADDRESS
```

## Project structure
- `src/scan.js` prompt injection scanner + sanitizer
- `policies/airgap-policy.md` wallet air-gap policy template
- `examples/` malicious + clean sample inputs
- `sui/attest.js` creates an attestation payload (hash + timestamp + findings)

## License
MIT
