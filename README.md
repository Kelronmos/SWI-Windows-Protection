# SWI Windows Protection & Recovery

**Package:** `SWI-WINDOWS-INTEGRITY-RECOVERY`  
**Version:** `0.1.0` (`PROTOTYPE`)  
**Target Platform:** Windows 11 (local-first architecture; browser preview uses clearly labeled simulated read-only snapshots)

## Honest Status & Non-Claims

- Independent, free-to-use prototype — **not** an official Microsoft product, endorsement, or partnership.
- Does **not** modify, replace, patch, or take control of the Microsoft Windows NT kernel.
- Does **not** load unsigned drivers, bypass Windows security controls, escalate privileges, or execute automatic repairs.
- All release flags in `RELEASE_STATUS.json` and `swi-package.lock.json` remain honest (`production_authorized: false`, `microsoft_endorsed: false`).
- Real Windows 11 inspection and remediation require a separately installed native local service broker using documented Windows interfaces.

## Architecture Overview

```text
Browser UI / Operator Modes (User, Advanced, Technician/Audit, Admin)
        |
SWI Kernel (src/swi/kernel.ts)
  - Tuple evaluation R = (D, W, A, S, E, P, H, N, T, Q)
  - Six governance gates + human authority binding
        |
SWI Microkernel (src/swi/microkernel.ts)
  - Strict IPC message validation, nonce replay checks, capability table
  - Blocks FIREFLY / ADVISORY_AI / UNTRUSTED_PLUGIN from execution capabilities
        |
Read-Only Discovery & Evidence Engines (src/engine/*)
  - Simulated baseline snapshots in browser preview + downloadable read-only .ps1 collector
  - Web Crypto SHA-256 tamper-evident evidence ledger
```

## Key Package Files

| File | Purpose |
| --- | --- |
| `swi-package.lock.json` | Locked architectural invariants and release status flags |
| `RELEASE_STATUS.json` | Explicit gate flags and non-claims |
| `schemas/*.schema.json` | JSON Schemas (Draft 2020-12) for bindings, requests, decisions, evidence, repair plans, and lock manifest |
| `SHA256SUMS` | Real SHA-256 checksums for the locked root artifacts and schemas |
| `src/swi/microkernel.ts` | Trusted IPC and capability isolation core |
| `src/swi/kernel.ts` | Governance decision engine evaluating `R = (D, W, A, S, E, P, H, N, T, Q)` |
| `src/engine/discoveryEngine.ts` | Read-only Windows 11 discovery model and `.ps1` collector generator |
| `src/engine/testSuite.ts` | 36 deterministic verification tests (T01–T36) |

## Target Native Package Mapping

The web application currently keeps Vite's standard `src/` layout so the interactive prototype builds cleanly:

- `swi/` (governance core) -> `src/swi/microkernel.ts`, `src/swi/kernel.ts`, `src/engine/governance.ts`
- `policies/` -> `src/data/policies.ts`, `src/data/repairCatalog.ts`
- `schemas/` -> `/schemas/*.schema.json` (mirrored in `src/data/packageLockData.ts` for ZIP export)
- `tests/` -> `src/engine/testSuite.ts` (36 runnable tests in Testing Suite)
- `reports/` -> `src/components/ReportsView.tsx` (custom export presets, PDF/HTML/JSON/CSV/ZIP)
- `windows/` (native local service broker) -> Not bundled in browser preview; read-only PowerShell collector script can be exported from the app

## Verification

- Verify root artifact integrity locally with:
  `sha256sum -c SHA256SUMS`
- Run the 36 built-in governance, multi-domain, microkernel, kernel, and lock-manifest tests inside the **Testing Suite** view.
- Verify the app build and TypeScript types with `npm run build` and `npm run lint`.

## External Work Remaining Outside Browser Preview

1. Signed native Windows 11 local service broker using documented Windows APIs / PowerShell / Defender interfaces.
2. External code-signing certificates and independent security audit.
3. Optional formal submission/review processes (separate from this independent prototype).
