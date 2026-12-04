# WebAssembly Hex Disassembler - Devpost Submission

## Elevator pitch

WebAssembly Hex Disassembler turns an opaque `.wasm` binary into an inspectable byte map, text listing, call graph, capability audit and bounded execution trace. It runs fully offline in the browser, so sensitive binaries never leave the local machine.

## Links

- Live Demo: [https://aariv.xyz/wasm-hex-disasm/](https://aariv.xyz/wasm-hex-disasm/)
- Repository: [https://github.com/draarivpatel-ui/wasm-hex-disasm](https://github.com/draarivpatel-ui/wasm-hex-disasm)

## 30-second judge demo script

1. **0:00-0:05** Open the live demo and read the one-sentence problem statement above the fold. It frames who is hurt by opaque binaries and what the inspector computes before trust.
2. **0:05-0:10** Click **Run 30s Judge Demo**. The button loads the loop-and-branch module, drives the real parser and integer tracer, and asks the sandboxed worker to execute the same export.
3. **0:10-0:18** Read the live proof card. It reports the computed byte count, section count, function graph size, instruction count, result, audit counts and SHA-256 prefix rather than a canned answer.
4. **0:18-0:25** Drag the **Instruction** slider in **Integer execution**. The operand stack and local values change at real decoded instructions for the `sum` trace.
5. **0:25-0:30** Point to **Sandboxed runner**, **Capability audit** and the byte map. The worker result, zero-import verdict and proportional section layout all come from the same local module bytes without network access.

## Inspiration

WebAssembly is often shipped as a compact binary artifact even when its behavior matters for security review, education or debugging. The project was inspired by the need for a small local inspection bench that explains what bytes mean before anyone runs them.

## What it does

- Parses WebAssembly binary sections, offsets and LEB128 integers with explicit resource bounds.
- Renders byte-aligned hexadecimal rows, a proportional section map, a WAT-style text listing and a static function call graph.
- Audits host imports, memory growth, indirect dispatch, trap instructions, debug names, mutable globals, start functions and unreachable code.
- Traces supported integer instructions step by step and runs suitable zero-import exports in a time-limited worker.
- Exports a text listing, JSON report, CSV tables and a URL hash share link while keeping input local to the page.

## How we built it

The project is zero-dependency JavaScript split into a bounded binary parser, an analysis layer and a mounted browser controller. Native validation is used only as a comparison check after parsing. The runner uses a worker that can be terminated, the interface is assembled with escaped markup, and the document carries a restrictive content security policy with self-hosted fonts.

## Challenges

The hardest part was making the parser useful before trusting the binary: variable-length integers, nested control blocks, element and data segment variants, resource limits and malformed input all needed explicit failure paths. The interface also had to avoid stale worker results, unsafe HTML injection and confusing partial output when a newer module replaced an older one.

## Accomplishments

- The inspector accepts the MVP profile plus the post-MVP data-count section, passive and explicitly indexed data segments, and multiple tables and memories, while naming unsupported constructs instead of failing silently.
- The tracer exposes real operand stack and local state at each supported instruction and is checked against native execution.
- The report pipeline includes SHA-256 fingerprinting, formula-safe CSV output, bounded share links and an in-page self-test battery.
- The repository test script covers parser boundaries, execution parity, controller behavior, report safety and content hygiene.

## What we learned

Binary tooling earns trust through negative cases as much as positive ones. Clear rejection messages, bounded rendering, deterministic fixtures and small UI state machines were as important as decoding the specification correctly.

## What's next

Future work can widen post-MVP coverage, add side-by-side module comparison, improve large-module navigation and deepen source-level correlation when debug names are present, all while keeping the offline zero-dependency contract.

## Artificial intelligence assistance disclosure

Artificial intelligence tooling assisted with drafting portions of this submission and with cross-checking documentation against the repository tests. A human maintainer reviewed and edited the final text. All implementation claims are grounded in checked-in source files and the verification command below.

## Local verification

```bash
npm test
```

This is the exact test command wired in `package.json`; it uses the Node.js built-in test runner and requires no package installation.
