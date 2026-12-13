# Ghidra Web Lab

A browser-first binary inspection companion hosted separately from the upstream Ghidra desktop framework.

## Current capabilities

- Local file selection and drag-and-drop (100 MB UI limit).
- ELF32/ELF64 metadata and section-table parsing, including little- and big-endian headers and extended section counts.
- PE32/PE32+ headers, section mapping, image base and entry-point RVA inspection.
- Thin Mach-O 32/64-bit header and segment-section inspection.
- WebAssembly v1 section metadata inspection.
- Printable ASCII string extraction (up to 100,000 strings) and in-view search.
- Hex inspection with offset navigation and 256-byte paging.
- Capstone.js WebAssembly disassembly for supported x86, ARM, AArch64, MIPS, PowerPC, SPARC, SystemZ and RISC-V combinations when the file metadata provides a supported mode.
- Exportable text report with file metadata, sections, extracted strings and decoded instructions.
- Built-in parser and disassembler self-tests.

## Run locally

Open index.html in a modern browser. Capstone.js is loaded from a pinned jsDelivr package URL, so network access is needed for disassembly; the built-in parsers, strings and hex viewer remain available without that CDN.

## Privacy and safety

Selected file bytes are read in the browser tab and are not uploaded by this application. The application does not execute, emulate, patch or modify selected binaries. The file input is limited to 100 MB. Analyze only software you own or are authorized to inspect.

## Optional full-engine backend

The workspace includes a Full Ghidra tab that can connect to an optional Docker-based Ghidra Headless API under `backend/`. It uses the official Ghidra 12.2 distribution and JDK 25, with bounded analysis jobs and a structured exporter for functions, symbols, memory blocks, instructions, and decompiler output. See `backend/README.md` for setup. The browser integration is ready, but the service is not currently hosted or configured; it requires a separate machine/container with at least 6 GB memory available and Vercel environment variables.

## Important scope

This is not a browser port of the full Ghidra desktop engine. It does not currently provide Ghidra's decompiler, full function recovery, symbol database, control-flow graphs, p-code, scripting environment, project persistence, collaboration or extension ecosystem. Universal/fat Mach-O binaries and some uncommon executable variants are not parsed. Disassembly is limited to the supported architectures/modes exposed by the bundled Capstone build and the code section detected by the lightweight format parsers.

The official Ghidra project remains the authoritative source for the full reverse-engineering framework: https://github.com/NationalSecurityAgency/ghidra
