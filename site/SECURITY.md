# Web Lab security notes

- The app reads user-selected files through the browser File API.
- It does not upload, execute, emulate, patch or persist the selected file.
- Parsing code validates major header/table bounds before reading section data.
- Files larger than 100 MB are rejected by the UI.
- Printable-string extraction is capped at 100,000 results and each displayed string is capped at 2,048 characters.
- Disassembly is limited to a bounded initial code window and at most 5,000 displayed instructions.
- Capstone.js is loaded from a version-pinned public CDN. If that CDN is unavailable, parsing, strings and hex inspection remain usable.
- This prototype is not a sandbox for running untrusted programs. Never execute a binary just because it has been inspected here.
