# Manual test fixtures

Input files for manually exercising the extension in the Extension Development Host.

Same content as [`../examples/before/`](../examples/before/), but with **no committed "after" output** — open a fixture, run **Anonymize & Duplicate Tab**, and eyeball the result. Useful for quick regression checks without diffing against a saved baseline.

> Automated unit and integration tests live in [`../src/test/`](../src/test/) and run via `npm test` / `npm run test:integration`.
