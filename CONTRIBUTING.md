# Contributing to Tab Anonymizer

First off, thank you for considering contributing! It's people like you that make open-source software great.

## Development Setup

1. Fork and clone the repository.
2. Run `npm install` to install dependencies.
3. Open the repository in VS Code.
4. Press `F5` to start debugging. This will automatically run the `npm run watch` task and launch an Extension Development Host window.
5. In the dev host, open any file, right-click its editor tab, and choose **Anonymize & Duplicate Tab**.

## Submitting Pull Requests

1. **Create a branch** for your feature or bug fix.
2. **Write tests** if you are adding new detection logic (`src/test/anonymize/engine.test.ts`).
3. **Run tests** locally using `npm test` and `npm run test:integration`.
4. **Open a Pull Request** using the provided template and wait for review!

## Code Style
- Use 4 spaces for indentation in TypeScript files (enforced via `.editorconfig`).
- The obfuscation engine must remain **deterministic**: identical input tokens must always map to identical surrogates within a session. Prefer pure hashing (`src/anonymize/hash.ts`) over randomness.
- Keep detectors ordered from most specific (secrets, emails) to least specific (bare IPs, keywords) so higher-level structures are consumed first.
