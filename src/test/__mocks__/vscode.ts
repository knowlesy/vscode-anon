// Minimal vscode module stub for unit tests.
// This file is resolved by the `vscode` alias in vitest.config.ts.

export const window = {
    showInformationMessage: (() => {}) as any,
    showErrorMessage: (() => {}) as any,
    showTextDocument: (() => Promise.resolve()) as any,
    activeTextEditor: undefined as any,
};

export const commands = {
    executeCommand: (() => {}) as any,
    registerCommand: (() => ({ dispose: () => {} })) as any,
};

export const Uri = {
    file: (path: string) => ({ fsPath: path, scheme: 'file', path }),
    parse: (value: string) => ({ fsPath: value, scheme: 'file', path: value }),
};

export const workspace = {
    workspaceFolders: [],
    openTextDocument: (() => Promise.resolve({ getText: () => '', languageId: 'plaintext' })) as any,
    getConfiguration: (() => ({
        get: (_key: string, fallback: unknown) => fallback,
        update: () => Promise.resolve(),
    })) as any,
};
