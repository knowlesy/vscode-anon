import { beforeEach, describe, expect, it, vi } from 'vitest';

/** Just enough of `vscode` to run the command: untitled documents live in a map, as in VS Code. */
const h = vi.hoisted(() => {
    class Uri {
        constructor(readonly scheme: string, readonly path: string) {}
        static from(c: { scheme: string; path: string }) { return new Uri(c.scheme, c.path); }
        // Same split as VS Code: `?` and `#` end the path, and %XX is decoded.
        static parse(v: string) {
            const m = /^([^:]+):([^?#]*)/.exec(v)!;
            return new Uri(m[1], decodeURIComponent(m[2]));
        }
        toString() { return `${this.scheme}:${this.path}`; }
    }
    class Range { constructor(readonly l1: number, readonly c1: number, readonly l2: number, readonly c2: number) {} }
    class Position { constructor(readonly line: number, readonly character: number) {} }
    const docs = new Map<string, any>();
    const doc = (uri: Uri, text: string) => ({
        uri, text, languageId: 'yaml', isUntitled: uri.scheme === 'untitled', fileName: uri.path,
        getText() { return this.text; },
        get lineCount() { return this.text.split('\n').length; },
    });
    class WorkspaceEdit {
        ops: (() => void)[] = [];
        insert(uri: Uri, _p: Position, t: string) { this.ops.push(() => { const d = docs.get(String(uri)); d.text = t + d.text; }); }
        replace(uri: Uri, _r: Range, t: string) { this.ops.push(() => { docs.get(String(uri)).text = t; }); }
    }
    return { Uri, Range, Position, WorkspaceEdit, docs, doc, applied: true, active: undefined as any, shown: undefined as any };
});

vi.mock('vscode', () => ({
    Uri: h.Uri, Range: h.Range, Position: h.Position, WorkspaceEdit: h.WorkspaceEdit,
    workspace: {
        getConfiguration: () => ({ get: (_k: string, d: unknown) => d }),
        openTextDocument: async (uri: any) => {
            if (!h.docs.has(String(uri))) {
                if (uri.scheme !== 'untitled') { throw new Error('File seems to be binary'); }
                h.docs.set(String(uri), h.doc(uri, ''));
            }
            return h.docs.get(String(uri));
        },
        applyEdit: async (e: any) => { if (h.applied) { e.ops.forEach((op: () => void) => op()); } return h.applied; },
    },
    languages: { setTextDocumentLanguage: async (d: any, id: string) => { d.languageId = id; } },
    window: {
        get activeTextEditor() { return h.active; },
        showErrorMessage: vi.fn(),
        showTextDocument: async (d: any) => { h.shown = d; },
    },
}));

import { anonymizeTabCommand } from '../../commands/anonymizeTab';

const open = (path: string, text: string, scheme = 'file') => {
    const uri = new h.Uri(scheme, path);
    h.docs.set(String(uri), h.doc(uri, text));
    return uri as any;
};

describe('anonymizeTabCommand', () => {
    beforeEach(() => { h.docs.clear(); h.applied = true; h.active = undefined; h.shown = undefined; });

    it('opens a sanitized copy and leaves the source alone', async () => {
        const uri = open('/w/a.yaml', 'ip 192.0.2.1');
        await anonymizeTabCommand(uri);
        expect(String(h.shown.uri)).toBe('untitled:/w/anon_a.yaml');
        expect(h.shown.text).toBe('ip 10.0.0.1');
        expect(h.docs.get(String(uri)).text).toBe('ip 192.0.2.1');
    });

    it('replaces the earlier copy when run twice', async () => {
        const uri = open('/w/a.yaml', 'ip 192.0.2.1');
        await anonymizeTabCommand(uri);
        await anonymizeTabCommand(uri);
        expect(h.shown.text).toBe('ip 10.0.0.1');
    });

    it.each(['/w/c#/notes?.md', '/w/100%25.md'])('keeps special characters in the path: %s', async (path) => {
        await anonymizeTabCommand(open(path, 'x'));
        expect(h.shown.uri.path).toBe(path.replace(/([^/]+)$/, 'anon_$1'));
    });

    it('does not anonymize a different file when the chosen tab is not text', async () => {
        h.active = { document: h.doc(new h.Uri('file', '/w/other.txt') as any, 'other') };
        await expect(anonymizeTabCommand(new h.Uri('file', '/w/logo.png') as any)).rejects.toThrow('binary');
        expect(h.shown).toBeUndefined();
    });

    it('reports an edit that VS Code refuses', async () => {
        h.applied = false;
        await expect(anonymizeTabCommand(open('/w/a.yaml', 'x'))).rejects.toThrow();
    });
});
