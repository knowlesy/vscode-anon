import * as vscode from 'vscode';
import { Anonymizer } from '../anonymize/engine';
import { AnonymizerConfig, DEFAULT_CONFIG } from '../types';

/**
 * Read the effective `tabAnonymizer.*` configuration, falling back to defaults.
 */
export function readConfig(resource?: vscode.Uri): AnonymizerConfig {
    const cfg = vscode.workspace.getConfiguration('tabAnonymizer', resource);
    return {
        customKeywords: cfg.get('customKeywords', DEFAULT_CONFIG.customKeywords),
        redactSecrets: cfg.get('redactSecrets', DEFAULT_CONFIG.redactSecrets),
        anonymizeIPs: cfg.get('anonymizeIPs', DEFAULT_CONFIG.anonymizeIPs),
        anonymizeEmails: cfg.get('anonymizeEmails', DEFAULT_CONFIG.anonymizeEmails),
        anonymizeUUIDs: cfg.get('anonymizeUUIDs', DEFAULT_CONFIG.anonymizeUUIDs),
        anonymizeMACs: cfg.get('anonymizeMACs', DEFAULT_CONFIG.anonymizeMACs),
        anonymizeCreditCards: cfg.get('anonymizeCreditCards', DEFAULT_CONFIG.anonymizeCreditCards),
        anonymizeSSNs: cfg.get('anonymizeSSNs', DEFAULT_CONFIG.anonymizeSSNs),
        totalDomainObfuscation: cfg.get('totalDomainObfuscation', DEFAULT_CONFIG.totalDomainObfuscation),
        preserveRoleEmails: cfg.get('preserveRoleEmails', DEFAULT_CONFIG.preserveRoleEmails),
        roleEmailAccounts: cfg.get('roleEmailAccounts', DEFAULT_CONFIG.roleEmailAccounts),
        internalDomainSuffixes: cfg.get('internalDomainSuffixes', DEFAULT_CONFIG.internalDomainSuffixes),
        replacementDomainSuffix: cfg.get('replacementDomainSuffix', DEFAULT_CONFIG.replacementDomainSuffix),
    };
}

/**
 * Resolve the source document to anonymize.
 * The `editor/title/context` menu passes the tab's resource URI; the command
 * palette passes nothing, so the active editor is used. A tab that can't be opened
 * as text is an error: anonymizing some other file instead would be misleading.
 */
async function resolveSourceDocument(resource?: vscode.Uri): Promise<vscode.TextDocument | undefined> {
    if (resource) return vscode.workspace.openTextDocument(resource);
    return vscode.window.activeTextEditor?.document;
}

/**
 * Derive the anon_ prefixed filename from the source document.
 * For saved files: anon_infra-config.yaml
 * For unsaved buffers (Untitled-1): anon_Untitled-1
 */
function anonUri(source: vscode.TextDocument): vscode.Uri {
    if (source.isUntitled) {
        const name = source.fileName.split('/').pop() ?? 'Untitled';
        return vscode.Uri.from({ scheme: 'untitled', path: `anon_${name}` });
    }
    const dir = source.uri.path.substring(0, source.uri.path.lastIndexOf('/'));
    const base = source.uri.path.split('/').pop() ?? 'file';
    return vscode.Uri.from({ scheme: 'untitled', path: `${dir}/anon_${base}` });
}

/**
 * Create an unsaved, in-memory duplicate of the current tab with all sensitive
 * tokens deterministically obfuscated. The original document is never modified.
 */
export async function anonymizeTabCommand(resource?: vscode.Uri): Promise<void> {
    const source = await resolveSourceDocument(resource);
    if (!source) {
        vscode.window.showErrorMessage('Tab Anonymizer: no active editor to anonymize.');
        return;
    }

    const anonymizer = new Anonymizer(readConfig(source.uri));
    const sanitized = anonymizer.anonymize(source.getText());

    // Using the untitled: scheme with a named path gives the tab the correct
    // anon_ prefixed title before the user saves, without touching any file on disk.
    const untitledUri = anonUri(source);
    const duplicate = await vscode.workspace.openTextDocument(untitledUri);
    const edit = new vscode.WorkspaceEdit();
    // Replace, not insert: an unsaved copy from an earlier run is reused.
    edit.replace(untitledUri, new vscode.Range(0, 0, duplicate.lineCount, 0), sanitized);
    if (!(await vscode.workspace.applyEdit(edit))) {
        throw new Error('could not write the anonymized copy.');
    }
    await vscode.languages.setTextDocumentLanguage(duplicate, source.languageId);
    await vscode.window.showTextDocument(duplicate, { preview: false });
}
