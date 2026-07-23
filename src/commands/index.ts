import * as vscode from 'vscode';
import { anonymizeTabCommand } from './anonymizeTab';

export function registerCommands(context: vscode.ExtensionContext) {
    context.subscriptions.push(
        vscode.commands.registerCommand('tab-anonymizer.anonymizeTab', (resource?: vscode.Uri) => {
            anonymizeTabCommand(resource).catch((err) => {
                vscode.window.showErrorMessage(`Tab Anonymizer: ${err?.message ?? err}`);
            });
        }),
    );
}
