import * as vscode from 'vscode';
import { registerCommands } from './commands';

export function activate(context: vscode.ExtensionContext) {
    console.log('Tab Anonymizer extension is activating...');
    registerCommands(context);
}

export function deactivate() {}
