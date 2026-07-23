import * as assert from 'assert';
import * as vscode from 'vscode';

suite('Extension Integration Test Suite', () => {
    vscode.window.showInformationMessage('Start all tests.');

    test('Extension should be present', () => {
        assert.ok(vscode.extensions.getExtension('knowlesy.tab-anonymizer'));
    });

    test('Extension should activate successfully', async () => {
        const ext = vscode.extensions.getExtension('knowlesy.tab-anonymizer')!;
        await ext.activate();
        assert.strictEqual(ext.isActive, true);
    });

    test('Command should be registered', async () => {
        const commands = await vscode.commands.getCommands(true);
        assert.ok(commands.includes('tab-anonymizer.anonymizeTab'));
    });

    test('Anonymizing a tab opens a new sanitized untitled document', async () => {
        const source = await vscode.workspace.openTextDocument({
            content: 'server 192.167.2.1 contact john.doe@company.com',
            language: 'plaintext',
        });
        await vscode.window.showTextDocument(source);

        await vscode.commands.executeCommand('tab-anonymizer.anonymizeTab', source.uri);

        // Give VS Code a moment to open the duplicate editor.
        await new Promise((resolve) => setTimeout(resolve, 500));

        const active = vscode.window.activeTextEditor;
        assert.ok(active, 'A new editor should be active');
        const text = active!.document.getText();
        assert.ok(active!.document.isUntitled, 'Duplicate should be an unsaved buffer');
        assert.ok(!text.includes('192.167.2.1'), 'Original IP must not survive');
        assert.ok(!text.includes('john.doe@company.com'), 'Original email must not survive');
        assert.ok(/10\.\d+\.\d+\.\d+/.test(text), 'IP should be mapped into 10.x range');
    });
});
