# Examples

A hands-on before/after demo of the Tab Anonymizer.

## Layout

- [`before/`](before/) — original inputs containing sensitive tokens across **every** anonymization category.
- [`after/`](after/) — **you generate this.** Run the extension and save the sanitized result here.

## How to produce the "after"

1. Open [`before/infra-config.yaml`](before/infra-config.yaml) in the Extension Development Host (press `F5`).
2. Right-click the editor tab title and choose **Anonymize & Duplicate Tab**.
3. A new unsaved buffer opens with the sanitized content.
4. Save it as `after/infra-config.yaml`.
5. Diff `before/` against `after/` to review the transformation.

## Tip: custom keywords

The custom-keyword lines (`ew1condc01`, `BEE_machine01`) only transform when
`tabAnonymizer.customKeywords` is configured. Add this to your workspace
`.vscode/settings.json` before running:

```jsonc
{
  "tabAnonymizer.customKeywords": { "CON": "ABC", "BEE": "DEF" }
}
```

Everything else (secrets, IPs, emails, UUIDs, MACs, cards, SSNs) is on by default.

Domains are left alone unless a keyword matches them. To see the internal FQDNs
rewritten to `*.example.internal`, also set:

```jsonc
{ "tabAnonymizer.totalDomainObfuscation": true }
```
