# Usage

## Subcommands

| Command | Description |
|---------|-------------|
| `yara-forge generate --sample <file>` | Generate rule from binary |
| `yara-forge lint <rule-file>` | Validate syntax and structure |
| `yara-forge quality <rule-file>` | Score rule quality (A-F) |
| `yara-forge autofix <rule-file>` | Fix common issues |
| `yara-forge profile --rules <dir> --target <dir>` | Performance profiling |
| `yara-forge depgraph --rules <dir>` | String dependency graph |
| `yara-forge scan --rules <dir> --target <dir>` | Scan files |
| `yara-forge report -o <dir>` | HTML quality report |

## Common flags

| Flag | Description |
|------|-------------|
| `--output, -o` | Output directory |
| `--verbose, -v` | Debug logging |
| `--format` | Output format: text, json, html |
