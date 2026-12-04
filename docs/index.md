# yara-forge

Sample in, YARA rule out. Full development workbench: extract strings from binaries, generate rules, validate syntax, score quality, profile performance, and scan files.

## Features

- **Generate** -- extract strings from samples and produce YARA rules
- **Lint** -- validate rule syntax and structure
- **Quality scoring** -- rate rules on specificity, coverage, and metadata
- **Autofix** -- add missing metadata, rename duplicate strings, fix whitespace
- **Profile** -- time each rule's scan speed, flag slow rules
- **Dependency graph** -- find shared string patterns between rules
- **Scan** -- run compiled rules against sample directories

Works with or without `yara-python`. Without it you get everything except compilation checks and file scanning.

## Quick links

- [Getting Started](getting-started.md) -- install and generate your first rule
- [Usage](usage.md) -- all CLI subcommands
- [Architecture](architecture.md) -- module design
- [API Reference](api.md) -- key classes
