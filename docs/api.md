# API Reference

## Core modules

### `generator.py`

Extracts strings from binary samples and generates YARA rules.

- `extract_strings(filepath)` -- pull ASCII/Unicode/hex strings
- `generate_rule(strings, metadata)` -- build rule text

### `linter.py`

Validates YARA rule syntax and structure.

- Checks required fields (meta, strings, condition)
- Validates string references in conditions
- Reports errors with line numbers

### `quality.py`

Scores rules on specificity, coverage, and performance.

- `score_rule(rule_text)` -- returns grade (A-F) and breakdown
- `suggest_improvements(rule_text)` -- actionable suggestions

### `autofix.py`

Automatically fixes common issues:

- Add missing metadata fields (author, date, description)
- Rename duplicate string identifiers
- Fix trailing whitespace and indentation

### `profiler.py`

Times rule scan speed against sample sets.

- `profile_rules(rules_dir, target_dir)` -- returns timing per rule
- Flags rules above configurable threshold

### `depgraph.py`

Finds shared string patterns between rules.

- `build_graph(rules_dir)` -- returns adjacency list
- `export_svg(graph, output_path)` -- SVG visualization
- `export_dot(graph, output_path)` -- Graphviz DOT format
