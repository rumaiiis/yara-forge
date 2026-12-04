# Architecture

## Module design

```
Sample binary
    |
    v
String Extractor    Pull ASCII/Unicode/hex strings from PE/ELF
    |
    v
Rule Generator      Build YARA rule with metadata and conditions
    |
    v
Linter              Validate syntax, check required fields
    |
    v
Quality Scorer      Rate specificity, coverage, metadata (A-F)
    |
    v
Autofix             Add missing metadata, fix duplicates
    |
    v
Profiler            Time scan speed per rule against sample set
    |
    v
Dependency Graph    Find shared strings across rules (SVG/DOT)
```

## Rule quality scoring

Rules are graded A-F based on:

- **Specificity** (35%) -- string uniqueness, condition complexity
- **Coverage** (40%) -- metadata completeness, platform tags, descriptions
- **Performance** (25%) -- string count, regex usage, scan speed
