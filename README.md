# yara-forge

[![CI](https://github.com/rumaiiis/yara-forge/actions/workflows/ci.yml/badge.svg)](https://github.com/rumaiiis/yara-forge/actions/workflows/ci.yml)

YARA rule development workbench for malware analysts and detection engineers. Validate rules, extract strings from samples, auto-generate rules, score rule quality, and scan files.

## Overview

Writing effective YARA rules requires iterating between string extraction, rule authoring, validation, and testing. yara-forge bundles these steps into a single CLI tool so analysts can move from a sample file to a tested detection rule without switching between separate utilities.

The tool works with or without `yara-python` installed. Without it, validation uses structural parsing, and string extraction, rule generation, and quality scoring all work normally. With `yara-python`, the tool adds full rule compilation checks and file scanning.

## Features

- **Rule validation** -- syntax checks, brace matching, hex string validation, string reference verification
- **String extraction** -- pull ASCII and wide strings from binaries with suspicious string classification
- **Auto-generation** -- create YARA rules from sample files using extracted string heuristics
- **Quality scoring** -- rate rules on a 0-100 scale with actionable recommendations
- **File scanning** -- scan files or directories against YARA rules (requires yara-python)
- **Optional VirusTotal integration** -- look up hashes and get detection context
- **HTML reporting** -- dark-themed report summarising all analysis results

## Architecture

```mermaid
flowchart LR
    A[Sample Files] --> B[String Extractor]
    B --> C[Rule Generator]
    C --> D[YARA Rules]
    D --> E[Validator]
    D --> F[Quality Scorer]
    D --> G[Scanner]
    E --> H[Reporter]
    F --> H
    G --> H
    H --> I[HTML Report]
```

## Installation

```bash
git clone https://github.com/rumaiiis/yara-forge.git
cd yara-forge
pip install -e .

# Optional: install yara-python for scanning support
pip install yara-python

# Optional: install requests for VirusTotal integration
pip install requests
```

## Usage

### Validate YARA rules

```bash
yara-forge validate samples/rules/
```

Checks syntax, brace matching, hex patterns, and string references. If yara-python is installed, also compiles the rules for full validation.

### Extract strings from a file

```bash
yara-forge strings samples/synthetic/suspicious_strings.bin
```

Extracts ASCII and wide strings, flags suspicious patterns (API calls, URLs, registry keys, encoded data), and sorts by suspicion level.

### Auto-generate a YARA rule

```bash
yara-forge generate samples/synthetic/suspicious_strings.bin -o output/generated.yar
```

Analyses the file, selects the best candidate strings, and produces a YARA rule with metadata, strings, and a threshold-based condition.

### Score rule quality

```bash
yara-forge quality samples/rules/
```

Rates each rule on a 0-100 scale across categories: meta completeness, string quality, condition complexity, tags, broadness, performance.

### Scan files with YARA rules

```bash
yara-forge scan samples/rules/ samples/synthetic/
```

Requires `yara-python`. Compiles the rules and scans each file, reporting matches with matched string offsets.

### Generate HTML report

```bash
yara-forge report --rules samples/rules/ --samples samples/synthetic/ -o output/
```

Produces a dark-themed HTML report combining validation results, quality scores, and generated rules.

## Quality Scoring Breakdown

| Category | Points | Criteria |
| --- | --- | --- |
| Meta section | +10 | Author, description, date, reference fields present |
| String quality | +20 | Meaningful, specific string patterns |
| Condition | +15 | Uses logical operators, thresholds, filesize checks |
| String count | +10 | Between 3 and 20 strings (ideal range) |
| Tags | +5 | Rule has classification tags |
| Not overly broad | +15 | Avoids "any of them" with few strings |
| Performance | +10 | No expensive regex, includes filesize constraint |
| Hash reference | +5 | Links to known sample hash |

Deductions apply for missing meta (-15), single string (-10), "true" condition (-20), and overly broad patterns (-10).

## Suspicious String Categories

The string extractor flags these patterns:

- **API calls**: VirtualAlloc, CreateRemoteThread, WriteProcessMemory, GetProcAddress, and 25+ others
- **Tool references**: mimikatz, cobalt, beacon, meterpreter, rubeus, bloodhound
- **URLs and IPs**: HTTP/HTTPS URLs and IPv4 addresses embedded in binaries
- **Registry keys**: HKLM, HKCU paths commonly used for persistence
- **File paths**: Windows drive paths that may indicate dropped files
- **Encoded data**: Base64 blocks of 40+ characters
- **Command execution**: cmd.exe, powershell, /bin/sh, whoami, net user

## Sample Files

The `samples/` directory contains synthetic test data:

- `synthetic/suspicious_strings.bin` -- Binary with embedded suspicious strings (not malware)
- `synthetic/benign_script.ps1` -- Harmless PowerShell script
- `synthetic/clean_document.txt` -- Plain text with no suspicious content
- `rules/example_webshell.yar` -- Web shell detection rule (T1505.003)
- `rules/example_packer.yar` -- Packer detection rules
- `rules/example_ransomware.yar` -- Ransomware indicator rule (T1490)

All IPs use RFC 5737 test ranges. All domains use the `.test` TLD.

## Limitations

- **Not a replacement for manual analysis.** Auto-generated rules are starting points that need expert review and tuning before production use.
- **Limited malware format parsing.** The string extractor works on raw bytes and does not parse PE headers, ELF sections, or Office document structures in detail.
- **No network indicators.** The tool focuses on file-level analysis. Network-based detection (PCAP, DNS) is out of scope.
- **Scanner requires yara-python.** File scanning needs the `yara-python` package which depends on the system libyara library.
- **Quality scoring is heuristic.** The scoring algorithm rewards common best practices but cannot assess whether a rule actually detects what it claims.

## Roadmap

- [x] YARA rule syntax validation
- [x] String extraction with suspicious classification
- [x] Auto-generation from sample files
- [x] Quality scoring with recommendations
- [x] File scanning (yara-python)
- [x] HTML report generation
- [ ] PE header parsing for richer string context
- [ ] Rule diff and versioning between iterations
- [ ] Batch generation from a sample directory
- [ ] Integration with YARA-Rules community repository
- [ ] VirusTotal retrohunt submission (premium API)

## See Also

- [phish-analyzer](https://github.com/rumaiiis/phish-analyzer) -- Email phishing triage tool with IOC extraction and risk scoring
- [threat-intel-aggregator](https://github.com/rumaiiis/threat-intel-aggregator) -- IOC aggregation from public feeds with STIX/Sentinel export
- [network-pcap-analyzer](https://github.com/rumaiiis/network-pcap-analyzer) -- PCAP analysis with beaconing detection and DNS tunneling

## Author

**Rumais PP** -- Cyber Threat Detection Engineer -- [rumaiiis.github.io](https://rumaiiis.github.io) -- [LinkedIn](https://www.linkedin.com/in/rumais-pp)

## License

MIT
