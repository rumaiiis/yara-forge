# yara-forge

[![CI](https://github.com/rumaiiis/yara-forge/actions/workflows/ci.yml/badge.svg)](https://github.com/rumaiiis/yara-forge/actions/workflows/ci.yml)

![Python](https://img.shields.io/badge/python-3.9%2B-blue?style=flat-square) ![License](https://img.shields.io/badge/license-MIT-green?style=flat-square) [![Docs](https://img.shields.io/badge/docs-mkdocs-blue?style=flat-square)](https://rumaiiis.github.io/yara-forge)
[![CodeQL](https://github.com/rumaiiis/yara-forge/actions/workflows/codeql.yml/badge.svg)](https://github.com/rumaiiis/yara-forge/actions/workflows/codeql.yml)

Sample in, YARA rule out. Extracts strings from binaries, generates rules, validates syntax, scores quality, and scans files. One CLI for the full loop instead of juggling separate tools.

Works with or without `yara-python`. Without it you get structural validation, string extraction, rule generation, and quality scoring. With it you also get compilation checks and file scanning.

## Install

```bash
git clone https://github.com/rumaiiis/yara-forge.git
cd yara-forge
pip install -e .

# optional
pip install yara-python   # enables scanning + compilation checks
pip install requests       # enables VirusTotal lookups
```


## Docker

```bash
docker build -t rumaiiis/yara-forge .
docker run --rm rumaiiis/yara-forge --help
```

## The workflow

```bash
# 1. pull strings from a sample
yara-forge strings samples/synthetic/suspicious_strings.bin

# 2. auto-generate a rule from the sample
yara-forge generate samples/synthetic/suspicious_strings.bin -o output/generated.yar

# 3. validate syntax
yara-forge validate output/generated.yar

# 4. score quality (0-100)
yara-forge quality output/generated.yar

# 5. scan files against your rules (needs yara-python)
yara-forge scan output/generated.yar samples/synthetic/

# 6. HTML report with everything combined
yara-forge report --rules output/ --samples samples/synthetic/ -o output/
```

Generated rules are a starting point. Review the strings, tune the condition, add exclusions, test against benign files before deploying.

## Sample output

```text
$ yara-forge generate samples/synthetic/suspicious_strings.bin -o output/rule.yar
[+] Analyzing: suspicious_strings.bin (12,288 bytes)
[+] Extracted 847 strings (ASCII: 612, Wide: 235)
[+] Filtered to 23 suspicious candidates
[+] Selected 8 best strings for rule condition

[*] Generated rule -> output/rule.yar

$ yara-forge quality output/rule.yar
[+] Quality Report: output/rule.yar

    Rule: suspicious_strings_bin
    Score: 76/100 (Grade: B)

    Metadata         18/25  (missing: reference, date)
    String quality   28/35  (8 strings, good specificity)
    Condition        20/25  (threshold: 5 of 8)
    Performance      10/15  (2 wide strings may slow scanning)

    Suggestions:
    [*] Add 'reference' metadata field
    [*] Consider anchoring wide string $w1 with offset

$ yara-forge scan output/rule.yar samples/synthetic/
[+] Scanning 6 files with 1 rule...
    [!] MATCH  suspicious_strings.bin     (6/8 strings hit)
    [-] clean  benign_document.pdf        (0 strings)
    [-] clean  legitimate_tool.exe        (1 string, below threshold)
    [-] clean  readme.txt                 (0 strings)
    [!] MATCH  variant_packed.bin         (5/8 strings hit)
    [-] clean  system_library.dll         (0 strings)
[*] 2 matches, 4 clean in 0.34s
```

HTML report saved to `output/report.html` with match heatmap, string distribution, and quality gauges.

## What each command does

**`strings`** -- Extracts ASCII and wide strings, flags suspicious patterns (API calls like VirtualAlloc/CreateRemoteThread, tool references like mimikatz/cobalt, URLs, registry keys, encoded data, command execution patterns), and ranks by suspicion level.

**`generate`** -- Picks the best candidate strings from the sample, writes a YARA rule with metadata, properly formatted strings, and a threshold-based condition.

**`validate`** -- Checks syntax, brace matching, hex patterns, string references. With yara-python, also compiles the rule.

**`quality`** -- Scores 0-100 across: meta completeness, string specificity, condition complexity, tags, broadness, and performance. Flags problems like "any of them" with too few strings, missing filesize constraints, or overly simple conditions.

**`scan`** -- Compiles rules and scans target files/directories. Reports matches with matched string offsets.

**`report`** -- Combines validation, quality scores, and generation results into a single HTML report.

## Quality scoring

| What it checks | Points |
|----------------|--------|
| Meta fields (author, description, date, reference) | +10 |
| Meaningful, specific strings | +20 |
| Condition uses operators, thresholds, filesize | +15 |
| 3-20 strings (sweet spot) | +10 |
| Classification tags | +5 |
| Not overly broad | +15 |
| No expensive regex, has filesize constraint | +10 |
| Hash reference to known sample | +5 |

Deductions for missing meta (-15), single string (-10), "true" condition (-20), overly broad patterns (-10).

## Sample data

The `samples/` directory has synthetic test files (not malware):

- `synthetic/suspicious_strings.bin` -- binary with embedded suspicious strings
- `synthetic/benign_script.ps1` -- harmless PowerShell
- `synthetic/clean_document.txt` -- no suspicious content
- `rules/example_webshell.yar` -- web shell detection (T1505.003)
- `rules/example_packer.yar` -- packer detection
- `rules/example_ransomware.yar` -- ransomware indicators (T1490)

All IPs use RFC 5737 test ranges. All domains use `.test`.

## Limitations

- Auto-generated rules need expert review before production use
- String extractor works on raw bytes, doesn't parse PE/ELF/Office structures in depth
- File-level only, no network indicators
- Quality scoring is heuristic, can't judge detection accuracy

## See also

- [malware-config-extractor](https://github.com/rumaiiis/malware-config-extractor) -- PE analysis, XOR decoding, C2 extraction
- [threat-intel-aggregator](https://github.com/rumaiiis/threat-intel-aggregator) -- IOC aggregation with STIX/Sentinel export
- [phish-analyzer](https://github.com/rumaiiis/phish-analyzer) -- phishing email triage and IOC extraction

## Author

**Rumais PP** -- Detection Engineer & Incident Responder -- [rumaiiis.github.io](https://rumaiiis.github.io) -- [LinkedIn](https://www.linkedin.com/in/rumais-pp)

## License

MIT
