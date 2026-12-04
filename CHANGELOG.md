# Changelog

## 0.3.0

- Add HTML report combining validation, quality scores, and generated rules
- Quality scoring across meta completeness, string specificity, and condition complexity
- Optional VirusTotal integration for hash and domain lookups

## 0.2.0

- Auto-generate YARA rules from sample binaries with confidence rating
- String extractor flags suspicious API calls, tool references, and encoded data
- File scanning with yara-python compilation checks

## 0.1.0

- Initial release
- YARA rule syntax validation with brace and hex pattern checks
- String reference verification between condition and strings sections
- Support for single-file and directory-wide validation
