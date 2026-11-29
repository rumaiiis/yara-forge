# Synthetic Sample Files

These files are **synthetic test data** created for yara-forge development and testing. They are not real malware samples.

- `benign_script.ps1` -- A harmless PowerShell script that lists running services and disk information.
- `suspicious_strings.bin` -- A synthetic binary containing embedded strings that mimic malicious indicators (URLs, API calls, registry keys). It is not executable or harmful.
- `clean_document.txt` -- A plain text document with no suspicious content.

All IP addresses use RFC 5737 test ranges (192.0.2.x, 198.51.100.x). All domains use the `.test` TLD. No real malware, credentials, or organisational data is included.
