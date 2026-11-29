# Example YARA Rules

These rules are provided as examples for testing yara-forge features (validation, quality scoring, scanning). They demonstrate well-structured YARA rules with proper meta sections, meaningful string patterns, and targeted conditions.

- `example_webshell.yar` -- Detects PHP web shell patterns (T1505.003)
- `example_packer.yar` -- Detects UPX-packed and generically packed PE files
- `example_ransomware.yar` -- Detects ransomware behaviour indicators (T1490)

These rules are for educational and testing purposes. For production use, consider rules from established sources such as the YARA-Rules repository or Florian Roth's signature-base.
