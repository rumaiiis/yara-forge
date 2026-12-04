# Getting Started

## Installation

```bash
git clone https://github.com/rumaiiis/yara-forge.git
cd yara-forge
pip install -e .

# optional
pip install yara-python   # scanning + compilation
pip install requests       # VirusTotal lookups
```

## Generate a rule

```bash
yara-forge generate --sample ./samples/suspicious.exe -o ./rules/
```

## Quality check

```bash
yara-forge quality ./rules/my_rule.yar
```

## Scan files

```bash
yara-forge scan --rules ./rules/ --target ./samples/
```
