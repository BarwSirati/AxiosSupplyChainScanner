# Axios Attack Scanner

Cross-platform scanner for the axios supply-chain indicators documented by Aikido:
https://www.aikido.dev/blog/axios-npm-compromised-maintainer-hijacked-rat

## Files

- `scan-axios-attack.sh` for Bash (macOS/Linux, or Git Bash on Windows)
- `scan-axios-attack.ps1` for PowerShell (Windows PowerShell or PowerShell Core)

## What It Checks

1. Potentially malicious axios versions: `1.14.1` and `0.30.4`
   - `npm list axios`
   - lockfiles (`package-lock.json`, `npm-shrinkwrap.json`, `yarn.lock`, `pnpm-lock.yaml`)
2. Dropper directory: `node_modules/plain-crypto-js`
3. OS-specific RAT artifact:
   - macOS: `/Library/Caches/com.apple.act.mond`
   - Linux: `/tmp/ld.py`
   - Windows: `%ProgramData%\\wt.exe`

## Run

### Bash

```bash
./scan-axios-attack.sh
./scan-axios-attack.sh /path/to/project
./scan-axios-attack.sh --all
./scan-axios-attack.sh --all /Users /opt /srv
```

### PowerShell

```powershell
./scan-axios-attack.ps1
./scan-axios-attack.ps1 -TargetPath C:\path\to\project
./scan-axios-attack.ps1 -AllProjects
./scan-axios-attack.ps1 -AllProjects -Roots C:\, D:\
```

## Machine-Wide Scan

### Bash

```bash
./scan-axios-attack.sh --all
./scan-axios-attack.sh --all /Users /opt /srv
```

### PowerShell

```powershell
./scan-axios-attack.ps1 -AllProjects
./scan-axios-attack.ps1 -AllProjects -Roots C:\, D:\
```

## Exit Codes

- `0`: `CLEAN`
- `1`: `POTENTIALLY AFFECTED`
- `2`: `COMPROMISED`
- `3`: invalid target path
