# Axios Attack Scanner

Cross-platform scanner for the axios supply-chain indicators documented by Aikido:
https://www.aikido.dev/blog/axios-npm-compromised-maintainer-hijacked-rat

## Files

- `scan-axios-attack.sh` for Bash (macOS/Linux, or Git Bash on Windows)
- `scan-axios-attack.ps1` for PowerShell (Windows PowerShell or PowerShell Core)
- `scan-all-node-projects.sh` for machine-wide Node project discovery + scan (Bash)
- `scan-all-node-projects.ps1` for machine-wide Node project discovery + scan (PowerShell)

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
```

### PowerShell

```powershell
./scan-axios-attack.ps1
./scan-axios-attack.ps1 -TargetPath C:\path\to\project
```

## Machine-Wide Scan

### Bash

```bash
# Scan whole machine (default root: /)
./scan-all-node-projects.sh

# Scan specific roots only
./scan-all-node-projects.sh /Users /opt /srv
```

### PowerShell

```powershell
# Scan whole machine (default: all filesystem drives on Windows, / on Linux/macOS)
./scan-all-node-projects.ps1

# Scan specific roots only
./scan-all-node-projects.ps1 -Roots C:\, D:\
```

## Exit Codes

- `0`: `CLEAN`
- `1`: `POTENTIALLY AFFECTED`
- `2`: `COMPROMISED`
- `3`: invalid target path
