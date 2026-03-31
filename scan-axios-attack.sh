#!/usr/bin/env bash

set -u

TARGET_DIR="${1:-.}"

if [ ! -d "$TARGET_DIR" ]; then
  echo "[ERROR] Target directory not found: $TARGET_DIR"
  exit 3
fi

if ! TARGET_DIR="$(cd "$TARGET_DIR" 2>/dev/null && pwd)"; then
  echo "[ERROR] Could not resolve target directory: $TARGET_DIR"
  exit 3
fi

HAS_POTENTIAL=0
HAS_COMPROMISED=0
NOTES=()

USE_COLOR=0
if [ -t 1 ] && [ -z "${NO_COLOR:-}" ] && [ "${TERM:-}" != "dumb" ]; then
  USE_COLOR=1
fi

if [ "$USE_COLOR" -eq 1 ]; then
  C_RESET=$'\033[0m'
  C_INFO=$'\033[36m'
  C_OK=$'\033[32m'
  C_WARN=$'\033[33m'
  C_BAD=$'\033[31m'
else
  C_RESET=''
  C_INFO=''
  C_OK=''
  C_WARN=''
  C_BAD=''
fi

print_info() {
  printf "%b%s%b\n" "$C_INFO" "$1" "$C_RESET"
}

print_ok() {
  printf "%b%s%b\n" "$C_OK" "$1" "$C_RESET"
}

print_warn() {
  printf "%b%s%b\n" "$C_WARN" "$1" "$C_RESET"
}

print_bad() {
  printf "%b%s%b\n" "$C_BAD" "$1" "$C_RESET"
}

add_note() {
  NOTES[${#NOTES[@]}]="$1"
}

mark_potential() {
  HAS_POTENTIAL=1
  add_note "POTENTIALLY AFFECTED: $1"
}

mark_compromised() {
  HAS_COMPROMISED=1
  add_note "COMPROMISED: $1"
}

print_info "[*] Axios Supply-Chain Scanner"
print_info "[*] Target: $TARGET_DIR"

# 1) Check dependency tree (if npm is available and this looks like a Node project).
if command -v npm >/dev/null 2>&1 && [ -f "$TARGET_DIR/package.json" ]; then
  NPM_OUTPUT="$(cd "$TARGET_DIR" && npm list axios --all 2>/dev/null || true)"
  if echo "$NPM_OUTPUT" | grep -Eq 'axios@(1\.14\.1|0\.30\.4)\b'; then
    mark_potential "npm dependency tree contains axios@1.14.1 or axios@0.30.4"
  fi
else
  print_warn "[-] npm tree check skipped (npm missing or package.json not found in target root)"
fi

# 1) Check lockfiles for vulnerable versions.
while IFS= read -r lockfile; do
  [ -z "$lockfile" ] && continue

  case "$lockfile" in
    *.json)
      if grep -nE -A2 '"axios"|node_modules/axios' "$lockfile" 2>/dev/null | grep -Eq '1\.14\.1|0\.30\.4'; then
        mark_potential "suspicious axios version found in lockfile: $lockfile"
      fi
      ;;
    *)
      if grep -Eq 'axios.*(1\.14\.1|0\.30\.4)|(1\.14\.1|0\.30\.4).*axios' "$lockfile" 2>/dev/null; then
        mark_potential "suspicious axios version found in lockfile: $lockfile"
      fi
      ;;
  esac
done < <(find "$TARGET_DIR" -type f \( -name 'package-lock.json' -o -name 'npm-shrinkwrap.json' -o -name 'yarn.lock' -o -name 'pnpm-lock.yaml' \) 2>/dev/null)

# 2) Check for hidden dropper package directory.
while IFS= read -r dropper_dir; do
  [ -z "$dropper_dir" ] && continue
  mark_potential "dropper directory present: $dropper_dir"
done < <(find "$TARGET_DIR" -type d -path '*/node_modules/plain-crypto-js' 2>/dev/null)

# 3) Check for OS-specific RAT artifacts.
OS_NAME="$(uname -s 2>/dev/null || echo unknown)"
case "$OS_NAME" in
  Darwin)
    if [ -e '/Library/Caches/com.apple.act.mond' ]; then
      mark_compromised 'RAT artifact exists: /Library/Caches/com.apple.act.mond'
    fi
    ;;
  Linux)
    if [ -e '/tmp/ld.py' ]; then
      mark_compromised 'RAT artifact exists: /tmp/ld.py'
    fi
    ;;
  MINGW*|MSYS*|CYGWIN*)
    PROGRAMDATA_DIR="${PROGRAMDATA:-/c/ProgramData}"
    if [ -e "$PROGRAMDATA_DIR/wt.exe" ]; then
      mark_compromised "RAT artifact exists: $PROGRAMDATA_DIR/wt.exe"
    fi
    ;;
esac

if [ ${#NOTES[@]} -eq 0 ]; then
  print_ok "[OK] No indicators found."
fi

if [ "${#NOTES[@]}" -gt 0 ]; then
  for note in "${NOTES[@]}"; do
    case "$note" in
      COMPROMISED:*)
        print_bad "[!!] $note"
        ;;
      *)
        print_warn "[!] $note"
        ;;
    esac
  done
fi

if [ "$HAS_COMPROMISED" -eq 1 ]; then
  print_bad "FINAL STATUS: COMPROMISED"
  exit 2
fi

if [ "$HAS_POTENTIAL" -eq 1 ]; then
  print_warn "FINAL STATUS: POTENTIALLY AFFECTED"
  exit 1
fi

print_ok "FINAL STATUS: CLEAN"
exit 0
