#!/usr/bin/env bash

set -u

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" 2>/dev/null && pwd)"
SINGLE_SCANNER="$SCRIPT_DIR/scan-axios-attack.sh"

if [ ! -x "$SINGLE_SCANNER" ]; then
  echo "[ERROR] Missing scanner: $SINGLE_SCANNER"
  exit 3
fi

ROOTS=("$@")
if [ ${#ROOTS[@]} -eq 0 ]; then
  ROOTS=("/")
fi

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

PROJECTS_TMP="$(mktemp)"
trap 'rm -f "$PROJECTS_TMP" "$PROJECTS_TMP.sorted"' EXIT

print_info "[*] Axios Machine-Wide Node Scanner"
print_info "[*] Roots: ${ROOTS[*]}"

for root in "${ROOTS[@]}"; do
  if [ ! -d "$root" ]; then
    print_warn "[-] Skipping missing root: $root"
    continue
  fi

  print_info "[*] Discovering Node projects under: $root"
  find "$root" \
    \( -type d \( -name node_modules -o -name .git -o -name .cache \) -prune \) -o \
    \( -type f -name package.json -print \) 2>/dev/null |
    while IFS= read -r package_file; do
      dirname "$package_file"
    done >> "$PROJECTS_TMP"
done

if [ ! -s "$PROJECTS_TMP" ]; then
  print_warn "[!] No Node projects were found."
  exit 0
fi

sort -u "$PROJECTS_TMP" > "$PROJECTS_TMP.sorted"
mv "$PROJECTS_TMP.sorted" "$PROJECTS_TMP"

TOTAL_PROJECTS="$(wc -l < "$PROJECTS_TMP" | tr -d ' ')"
print_info "[*] Found $TOTAL_PROJECTS project(s). Starting scan..."

CLEAN_COUNT=0
POTENTIAL_COUNT=0
COMPROMISED_COUNT=0
ERROR_COUNT=0
INDEX=0

while IFS= read -r project_dir; do
  [ -z "$project_dir" ] && continue

  INDEX=$((INDEX + 1))
  print_info ""
  print_info "[*] ($INDEX/$TOTAL_PROJECTS) Scanning: $project_dir"

  "$SINGLE_SCANNER" "$project_dir"
  scan_exit=$?

  case "$scan_exit" in
    0)
      CLEAN_COUNT=$((CLEAN_COUNT + 1))
      ;;
    1)
      POTENTIAL_COUNT=$((POTENTIAL_COUNT + 1))
      ;;
    2)
      COMPROMISED_COUNT=$((COMPROMISED_COUNT + 1))
      ;;
    *)
      ERROR_COUNT=$((ERROR_COUNT + 1))
      ;;
  esac
done < "$PROJECTS_TMP"

print_info ""
print_info "===== MACHINE SUMMARY ====="
print_ok "[OK] CLEAN projects: $CLEAN_COUNT"
print_warn "[!] POTENTIALLY AFFECTED projects: $POTENTIAL_COUNT"
print_bad "[!!] COMPROMISED projects: $COMPROMISED_COUNT"

if [ "$ERROR_COUNT" -gt 0 ]; then
  print_bad "[ERROR] Scan errors: $ERROR_COUNT"
fi

if [ "$COMPROMISED_COUNT" -gt 0 ]; then
  print_bad "FINAL STATUS: COMPROMISED"
  exit 2
fi

if [ "$POTENTIAL_COUNT" -gt 0 ]; then
  print_warn "FINAL STATUS: POTENTIALLY AFFECTED"
  exit 1
fi

if [ "$ERROR_COUNT" -gt 0 ]; then
  print_bad "FINAL STATUS: INCOMPLETE (ERRORS)"
  exit 3
fi

print_ok "FINAL STATUS: CLEAN"
exit 0
