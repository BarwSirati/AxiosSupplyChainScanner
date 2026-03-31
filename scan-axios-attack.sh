#!/usr/bin/env bash

set -u

SCRIPT_PATH="$(cd "$(dirname "${BASH_SOURCE[0]}")" 2>/dev/null && pwd)/$(basename "${BASH_SOURCE[0]}")"
ALL_MODE=0
POSITIONAL=()

print_usage() {
  cat <<'USAGE'
Usage:
  ./scan-axios-attack.sh [TARGET_DIR]
  ./scan-axios-attack.sh --all [ROOT ...]

Modes:
  default       Scan a single project path (default: current directory).
  --all         Discover all Node projects and scan each one.

Examples:
  ./scan-axios-attack.sh
  ./scan-axios-attack.sh /path/to/project
  ./scan-axios-attack.sh --all
  ./scan-axios-attack.sh --all /Users /opt
USAGE
}

for arg in "$@"; do
  case "$arg" in
    --all)
      ALL_MODE=1
      ;;
    -h|--help)
      print_usage
      exit 0
      ;;
    *)
      POSITIONAL[${#POSITIONAL[@]}]="$arg"
      ;;
  esac
done

if [ "$ALL_MODE" -eq 1 ]; then
  ROOTS=("${POSITIONAL[@]}")
  if [ ${#ROOTS[@]} -eq 0 ]; then
    ROOTS=("/")
  fi
else
  if [ ${#POSITIONAL[@]} -gt 1 ]; then
    echo "[ERROR] Too many arguments for single-project mode. Use --all for multi-root scan."
    print_usage
    exit 3
  fi
  TARGET_DIR="${POSITIONAL[0]:-.}"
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

run_all_mode() {
  local roots=("$@")
  local projects_tmp
  local projects_tmp_sorted
  local total_projects
  local clean_count
  local potential_count
  local compromised_count
  local error_count
  local index

  projects_tmp="$(mktemp)"
  projects_tmp_sorted="${projects_tmp}.sorted"
  trap "rm -f \"$projects_tmp\" \"$projects_tmp_sorted\"" EXIT

  print_info "[*] Axios Machine-Wide Node Scanner"
  print_info "[*] Roots: ${roots[*]}"

  for root in "${roots[@]}"; do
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
      done >> "$projects_tmp"
  done

  if [ ! -s "$projects_tmp" ]; then
    print_warn "[!] No Node projects were found."
    return 0
  fi

  sort -u "$projects_tmp" > "$projects_tmp_sorted"
  mv "$projects_tmp_sorted" "$projects_tmp"

  total_projects="$(wc -l < "$projects_tmp" | tr -d ' ')"
  print_info "[*] Found $total_projects project(s). Starting scan..."

  clean_count=0
  potential_count=0
  compromised_count=0
  error_count=0
  index=0

  while IFS= read -r project_dir; do
    [ -z "$project_dir" ] && continue

    index=$((index + 1))
    print_info ""
    print_info "[*] ($index/$total_projects) Scanning: $project_dir"

    "$SCRIPT_PATH" "$project_dir"
    scan_exit=$?

    case "$scan_exit" in
      0)
        clean_count=$((clean_count + 1))
        ;;
      1)
        potential_count=$((potential_count + 1))
        ;;
      2)
        compromised_count=$((compromised_count + 1))
        ;;
      *)
        error_count=$((error_count + 1))
        ;;
    esac
  done < "$projects_tmp"

  print_info ""
  print_info "===== MACHINE SUMMARY ====="
  print_ok "[OK] CLEAN projects: $clean_count"
  print_warn "[!] POTENTIALLY AFFECTED projects: $potential_count"
  print_bad "[!!] COMPROMISED projects: $compromised_count"

  if [ "$error_count" -gt 0 ]; then
    print_bad "[ERROR] Scan errors: $error_count"
  fi

  if [ "$compromised_count" -gt 0 ]; then
    print_bad "FINAL STATUS: COMPROMISED"
    return 2
  fi

  if [ "$potential_count" -gt 0 ]; then
    print_warn "FINAL STATUS: POTENTIALLY AFFECTED"
    return 1
  fi

  if [ "$error_count" -gt 0 ]; then
    print_bad "FINAL STATUS: INCOMPLETE (ERRORS)"
    return 3
  fi

  print_ok "FINAL STATUS: CLEAN"
  return 0
}

if [ "$ALL_MODE" -eq 1 ]; then
  run_all_mode "${ROOTS[@]}"
  exit $?
fi

if [ ! -d "$TARGET_DIR" ]; then
  print_bad "[ERROR] Target directory not found: $TARGET_DIR"
  exit 3
fi

if ! TARGET_DIR="$(cd "$TARGET_DIR" 2>/dev/null && pwd)"; then
  print_bad "[ERROR] Could not resolve target directory: $TARGET_DIR"
  exit 3
fi

HAS_POTENTIAL=0
HAS_COMPROMISED=0
NOTES=()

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
