#!/usr/bin/env bash
set -euo pipefail

# audit24 L07: resolve a symlinked invocation to the real
# tree (dirname $0 scanned wherever the link lived).
_verify_src="$0"
# audit25 L07: PATH invocation ($0 without slash) resolves
# through PATH, not cwd.
case "$_verify_src" in
  */*) ;;
  *) _verify_src="$(command -v -- "$_verify_src" || printf '%s' "$_verify_src")" ;;
esac
_verify_hops=0
while [[ -L "$_verify_src" ]]; do
  _verify_hops=$((_verify_hops + 1))
  if [[ "$_verify_hops" -gt 40 ]]; then
    echo "Too many symlink hops resolving $0" >&2; exit 1
  fi
  _verify_link="$(readlink "$_verify_src")"
  case "$_verify_link" in
    /*) _verify_src="$_verify_link" ;;
    *) _verify_src="$(dirname -- "$_verify_src")/$_verify_link" ;;
  esac
done
ROOT_DIR="$(CDPATH='' cd -- "$(dirname -- "$_verify_src")/.." && pwd -P)"
cd "$ROOT_DIR"

# The protocol core must stay pure Rust: no external sing-box core
# dependency or embedding. "sing-box" legitimately appears in
# comments/config-shape names (panel sends sing-box-shaped JSON),
# so the bare name is only banned in dependency manifests, while
# code-identifier spellings are banned everywhere in src.
# grep -R (not git grep) so untracked files are covered too.
# A missing Cargo.lock must fail closed: grep on a missing file
# exits non-zero, which the `if` below would read as "clean".
for manifest in Cargo.toml Cargo.lock; do
  if [[ -L "$manifest" ]]; then
    echo "Symlinked manifest: $manifest" >&2; exit 1
  fi
  if [[ ! -f "$manifest" ]]; then
    echo "Missing $manifest; cannot verify pure-Rust dependency surface." >&2
    exit 1
  fi
done
manifest_files=(Cargo.toml Cargo.lock)
for _m in crates/*/Cargo.toml; do
  [[ -f "$_m" ]] && manifest_files+=("$_m")
done
# audit24 L07: .cargo config is part of the build surface.
for _m in .cargo/config.toml .cargo/config; do
  if [[ -L "$_m" ]]; then echo "Symlinked cargo config: $_m" >&2; exit 1; fi
  [[ -f "$_m" ]] && manifest_files+=("$_m")
done
grep_rc=0
grep -RInEi 'sing-box|sing_box|singbox|xray|mihomo|clash' "${manifest_files[@]}" >/dev/null || grep_rc=$?
if [[ "$grep_rc" -eq 0 ]]; then
  echo "Forbidden external-core dependency in Cargo manifests:" >&2
  grep -RInEi 'sing-box|sing_box|singbox|xray|mihomo|clash' "${manifest_files[@]}" >&2
  exit 1
elif [[ "$grep_rc" -ne 1 ]]; then
  echo "grep failed (rc=$grep_rc); cannot verify Cargo manifests." >&2
  exit 1
fi

# Bare "singbox"/"SingBox" identifiers are the panel's config
# shape (Aerion SingBoxOutbound etc.), not an external core, so
# they are not banned; embedding/spawning the core is.
banned_patterns=(
  'sing-box_mod'
  'sing_box'
)
# audit16 L23: build.rs is in every scan, not just spawn.
# Boundary: this gate covers the runtime/build surface
# (src, scripts, build.rs, manifests); CI workflows and
# workflows/*.py legitimately download test peers and are
# out of scope by design.
scan_paths=(src scripts)
# audit22 L11: future workspace members under crates/.
[[ -d crates ]] && scan_paths+=(crates)
[[ -f build.rs ]] && scan_paths+=(build.rs)

# audit17 M5 + audit18 L13: exclude this verifier itself by
# exact relative path only -- grep --exclude matches basename,
# so a same-named file anywhere else was exempt from every
# scan and could hide banned patterns.
# audit19 L15: symlinks under the scan surface are refused
# outright (find -type f skipped them, and a symlinked .rs
# still gets compiled); binary files are scanned as text
# below (grep -I skipped them).
symlinks=()
while IFS= read -r -d '' link; do
  symlinks+=("$link")
done < <(find "${scan_paths[@]}" -type l -print0)
if [[ ${#symlinks[@]} -gt 0 ]]; then
  echo "Symlinks are not allowed in the pure-Rust scan surface:" >&2
  printf '%s\n' "${symlinks[@]}" >&2
  exit 1
fi
scan_files=()
while IFS= read -r -d '' scan_file; do
  [[ "$scan_file" == "scripts/verify-pure-rust.sh" ]] && continue
  scan_files+=("$scan_file")
done < <(find "${scan_paths[@]}" -type f -print0)
if [[ ${#scan_files[@]} -eq 0 ]]; then
  echo "No files to scan; cannot verify pure-Rust surface." >&2
  exit 1
fi
for pattern in "${banned_patterns[@]}"; do
  grep_rc=0
  grep -HInaFi -- "$pattern" "${scan_files[@]}" >/dev/null || grep_rc=$?
  if [[ "$grep_rc" -eq 0 ]]; then
    echo "Forbidden external-core pattern found: $pattern" >&2
    grep -HInaFi -- "$pattern" "${scan_files[@]}" >&2
    exit 1
  elif [[ "$grep_rc" -ne 1 ]]; then
    echo "grep failed (rc=$grep_rc); cannot verify pattern: $pattern" >&2
    exit 1
  fi
done


# Never spawn an external core binary. build.rs is optional;
# including a missing path made grep exit 2, which the `if`
# read as "clean" (audit13 L-19) — fail closed on grep
# errors instead.
# audit20 L10: any Command::new in production Rust fails for
# manual review (variable/concat/case forms included); test
# files may spawn interop peers.
prod_rs=()
for scan_file in "${scan_files[@]}"; do
  # audit21 L09: any depth under src/, not just three levels.
  case "$scan_file" in
    src/*.rs|crates/*.rs|build.rs)
      case "$scan_file" in */tests.rs|*/tests/*) ;; *) prod_rs+=("$scan_file") ;; esac
      ;;
  esac
done
if [[ ${#prod_rs[@]} -lt 10 ]]; then
  echo "Too few production Rust files scanned (${#prod_rs[@]}); cannot verify spawn surface." >&2
  exit 1
fi
grep_rc=0
if [[ ${#prod_rs[@]} -gt 0 ]]; then
  grep -HInaEi '(process::)?Command[[:space:]]*::[[:space:]]*new([^[:alnum:]_]|$)|\b(execveat|execve|posix_spawn|exec[lvp]e?|system|popen)[[:space:]]*\(|\.[[:space:]]*exec[[:space:]]*\(|\bpre_exec\b|process::Command[[:space:]]+as[[:space:]]|use[[:space:]]+(std|tokio)::process::\*|use[[:space:]]+(std|tokio)::process::\{[^}]*Command|type[[:space:]]+[A-Za-z_][A-Za-z0-9_]*[[:space:]]*=[[:space:]]*(std::|tokio::)?process::Command' "${prod_rs[@]}" >/dev/null || grep_rc=$?
fi
if [[ "$grep_rc" -eq 0 ]]; then
  echo "Forbidden process spawn in production Rust (manual review required):" >&2
  grep -HInaEi '(process::)?Command[[:space:]]*::[[:space:]]*new([^[:alnum:]_]|$)|\b(execveat|execve|posix_spawn|exec[lvp]e?|system|popen)[[:space:]]*\(|\.[[:space:]]*exec[[:space:]]*\(|\bpre_exec\b|process::Command[[:space:]]+as[[:space:]]|use[[:space:]]+(std|tokio)::process::\*|use[[:space:]]+(std|tokio)::process::\{[^}]*Command|type[[:space:]]+[A-Za-z_][A-Za-z0-9_]*[[:space:]]*=[[:space:]]*(std::|tokio::)?process::Command' "${prod_rs[@]}" >&2
  exit 1
elif [[ "$grep_rc" -ne 1 ]]; then
  echo "grep failed (rc=$grep_rc); cannot verify external-core spawn surface." >&2
  exit 1
fi

# No downloading an external core at runtime either.
grep_rc=0
grep -HInaEi '(github\.com|raw\.githubusercontent\.com|api\.github\.com/repos|gitlab\.com)/(SagerNet/sing-box|XTLS/Xray-core|MetaCubeX/mihomo|Dreamacro/clash)|(https?|git)://[^[:space:]\"'\'']+/(sing-box|singbox|xray-core|xray|mihomo|clash)(/|[-_.?&#]|$)' "${scan_files[@]}" >/dev/null || grep_rc=$?
if [[ "$grep_rc" -eq 0 ]]; then
  echo "Forbidden external-core download reference:" >&2
  grep -HInaEi '(github\.com|raw\.githubusercontent\.com|api\.github\.com/repos|gitlab\.com)/(SagerNet/sing-box|XTLS/Xray-core|MetaCubeX/mihomo|Dreamacro/clash)|(https?|git)://[^[:space:]\"'\'']+/(sing-box|singbox|xray-core|xray|mihomo|clash)(/|[-_.?&#]|$)' "${scan_files[@]}" >&2
  exit 1
elif [[ "$grep_rc" -ne 1 ]]; then
  echo "grep failed (rc=$grep_rc); cannot verify download references." >&2
  exit 1
fi

# audit23 L11: UTF-16LE/BE and percent-encoded text, string
# concatenation, and production #[path] into tests/testdata
# must not hide spawn/download references from the greps above.
# audit24 L07: no python3 = no encoded-form scan = fail
# closed, never silently skip a guard layer.
if ! command -v python3 >/dev/null 2>&1; then
  echo "python3 not found; cannot verify encoded pure-Rust surface." >&2
  exit 1
fi
# audit34: filenames via argv; stdin is the heredoc
# script (pipe+heredoc fed python an empty stdin, so
# the encoded-form scan silently scanned zero files).
python3 - "${scan_files[@]}" <<'PYEOF'
import pathlib, re, sys, urllib.parse
spawn = re.compile(r"Command\s*(?:/\*.*?\*/\s*)?::\s*(?:/\*.*?\*/\s*)?new\b|\binclude!\s*\(|\b(execveat|execve|posix_spawn|exec[lvp]e?|system|popen)\s*\(|\.\s*exec\s*\(|\bpre_exec\b|process::Command\s+as\s+\w+|use\s+(std|tokio)::process::\*|use\s+(std|tokio)::process::\{[^}]*\bCommand\b|type\s+\w+\s*=\s*(std::|tokio::)?process::Command", re.I|re.S)
download = re.compile(r"(?:https?|git)://[^\s\"']+/(sing-box|singbox|xray-core|xray|mihomo|clash)(/|[-_.?&#]|$)", re.I)
path_attr = re.compile(r'#\[(?:path\s*=\s*"([^"]+)"|cfg_attr\((?:[^()]|\([^()]*\))*path\s*=\s*"([^"]+)")')
bad = []
for name in sys.argv[1:]:
    if not name:
        continue
    raw = pathlib.Path(name).read_bytes()
    text = "\n".join([raw.decode("utf-8", "ignore"),
                      raw.decode("utf-16-le", "ignore"),
                      raw.decode("utf-16-be", "ignore")])
    for _ in range(3):
        dec = urllib.parse.unquote(text)
        if dec == text:
            break
        text = dec
    text = re.sub(r"""["']\s*\+\s*["']""", "", text)
    _parts = pathlib.PurePosixPath(name).parts
    is_prod_rs = name.endswith(".rs") and "tests" not in _parts and _parts[-1:] != ("tests.rs",)
    if is_prod_rs and spawn.search(text):
        bad.append(f"spawn (encoded/alias form): {name}")
    if download.search(text):
        bad.append(f"download (encoded/concat form): {name}")
    if is_prod_rs:
        for m in re.finditer(r"^\s*(?:pub(?:\s*\([^)]*\))?\s+)?mod\s+tests\s*;", text, re.M):
            before = "\n".join(
                ln for ln in text[:m.start()].rstrip().splitlines()[-3:]
                if ln.strip().startswith("#["))
            if "cfg(test)" not in before and "cfg_attr(test" not in before:
                bad.append(f"production mod tests mount: {name}")
        for groups in path_attr.findall(text):
            target = next(g for g in groups if g)
            parts = pathlib.PurePosixPath(target).parts
            if "tests" in parts or "testdata" in parts or parts[-1:] == ("tests.rs",):
                bad.append(f"production #[path] into tests/testdata: {name} -> {target}")
for line in bad:
    print(line, file=sys.stderr)
sys.exit(1 if bad else 0)
PYEOF


echo 'Pure-Rust protocol check passed.'
