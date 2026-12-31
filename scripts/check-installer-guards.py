#!/usr/bin/env python3
"""Absolute-anchor guards for the installer prescan flag
classification and the bootstrap_release contract.

History: the round-30 guard compared the prescan whitelists
against each other (a relative set), so deleting the same
flag everywhere, masking a deletion with a comment, or
moving a flag between the value/bool groups stayed green.
Round 31 anchored on the table below and probed each
whitelist behaviourally. Round 32 found the second layer:
the comment/string stripper reset quote state per line, so
a multi-line string or heredoc could impersonate the
bootstrap anti-reentry check, exec line and call sites;
the "exec is the last statement" check was dead code;
return/if-false/echo impersonation and assignment swaps
stayed green because probes only checked stderr substrings;
the bootstrap verify chain itself was not anchored and
the release workflow never ran this guard.

This version therefore:
- lexes bash with cross-line quote/heredoc state, so string
  and heredoc bodies can never impersonate code lines
  (arithmetic << shifts and numeric/punctuated heredoc
  delimiters included, self-tested below);
- probes classification AND semantics (rc, variable
  landing spots, =value forms, repeatable flags, -y/--yes
  cross-duplicates, help masking, relevance refusals);
- requires the usage option list to equal the anchor;
- forbids unanchored --flag tokens in the prescan
  functions (non-case flag handling cannot hide);
- pins bootstrap_release byte-identical across the three
  lone scripts (CI diffs it too) and probes it
  behaviourally with stubbed curl/verify/extract: marker
  anti-reentry, https-only download, checksum name binding,
  sha256 comparison, signature verification before extract,
  layout check, bundle choice polarity and exec target;
- probes the call sites (loader, main second bootstrap,
  upgrade main) and the OpenRC delegation polarity;
- runs the sign script's own parse_pubkeys over the three
  lone scripts and requires one identical key set.

Usage: check-installer-guards.py [repo-root]
Exit 0 when every guard holds, 1 with a message otherwise.
"""

import concurrent.futures
import os
import re
import shlex
import subprocess
import sys
import tempfile
from pathlib import Path

# Absolute anchor: flag -> classification. Adding/removing/
# reclassifying an installer flag must update this table, the
# usage text, and all five whitelists together.
VALUE_FLAGS = [
    "version", "prefix", "config-dir", "state-dir", "log-dir",
    "run-dir", "openrc-dir", "api", "panel-type", "key",
    "machine-id", "node-id", "node-type", "instance-id",
    "health-port",
]
TRIPLE_FLAGS = ["machine", "node"]
BOOL_FLAGS = [
    "skip-panel-check", "allow-insecure-panel", "uninstall",
    "all", "purge", "yes", "no-service", "no-restart",
]
HELP_FLAGS = ["help"]
# Value flags that may repeat (target selectors); every other
# value/bool flag must reject duplicates.
REPEATABLE_VALUE_FLAGS = {"machine-id", "node-id", "instance-id"}
VALID_VALUES = {
    "version": "v1.2.3",
    "prefix": "/tmp/rsnode-guard",
    "config-dir": "/tmp/rsnode-guard/config",
    "state-dir": "/tmp/rsnode-guard/state",
    "log-dir": "/tmp/rsnode-guard/log",
    "run-dir": "/tmp/rsnode-guard/run",
    "openrc-dir": "/tmp/rsnode-guard/init.d",
    "api": "https://panel.example.com",
    "panel-type": "xboard",
    "key": "guard-token",
    "machine-id": "1",
    "node-id": "1",
    "node-type": "vless",
    "instance-id": "inst1",
    "health-port": "65530",
}
# A valid full context per value flag for the prescan layers
# (main/bootstrap), where combination rules apply on top of
# classification. {flag} is replaced by the flag spelling
# under test (separate or =value form).
VALID_CONTEXTS = {
    "version": ["{flag}"],
    "prefix": ["{flag}"],
    "config-dir": ["{flag}"],
    "state-dir": ["{flag}"],
    "log-dir": ["{flag}"],
    "run-dir": ["{flag}"],
    "openrc-dir": ["{flag}"],
    "api": ["{flag}", "--key", "guard-token", "--machine-id", "1"],
    "panel-type": ["{flag}"],
    "key": ["--api", "https://panel.example.com", "{flag}",
            "--machine-id", "1"],
    "machine-id": ["--uninstall", "{flag}", "--yes"],
    "node-id": ["--uninstall", "{flag}", "--yes"],
    "node-type": ["--api", "https://panel.example.com", "--key",
                  "guard-token", "--node-id", "1", "{flag}"],
    "instance-id": ["--uninstall", "{flag}", "--yes"],
    "health-port": ["--machine", "https://panel.example.com",
                    "guard-token", "1", "{flag}"],
}

FAILURES = []


def fail(message):
    FAILURES.append(message)
    print(f"guard failure: {message}", file=sys.stderr)


# ------------------------------------------------------------------
# Bash lexer for stripping. Cross-line state is the point:
# a quote or heredoc opened on one line keeps following
# lines as data until it closes, so they cannot impersonate
# code. Line structure (newlines) is preserved.
# ------------------------------------------------------------------

def _parse_heredoc(text, i):
    """Parse a heredoc operator at text[i:i+2] == '<<'.

    audit33 M33-5-3/L33-1-1: the delimiter is a bash word,
    not an identifier: 123, 123abc, EOF-1, END.OF, 'EOF'x
    and E"O"F are all legal and delimit 123/123abc/EOF-1/
    END.OF/EOFx/EOF (quote removal only, no expansion).
    Returns (delimiter, strip_tabs, end_index) or None when
    no delimiter word follows (a syntax error in bash; the
    caller fails closed instead of guessing).
    """
    j = i + 2
    strip_tabs = False
    if j < len(text) and text[j] == "-":
        strip_tabs = True
        j += 1
    while j < len(text) and text[j] in " \t":
        j += 1
    delim = []
    while j < len(text):
        ch = text[j]
        if ch in " \t\n;&|()<>":
            break
        if ch == "'":
            end = text.find("'", j + 1)
            if end == -1 or "\n" in text[j:end]:
                return None
            delim.append(text[j + 1:end])
            j = end + 1
        elif ch == '"':
            j += 1
            closed = False
            while j < len(text):
                if text[j] == "\n":
                    return None
                if text[j] == "\\" and j + 1 < len(text) \
                        and text[j + 1] in '$`"\\':
                    delim.append(text[j + 1])
                    j += 2
                    continue
                if text[j] == '"':
                    closed = True
                    j += 1
                    break
                delim.append(text[j])
                j += 1
            if not closed:
                return None
        elif ch == "\\":
            if j + 1 >= len(text) or text[j + 1] == "\n":
                return None
            delim.append(text[j + 1])
            j += 2
        else:
            delim.append(ch)
            j += 1
    if not delim or not "".join(delim):
        return None
    return "".join(delim), strip_tabs, j



def _strip(text, keep_strings):
    """Blank comments, heredoc bodies and (unless
    keep_strings) quoted-string contents. With
    keep_strings, single-line string contents stay (exact
    line checks name them) but multi-line string
    continuation lines are still blanked: they are data,
    never code lines."""
    out = []
    i = 0
    n = len(text)
    mode = "normal"  # normal|single|double|ansi|backtick|comment
    # Stack of return modes for $(...) / `...` nested inside
    # double quotes, with paren depth for the substitution.
    subst_stack = []  # [return_mode, paren_depth]
    arith_depth = 0   # paren depth inside $(( ... )) / (( ... ))
    bracket_arith_depth = 0  # inside legacy $[ ... ]
    # audit33 M33-5-3: (( ... )) is an arithmetic command
    # only at command position; its << is a shift, never a
    # heredoc. Track command position by the last word /
    # operator seen in normal mode. (Unquoted `let x=1<<y`
    # is NOT arithmetic to the shell parser: << there is a
    # real heredoc redirection, so it stays a heredoc here;
    # quoted let expressions are string state already.)
    command_start = True
    current_word = ""
    heredoc_queue = []  # [(delimiter, strip_tabs)]
    heredoc_active = None
    at_line_start = True
    quote_multiline = False

    def emit(ch, blank=False):
        if ch == "\n":
            out.append("\n")
        elif blank:
            out.append(" ")
        else:
            out.append(ch)

    while i < n:
        ch = text[i]

        # Heredoc body: whole lines are data until the
        # terminator line.
        if heredoc_active is not None:
            line_end = text.find("\n", i)
            if line_end == -1:
                line_end = n
            line = text[i:line_end]
            delim, strip_tabs = heredoc_active
            candidate = line.lstrip("\t") if strip_tabs else line
            for c in line:
                emit(c, blank=True)
            i = line_end
            if candidate.strip() == delim and (
                candidate == delim or (strip_tabs and candidate == delim)
            ):
                heredoc_active = heredoc_queue.pop(0) if heredoc_queue else None
            if i < n and text[i] == "\n":
                emit("\n")
                i += 1
                at_line_start = True
            continue

        if mode == "comment":
            if ch == "\n":
                mode = "normal"
                emit("\n")
                i += 1
                at_line_start = True
                if heredoc_queue:
                    heredoc_active = heredoc_queue.pop(0)
            else:
                emit(ch, blank=True)
                i += 1
            continue

        if mode in ("single", "ansi"):
            blank = (not keep_strings) or quote_multiline
            if mode == "ansi" and ch == "\\" and i + 1 < n:
                emit(ch, blank=blank)
                emit(text[i + 1], blank=blank or text[i + 1] == "\n")
                if text[i + 1] == "\n":
                    quote_multiline = True
                    at_line_start = True
                i += 2
                continue
            if ch == "'":
                mode = "normal"
                emit(ch, blank=quote_multiline and not keep_strings)
                quote_multiline = False
                i += 1
                at_line_start = False
                continue
            if ch == "\n":
                quote_multiline = True
                emit("\n")
                i += 1
                at_line_start = True
                continue
            emit(ch, blank=blank)
            i += 1
            at_line_start = False
            continue

        if mode == "double":
            blank = (not keep_strings) or quote_multiline
            if ch == "\\" and i + 1 < n and text[i + 1] in '$`"\\\n':
                emit(ch, blank=blank)
                nxt = text[i + 1]
                emit(nxt, blank=blank)
                if nxt == "\n":
                    quote_multiline = True
                    at_line_start = True
                i += 2
                continue
            if ch == "$" and i + 1 < n and text[i + 1] == "(":
                # Command substitution inside double quotes:
                # its contents are code again until the
                # matching close paren.
                subst_stack.append(["double", 1])
                mode = "normal"
                emit("$", blank=blank)
                emit("(", blank=blank)
                i += 2
                at_line_start = False
                continue
            if ch == "`":
                subst_stack.append(["double", 0])
                mode = "backtick"
                emit(ch, blank=blank)
                i += 1
                at_line_start = False
                continue
            if ch == '"':
                mode = "normal"
                emit(ch, blank=quote_multiline and not keep_strings)
                quote_multiline = False
                i += 1
                at_line_start = False
                continue
            if ch == "\n":
                quote_multiline = True
                emit("\n")
                i += 1
                at_line_start = True
                continue
            emit(ch, blank=blank)
            i += 1
            at_line_start = False
            continue

        if mode == "backtick":
            if ch == "\\" and i + 1 < n:
                emit(ch)
                emit(text[i + 1])
                i += 2
                continue
            if ch == "`":
                mode = subst_stack.pop()[0] if subst_stack else "normal"
                emit(ch)
                i += 1
                continue
            if ch == "\n":
                emit("\n")
                i += 1
                at_line_start = True
                continue
            emit(ch)
            i += 1
            at_line_start = False
            continue

        # Normal mode.
        if ch == "\n":
            emit("\n")
            i += 1
            at_line_start = True
            command_start = True
            current_word = ""
            if heredoc_queue:
                heredoc_active = heredoc_queue.pop(0)
            continue
        if ch == "\\" and i + 1 < n:
            # Escaped char is literal; a backslash-newline is
            # a continuation, not a line boundary for
            # heredoc purposes (bash starts heredoc bodies
            # after the full logical line; treating the
            # continuation as a boundary only blanks the
            # next line earlier, which is fail-safe here
            # because real heredoc operators in these
            # scripts are not line-continued).
            emit(ch)
            emit(text[i + 1])
            if text[i + 1] == "\n":
                at_line_start = True
                if heredoc_queue:
                    heredoc_active = heredoc_queue.pop(0)
            i += 2
            continue
        if ch == "$" and i + 2 < n and text[i + 1] == "(" and text[i + 2] == "(":
            arith_depth = 2
            emit("$")
            emit("(")
            emit("(")
            i += 3
            at_line_start = False
            command_start = False
            current_word = ""
            continue
        if arith_depth > 0:
            # Inside $(( ... )) or a (( ... )) arithmetic
            # command: << is a shift. Paren depth, so a
            # nested ( ... ) does not end it early.
            if ch == "(":
                arith_depth += 1
            elif ch == ")":
                arith_depth -= 1
            emit(ch)
            i += 1
            at_line_start = False
            continue
        if ch == "$" and i + 1 < n and text[i + 1] == "[":
            bracket_arith_depth = 1
            emit("$")
            emit("[")
            i += 2
            at_line_start = False
            command_start = False
            current_word = ""
            continue
        if bracket_arith_depth > 0:
            if ch == "[":
                bracket_arith_depth += 1
            elif ch == "]":
                bracket_arith_depth -= 1
            emit(ch)
            i += 1
            at_line_start = False
            continue
        if ch == "(" and i + 1 < n and text[i + 1] == "(" \
                and command_start:
            # Arithmetic command (( ... )) / for (( ... )):
            # << inside is a shift, not a heredoc.
            arith_depth = 2
            emit("(")
            emit("(")
            i += 2
            at_line_start = False
            command_start = False
            current_word = ""
            continue
        if ch == "$" and i + 1 < n and text[i + 1] == "'":
            mode = "ansi"
            quote_multiline = False
            emit("$", blank=not keep_strings)
            emit("'", blank=not keep_strings)
            i += 2
            at_line_start = False
            continue
        if ch == "'":
            mode = "single"
            quote_multiline = False
            emit(ch, blank=not keep_strings)
            i += 1
            at_line_start = False
            continue
        if ch == '"':
            mode = "double"
            quote_multiline = False
            emit(ch, blank=not keep_strings)
            i += 1
            at_line_start = False
            continue
        if ch == "`":
            subst_stack.append(["normal", 0])
            mode = "backtick"
            emit(ch)
            i += 1
            at_line_start = False
            continue
        if ch == "(" and subst_stack and subst_stack[-1][0] == "double":
            subst_stack[-1][1] += 1
            emit(ch)
            i += 1
            at_line_start = False
            continue
        if ch == ")" and subst_stack and subst_stack[-1][0] == "double":
            subst_stack[-1][1] -= 1
            emit(ch)
            i += 1
            at_line_start = False
            if subst_stack[-1][1] == 0:
                mode = subst_stack.pop()[0]
            continue
        if ch == "<" and text.startswith("<<<", i):
            emit("<")
            emit("<")
            emit("<")
            i += 3
            at_line_start = False
            continue
        if ch == "<" and text.startswith("<<", i):
            parsed = _parse_heredoc(text, i)
            if parsed is None:
                # No delimiter word: bash syntax error.
                # Fail closed (blank the rest, preserving
                # lines) rather than letting following lines
                # impersonate code.
                for c in text[i:]:
                    emit(c, blank=True)
                i = n
                break
            delim, strip_tabs, end = parsed
            heredoc_queue.append((delim, strip_tabs))
            for c in text[i:end]:
                emit(c)
            i = end
            at_line_start = False
            command_start = False
            current_word = ""
            continue
        if ch == "#":
            prev = text[i - 1] if i > 0 else "\n"
            if at_line_start or prev in " \t;&|()<>":
                mode = "comment"
                emit(ch, blank=True)
                i += 1
                continue
        emit(ch)
        if ch not in " \t":
            at_line_start = False
        if ch.isalnum() or ch == "_":
            current_word += ch
        else:
            if current_word in ("for", "if", "while", "until",
                                "then", "else", "elif", "do",
                                "time", "coproc"):
                command_start = True
            elif current_word:
                command_start = False
            current_word = ""
            if ch in ";&|({)}":
                command_start = True
            elif ch == "!":
                command_start = True
            elif ch not in " \t":
                command_start = False
        i += 1

    return "".join(out)


def strip_comments_and_strings(text):
    """Blank comment, heredoc and quoted-string contents,
    preserving line structure, so none can impersonate code.
    Quote/heredoc state carries across lines."""
    return _strip(text, keep_strings=False)


def strip_comments_only(text):
    """Remove comments and heredoc bodies (quote-aware,
    cross-line) but keep single-line string contents, for
    structural checks that name exact lines. Multi-line
    string continuation lines are blanked: they are data."""
    return _strip(text, keep_strings=True)


def check_lexer():
    """audit33 M33-5-3/L33-1-1: pin the lexer shapes the
    auditors broke: arithmetic << is a shift (following
    code stays visible), and numeric/punctuated/quoted-
    concat heredoc delimiters blank exactly their body."""
    cases = [
        ("arith-command", "true=1\n((1<<true))\necho visible\n"),
        ("for-arith", "for ((i=0;i<1<<2;i++)); do echo $i; done\n"
                      "echo visible\n"),
        ("dollar-arith", "echo $((1<<3))\necho visible\n"),
        ("bracket-arith", "echo $[1<<3]\necho visible\n"),
        ("numeric-heredoc", "cat <<123\n--bogus)\n123\n"
                            "echo visible\n"),
        ("dash-heredoc", "cat <<EOF-1\n--bogus)\nEOF-1\n"
                         "echo visible\n"),
        ("dot-heredoc", "cat <<END.OF\n--bogus)\nEND.OF\n"
                        "echo visible\n"),
        ("quoted-concat", "cat <<'EOF'x\n--bogus)\nEOFx\n"
                          "echo visible\n"),
        ("mixed-quote", 'cat <<E"O"F\n--bogus)\nEOF\n'
                        "echo visible\n"),
        ("strip-tabs", "cat <<-123\n\t--bogus)\n\t123\n"
                       "echo visible\n"),
    ]
    for name, text in cases:
        out = strip_comments_and_strings(text)
        if "echo visible" not in out:
            fail(f"lexer[{name}]: code after the construct "
                 f"was blanked: {out!r}")
        if "--bogus" in out:
            fail(f"lexer[{name}]: heredoc body impersonates "
                 f"code: {out!r}")


def extract_function(text, name, label):
    """Extract one top-level `name() { ... }` definition by
    brace balance over comment/string/heredoc-stripped text.
    Exactly one definition must exist in any form."""
    stripped = strip_comments_and_strings(text)
    defs = re.findall(
        rf"(?m)^[ \t]*(?:function[ \t]+)?{re.escape(name)}"
        rf"(?:[ \t]*\(\))?[ \t]*(?:\{{|\()",
        stripped,
    )
    if len(defs) != 1:
        fail(f"{label}: expected exactly 1 definition of {name}, found {len(defs)}")
        return None
    start = re.search(rf"(?m)^{re.escape(name)}\(\) \{{", text)
    if not start:
        fail(f"{label}: {name} is not in canonical 'name() {{' form")
        return None
    lines = text.splitlines()
    stripped_lines = stripped.splitlines()
    start_line = text[: start.start()].count("\n")
    depth = 0
    for idx in range(start_line, len(lines)):
        depth += stripped_lines[idx].count("{")
        depth -= stripped_lines[idx].count("}")
        if idx > start_line and depth == 0:
            return "\n".join(lines[start_line : idx + 1]) + "\n"
    fail(f"{label}: {name} extract truncated (unbalanced braces)")
    return None


def pattern_flags(body):
    """Flag tokens appearing in case-pattern position only
    (comment/string/heredoc stripped, pattern lines start
    with '-')."""
    flags = set()
    for line in strip_comments_and_strings(body).splitlines():
        s = line.strip()
        if not s.startswith("-"):
            continue
        pattern = s.split(")", 1)[0]
        for alt in pattern.split("|"):
            alt = alt.strip()
            m = re.fullmatch(r"(--[A-Za-z0-9][A-Za-z0-9_-]*)(?:=\*)?", alt)
            if m:
                flags.add(m.group(1)[2:])
            elif alt in ("-h", "-y"):
                flags.add(alt)
    return flags


def code_flag_tokens(body):
    """Every --flag token in code position (strings,
    comments and heredoc bodies stripped). Catches flag
    handling outside case patterns, e.g. an
    `if [[ $1 == --bogus-new ]]` head check."""
    stripped = strip_comments_and_strings(body)
    return set(re.findall(r"--[A-Za-z][A-Za-z0-9_-]*", stripped))


STUBS = """
usage() { echo USAGE; }
acquire_install_lock() { echo LOCK; }
load_common_or_bootstrap() { echo LOAD; }
parse_args() {
  echo PARSE
  local _a
  for _a in "$@"; do
    if [[ "$_a" == "--uninstall" ]]; then UNINSTALL=1; fi
  done
}
validate_args() { echo VALIDATE; }
delegate_to_openrc_if_needed() { return 1; }
uninstall() { echo UNINSTALL; }
require_linux() { :; }
release_layout_present() { return 0; }
bootstrap_release() { echo BOOTSTRAP; }
install_from_bundle() { echo INSTALL; }
legacy_env_value() { printf '%s' ""; }
OLD_NAME="noders"
OLD_ENV_PREFIX="NODERS"
UNINSTALL=0
REMOVE_ALL=0
VERSION="latest"
PREFIX="/tmp/rsnode-guard"
CONFIG_DIR="/tmp/rsnode-guard/config"
STATE_DIR="/tmp/rsnode-guard/state"
LOG_DIR="/tmp/rsnode-guard/log"
RUN_DIR="/tmp/rsnode-guard/run"
OPENRC_DIR="/tmp/rsnode-guard/init.d"
PANEL_API=""
PANEL_KEY=""
PANEL_MACHINE_ID=""
PANEL_NODE_ID=""
PANEL_NODE_TYPE=""
PANEL_TYPE="xboard"
HEALTH_PORT=""
HEALTH_PORT_SET=0
SKIP_PANEL_CHECK=0
ALLOW_INSECURE_PANEL=0
PURGE=0
ASSUME_YES=0
NO_SERVICE=0
NO_RESTART=0
declare -a XBOARD_SPECS=() TARGET_MACHINE_IDS=() TARGET_NODE_IDS=() TARGET_INSTANCE_IDS=()
"""

DUMP = """
dump_vars() {
  printf 'VERSION=%s\\n' "$VERSION"
  printf 'PREFIX=%s\\n' "$PREFIX"
  printf 'CONFIG_DIR=%s\\n' "$CONFIG_DIR"
  printf 'STATE_DIR=%s\\n' "$STATE_DIR"
  printf 'LOG_DIR=%s\\n' "$LOG_DIR"
  printf 'RUN_DIR=%s\\n' "$RUN_DIR"
  printf 'OPENRC_DIR=%s\\n' "$OPENRC_DIR"
  printf 'PANEL_API=%s\\n' "$PANEL_API"
  printf 'PANEL_KEY=%s\\n' "$PANEL_KEY"
  printf 'PANEL_MACHINE_ID=%s\\n' "$PANEL_MACHINE_ID"
  printf 'PANEL_NODE_ID=%s\\n' "$PANEL_NODE_ID"
  printf 'PANEL_NODE_TYPE=%s\\n' "$PANEL_NODE_TYPE"
  printf 'PANEL_TYPE=%s\\n' "$PANEL_TYPE"
  printf 'HEALTH_PORT=%s\\n' "$HEALTH_PORT"
  printf 'HEALTH_PORT_SET=%s\\n' "$HEALTH_PORT_SET"
  printf 'SKIP_PANEL_CHECK=%s\\n' "$SKIP_PANEL_CHECK"
  printf 'ALLOW_INSECURE_PANEL=%s\\n' "$ALLOW_INSECURE_PANEL"
  printf 'UNINSTALL=%s\\n' "$UNINSTALL"
  printf 'REMOVE_ALL=%s\\n' "$REMOVE_ALL"
  printf 'PURGE=%s\\n' "$PURGE"
  printf 'ASSUME_YES=%s\\n' "$ASSUME_YES"
  printf 'NO_SERVICE=%s\\n' "$NO_SERVICE"
  printf 'NO_RESTART=%s\\n' "$NO_RESTART"
  local _s
  for _s in "${XBOARD_SPECS[@]}"; do printf 'SPEC=%s\\n' "$_s"; done
  printf 'TARGET_MACHINE_IDS=%s\\n' "$(IFS=,; echo "${TARGET_MACHINE_IDS[*]}")"
  printf 'TARGET_NODE_IDS=%s\\n' "$(IFS=,; echo "${TARGET_NODE_IDS[*]}")"
  printf 'TARGET_INSTANCE_IDS=%s\\n' "$(IFS=,; echo "${TARGET_INSTANCE_IDS[*]}")"
}
"""


def run_probe(script, args, extra_env=None):
    env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin")}
    if extra_env:
        env.update(extra_env)
    proc = subprocess.run(
        ["bash", "-c", script, "guard-probe", *args],
        capture_output=True,
        text=True,
        env=env,
        timeout=20,
    )
    return proc.returncode, proc.stdout, proc.stderr


class ProbeJobs:
    """Parallel behavioural probes for one function."""

    def __init__(self, label, script):
        self.label = label
        self.script = script
        self.jobs = []

    def expect(self, args, predicate, message):
        def check(rc, out, err, predicate=predicate, message=message):
            if not predicate(rc, out, err):
                return (f"{self.label}: {message} "
                        f"(args={args!r} rc={rc}, out={out.strip()!r}, "
                        f"err={err.strip()!r})")
            return None
        self.jobs.append((args, check))

    def run(self):
        def run_one(job):
            args, check = job
            rc, out, err = run_probe(self.script, args)
            return check(rc, out, err)

        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
            for failure in pool.map(run_one, self.jobs):
                if failure:
                    fail(failure)


def context_args(flag, form):
    """Valid-context argv with the flag in separate or
    =value form."""
    value = VALID_VALUES[flag]
    if form == "separate":
        spelling = [f"--{flag}", value]
    else:
        spelling = [f"--{flag}={value}"]
    args = []
    for item in VALID_CONTEXTS[flag]:
        if item == "{flag}":
            args.extend(spelling)
        else:
            args.append(item)
    return args


def probe_classification(label, script, prescan_layer):
    """Classification + semantics probes for one whitelist
    function. `script` defines the function and calls it
    with "$@". prescan_layer=True for main/bootstrap_args_only
    (combination rules apply, success marker differs),
    False for parse_args (variable dump is appended)."""
    jobs = ProbeJobs(label, script)

    for flag in VALUE_FLAGS:
        jobs.expect([f"--{flag}"],
                    lambda rc, out, err: rc != 0 and "requires" in err
                    and "Unknown" not in err,
                    f"--{flag} without value not refused as value flag")
        jobs.expect([f"--{flag}="],
                    lambda rc, out, err: rc != 0 and "Unknown" not in err
                    and ("requires" in err or "non-empty" in err),
                    f"--{flag}= not refused as empty value")
        for form in ("separate", "equals"):
            args = context_args(flag, form)
            if prescan_layer:
                jobs.expect(args,
                            lambda rc, out, err: rc == 0,
                            f"--{flag} valid ({form}) refused in valid context")
            else:
                jobs.expect(args,
                            lambda rc, out, err: rc == 0,
                            f"--{flag} valid ({form}) refused")
        if flag not in REPEATABLE_VALUE_FLAGS:
            jobs.expect([f"--{flag}", VALID_VALUES[flag],
                         f"--{flag}", VALID_VALUES[flag]],
                        lambda rc, out, err: rc != 0 and "more than once" in err,
                        f"duplicate --{flag} not refused")
    # Repeatable selectors accept a second occurrence.
    jobs.expect(["--uninstall", "--machine-id", "1", "--machine-id", "2",
                 "--yes"],
                lambda rc, out, err: rc == 0,
                "repeated --machine-id refused")
    jobs.expect(["--uninstall", "--node-id", "1", "--node-id", "2",
                 "--yes"],
                lambda rc, out, err: rc == 0,
                "repeated --node-id refused")
    jobs.expect(["--uninstall", "--instance-id", "a1",
                 "--instance-id", "b2", "--yes"],
                lambda rc, out, err: rc == 0,
                "repeated --instance-id refused")

    for flag in BOOL_FLAGS:
        jobs.expect([f"--{flag}=x"],
                    lambda rc, out, err: rc != 0 and "takes no value" in err,
                    f"--{flag}=x not refused as bool flag")
        jobs.expect([f"--{flag}", f"--{flag}"],
                    lambda rc, out, err: rc != 0 and "more than once" in err,
                    f"duplicate --{flag} not refused")
    jobs.expect(["-y", "-y"],
                lambda rc, out, err: rc != 0 and "more than once" in err,
                "duplicate -y not refused")
    jobs.expect(["-y", "--yes"],
                lambda rc, out, err: rc != 0 and "more than once" in err,
                "-y/--yes cross-duplicate not refused")
    jobs.expect(["--yes", "-y"],
                lambda rc, out, err: rc != 0 and "more than once" in err,
                "--yes/-y cross-duplicate not refused")

    for flag in TRIPLE_FLAGS:
        jobs.expect([f"--{flag}", "https://panel.example.com", "guard-token"],
                    lambda rc, out, err: rc != 0
                    and "requires <url> <key> <id>" in err,
                    f"--{flag} with 2 values not refused as triple")
        jobs.expect([f"--{flag}", "https://panel.example.com",
                     "guard-token", "1"],
                    lambda rc, out, err: rc == 0 and "Unknown" not in err,
                    f"--{flag} <url> <key> <id> refused")
        jobs.expect([f"--{flag}=x"],
                    lambda rc, out, err: rc != 0,
                    f"--{flag}=x accepted; triple must take separate values")
        # Triplet key may start with --; a help token in the
        # key position is a missing key.
        jobs.expect([f"--{flag}", "https://panel.example.com", "--abc", "1"],
                    lambda rc, out, err: rc == 0,
                    f"--{flag} with --abc key refused")
        jobs.expect([f"--{flag}", "https://panel.example.com", "--help", "1"],
                    lambda rc, out, err: rc != 0
                    and "requires <url> <key> <id>" in err,
                    f"--{flag} with --help key not refused as missing key")

    for help_arg in ("--help", "-h"):
        jobs.expect([help_arg],
                    lambda rc, out, err: rc == 0 and "USAGE" in out,
                    f"{help_arg} does not show usage")
    # Help must not mask an unknown/invalid argument, in
    # either order, and duplicate help is a duplicate flag.
    jobs.expect(["--bogus-new", "--help"],
                lambda rc, out, err: rc != 0 and "Unknown" in err,
                "--bogus-new --help not refused")
    jobs.expect(["--help", "--bogus-new"],
                lambda rc, out, err: rc != 0 and "Unknown" in err,
                "--help --bogus-new not refused")
    jobs.expect(["--bogus-new"],
                lambda rc, out, err: rc != 0 and "Unknown" in err,
                "unanchored --bogus-new accepted")
    jobs.expect(["--bogus-new=x"],
                lambda rc, out, err: rc != 0 and "Unknown" in err,
                "unanchored --bogus-new=x accepted")
    jobs.expect(["--help", "--help"],
                lambda rc, out, err: rc != 0 and "more than once" in err,
                "duplicate --help not refused")
    jobs.expect(["-h", "--help"],
                lambda rc, out, err: rc != 0 and "more than once" in err,
                "-h/--help cross-duplicate not refused")

    # Binding key spellings: --abc legitimate, separate
    # --help is a missing key, =--help explicit.
    jobs.expect(["--api", "https://panel.example.com", "--key", "--abc",
                 "--machine-id", "1"],
                lambda rc, out, err: rc == 0,
                "--key --abc refused")
    jobs.expect(["--api", "https://panel.example.com", "--key", "--help",
                 "--machine-id", "1"],
                lambda rc, out, err: rc != 0 and "requires a value" in err,
                "--key --help not refused as missing key")
    jobs.expect(["--api", "https://panel.example.com", "--key=--help",
                 "--machine-id", "1"],
                lambda rc, out, err: rc == 0,
                "--key=--help refused")

    # audit33 L33-5-3: --node-type --help is a missing
    # value in both spellings, not a protocol named --help.
    jobs.expect(["--api", "https://panel.example.com", "--key",
                 "guard-token", "--node-id", "1",
                 "--node-type", "--help"],
                lambda rc, out, err: rc != 0
                and "--node-type requires a value" in err,
                "--node-type --help not refused as missing value")
    jobs.expect(["--api", "https://panel.example.com", "--key",
                 "guard-token", "--node-id", "1",
                 "--node-type=--help"],
                lambda rc, out, err: rc != 0
                and "--node-type requires a value" in err,
                "--node-type=--help not refused as missing value")

    if prescan_layer:
        # audit33 M33-5-2/L33-1-4: first id is the binding
        # component; further ids (even the same again) are
        # independent glob selectors. Duplicate-instance
        # detection follows the first id.
        jobs.expect(["--uninstall", "--api",
                     "https://panel.example.com", "--key",
                     "guard-token", "--machine-id", "1",
                     "--machine-id", "1", "--yes"],
                    lambda rc, out, err: rc == 0,
                    "repeated binding id union spelling refused")
        jobs.expect(["--uninstall", "--api",
                     "https://panel.example.com", "--key",
                     "guard-token", "--machine-id", "1",
                     "--machine-id", "2",
                     "--machine", "https://panel.example.com",
                     "guard-token", "1", "--yes"],
                    lambda rc, out, err: rc != 0
                    and "more than once" in err,
                    "triplet duplicating first binding id accepted")
        jobs.expect(["--uninstall", "--api",
                     "https://panel.example.com", "--key",
                     "guard-token", "--machine-id", "2",
                     "--machine-id", "1",
                     "--machine", "https://panel.example.com",
                     "guard-token", "1", "--yes"],
                    lambda rc, out, err: rc == 0,
                    "triplet matching glob id refused as duplicate")
        # Semantics the classification shape cannot see:
        # all/purge assignment polarity (message must name
        # the flag actually given), api/key order, version
        # latest under uninstall, relevance refusals,
        # node-type partial application, target id length.
        jobs.expect(["--uninstall", "--all", "--machine-id", "1"],
                    lambda rc, out, err: rc != 0 and "--all removes" in err,
                    "--all+selector refusal does not name --all")
        jobs.expect(["--uninstall", "--purge", "--machine-id", "1"],
                    lambda rc, out, err: rc != 0 and "--purge removes" in err,
                    "--purge+selector refusal does not name --purge")
        jobs.expect(["--uninstall", "--all", "--yes"],
                    lambda rc, out, err: rc == 0,
                    "--uninstall --all --yes refused")
        jobs.expect(["--uninstall", "--purge", "--yes"],
                    lambda rc, out, err: rc == 0,
                    "--uninstall --purge --yes refused")
        jobs.expect(["--api", "guard-token", "--key",
                     "https://panel.example.com", "--machine-id", "1"],
                    lambda rc, out, err: rc != 0,
                    "swapped --api/--key values accepted")
        jobs.expect(["--uninstall", "--version", "latest", "--all", "--yes"],
                    lambda rc, out, err: rc == 0,
                    "--uninstall --version latest refused")
        jobs.expect(["--uninstall", "--version=latest", "--all", "--yes"],
                    lambda rc, out, err: rc == 0,
                    "--uninstall --version=latest refused")
        jobs.expect(["--uninstall", "--version", "v1.2.3", "--all", "--yes"],
                    lambda rc, out, err: rc != 0
                    and "--version is not valid" in err,
                    "--uninstall --version v1.2.3 accepted")
        for args, needle in (
            (["--health-port", "65530"], "--health-port is only valid"),
            (["--skip-panel-check"], "--skip-panel-check is only valid"),
            (["--allow-insecure-panel"],
             "--allow-insecure-panel is only valid"),
            (["--uninstall", "--all", "--allow-insecure-panel"],
             "--allow-insecure-panel is only valid"),
            (["--uninstall", "--machine-id", "1",
              "--allow-insecure-panel"],
             "--allow-insecure-panel is only valid"),
            (["--api", "https://panel.example.com", "--key", "guard-token",
              "--node-id", "1", "--node-type", "vless",
              "--machine", "https://other.example.com", "tok", "2"],
             "--node-type is only valid"),
            (["--uninstall", "--machine-id", "1234567890123456789"],
             "positive decimal integer"),
        ):
            jobs.expect(args,
                        lambda rc, out, err, needle=needle:
                        rc != 0 and needle in err,
                        f"relevance/value refusal missing ({needle})")
    else:
        # parse_args variable landing spots: assignment swaps
        # (all/purge, api/key, triplet field order) must show.
        def dump_has(*lines):
            return lambda rc, out, err: rc == 0 and all(
                line in out.splitlines() for line in lines)

        jobs.expect(["--all"], dump_has("REMOVE_ALL=1", "PURGE=0"),
                    "--all does not land in REMOVE_ALL only")
        jobs.expect(["--purge"], dump_has("PURGE=1", "REMOVE_ALL=0"),
                    "--purge does not land in PURGE only")
        jobs.expect(["--uninstall"], dump_has("UNINSTALL=1"),
                    "--uninstall does not land in UNINSTALL")
        jobs.expect(["-y"], dump_has("ASSUME_YES=1"),
                    "-y does not land in ASSUME_YES")
        jobs.expect(["--skip-panel-check"], dump_has("SKIP_PANEL_CHECK=1"),
                    "--skip-panel-check landing spot wrong")
        jobs.expect(["--allow-insecure-panel"],
                    dump_has("ALLOW_INSECURE_PANEL=1"),
                    "--allow-insecure-panel landing spot wrong")
        jobs.expect(["--no-service"], dump_has("NO_SERVICE=1"),
                    "--no-service landing spot wrong")
        jobs.expect(["--no-restart"], dump_has("NO_RESTART=1"),
                    "--no-restart landing spot wrong")
        jobs.expect(["--api", "https://panel.example.com", "--key",
                     "guard-token", "--machine-id", "7"],
                    dump_has("PANEL_API=https://panel.example.com",
                             "PANEL_KEY=guard-token",
                             "PANEL_MACHINE_ID=7",
                             "TARGET_MACHINE_IDS=7"),
                    "--api/--key/--machine-id landing spots wrong")
        jobs.expect(["--machine", "https://panel.example.com",
                     "guard-token", "7"],
                    dump_has("SPEC=https://panel.example.com|guard-token|7||machine|"),
                    "--machine triplet field order wrong")
        jobs.expect(["--node", "https://panel.example.com",
                     "guard-token", "7"],
                    dump_has("SPEC=https://panel.example.com|guard-token|7|xboard|node|"),
                    "--node triplet field order wrong")
        jobs.expect(["--health-port=65530"],
                    dump_has("HEALTH_PORT=65530", "HEALTH_PORT_SET=1"),
                    "--health-port= landing spot wrong")
        jobs.expect(["--version=v1.2.3"], dump_has("VERSION=v1.2.3"),
                    "--version= landing spot wrong")
        jobs.expect(["--machine-id", "1", "--machine-id", "2"],
                    dump_has("TARGET_MACHINE_IDS=1,2",
                             "PANEL_MACHINE_ID=1"),
                    "repeated --machine-id: first id is not "
                    "the binding id")
        jobs.expect(["--machine-id", "2", "--machine-id", "1"],
                    dump_has("TARGET_MACHINE_IDS=2,1",
                             "PANEL_MACHINE_ID=2"),
                    "repeated --machine-id reversed: first id "
                    "is not the binding id")
        jobs.expect(["--node-id", "3", "--node-id", "4"],
                    dump_has("TARGET_NODE_IDS=3,4",
                             "PANEL_NODE_ID=3"),
                    "repeated --node-id: first id is not "
                    "the binding id")
        # audit33 L33-1-3: help must not mask combination
        # errors (real validate_args runs before usage).
        for args, needle in (
            (["--help", "--all"], "--all is only valid"),
            (["--help", "--panel-type", "bogus"],
             "--panel-type must be xboard"),
            (["--help", "--health-port", "99999"],
             "--health-port must be"),
            (["--help", "--health-port", "65530"],
             "--health-port is only valid"),
        ):
            jobs.expect(args,
                        lambda rc, out, err, needle=needle:
                        rc != 0 and needle in err,
                        f"help masked combination error ({needle})")

    jobs.run()


def check_prescan(root):
    install = (root / "scripts/install.sh").read_text()
    openrc = (root / "scripts/install-openrc.sh").read_text()
    common = (root / "scripts/lib/install-common.sh").read_text()
    anchor = set(VALUE_FLAGS + TRIPLE_FLAGS + BOOL_FLAGS + HELP_FLAGS
                 + ["-h", "-y"])

    bodies = {}
    for label, text in (("install.sh", install),
                        ("install-openrc.sh", openrc)):
        for fn in ("bootstrap_args_only", "main", "prescan_validate_args",
                   "prescan_validate_panel_api", "prescan_normalized_api",
                   "usage"):
            bodies[f"{label}:{fn}"] = extract_function(text, fn, label)
    for fn in ("parse_args", "validate_version_value",
               "validate_absolute_dir_vars", "normalize_openrc_dir",
               "validate_args", "validate_panel_api_value",
               "validate_binding_value"):
        bodies[f"install-common.sh:{fn}"] = extract_function(
            common, fn, "install-common.sh")
    upgrade = (root / "scripts/upgrade.sh").read_text()
    for fn in ("parse_args", "usage"):
        bodies[f"upgrade.sh:{fn}"] = extract_function(
            upgrade, fn, "upgrade.sh")
    if any(body is None for body in bodies.values()):
        return bodies

    for fn in ("bootstrap_args_only", "prescan_validate_args",
               "prescan_validate_panel_api", "prescan_normalized_api"):
        if bodies[f"install.sh:{fn}"] != bodies[f"install-openrc.sh:{fn}"]:
            fail(f"prescan helper {fn} drifted between "
                 "install.sh and install-openrc.sh")

    # Usage option lines must equal the anchor exactly.
    # audit33 L33-1-2: probe the PRINTED usage, not the
    # function text -- a deleted option line hidden behind
    # an Examples mention or a dead heredoc/string inside
    # usage() must go red, and usage cannot advertise an
    # unanchored flag.
    usage_anchor = set(VALUE_FLAGS + TRIPLE_FLAGS + BOOL_FLAGS + HELP_FLAGS)
    for label in ("install.sh", "install-openrc.sh"):
        rc, out, err = run_probe(
            bodies[f"{label}:usage"] + "\nusage\n", [])
        if rc != 0:
            fail(f"{label}: usage() failed rc={rc} err={err.strip()!r}")
            continue
        found = set()
        for line in out.splitlines():
            m = re.match(r"^  (?:-h, )?--([A-Za-z0-9][A-Za-z0-9_-]*)\b", line)
            if m:
                found.add(m.group(1))
        if found != usage_anchor:
            fail(f"{label}: printed usage option set drift: "
                 f"missing={sorted(usage_anchor - found)} "
                 f"extra={sorted(found - usage_anchor)}")

    for label, fn in (
        ("install.sh", "bootstrap_args_only"),
        ("install.sh", "main"),
        ("install-openrc.sh", "bootstrap_args_only"),
        ("install-openrc.sh", "main"),
    ):
        found = pattern_flags(bodies[f"{label}:{fn}"])
        if found != anchor:
            fail(f"{label}:{fn} flag set drift: "
                 f"missing={sorted(anchor - found)} "
                 f"extra={sorted(found - anchor)}")
    found = pattern_flags(bodies["install-common.sh:parse_args"])
    if found != anchor:
        fail("install-common.sh:parse_args flag set drift: "
             f"missing={sorted(anchor - found)} "
             f"extra={sorted(found - anchor)}")

    # No unanchored --flag token anywhere in code position
    # in the prescan functions (non-case flag handling).
    allowed_tokens = {f"--{f}" for f in
                      VALUE_FLAGS + TRIPLE_FLAGS + BOOL_FLAGS + HELP_FLAGS}
    for key in ("install.sh:bootstrap_args_only", "install.sh:main",
                "install.sh:prescan_validate_args",
                "install-openrc.sh:bootstrap_args_only",
                "install-openrc.sh:main",
                "install-openrc.sh:prescan_validate_args",
                "install-common.sh:parse_args"):
        extra = code_flag_tokens(bodies[key]) - allowed_tokens
        if extra:
            fail(f"{key}: unanchored flag tokens in code: {sorted(extra)}")

    for label in ("install.sh", "install-openrc.sh"):
        helpers = (
            bodies[f"{label}:prescan_validate_panel_api"]
            + bodies[f"{label}:prescan_normalized_api"]
            + bodies[f"{label}:prescan_validate_args"]
        )
        script = (STUBS + helpers + bodies[f"{label}:bootstrap_args_only"]
                  + '\nbootstrap_args_only "$@"\n')
        probe_classification(f"{label}:bootstrap_args_only", script, True)
        script = STUBS + helpers + bodies[f"{label}:main"] + '\nmain "$@"\n'
        probe_classification(f"{label}:main", script, True)
    # Direct prescan_validate_args probes: the helper is
    # identical in both installers, but main/bootstrap loops
    # in front of it could mask a weakening inside it
    # (help returning early, -y normalization dropped), so
    # pin the helper's own semantics too.
    helpers = (
        bodies["install.sh:prescan_validate_panel_api"]
        + bodies["install.sh:prescan_normalized_api"]
        + bodies["install.sh:prescan_validate_args"]
    )
    direct = ProbeJobs(
        "install.sh:prescan_validate_args",
        STUBS + helpers + '\nprescan_validate_args "$@"\n')
    direct.expect(["--help"],
                  lambda rc, out, err: rc == 0,
                  "--help refused")
    direct.expect(["--bogus-new", "--help"],
                  lambda rc, out, err: rc != 0 and "Unknown" in err,
                  "--bogus-new --help not refused")
    direct.expect(["--help", "--bogus-new"],
                  lambda rc, out, err: rc != 0 and "Unknown" in err,
                  "--help --bogus-new not refused")
    direct.expect(["-y", "--yes", "--uninstall", "--all"],
                  lambda rc, out, err: rc != 0 and "more than once" in err,
                  "-y/--yes cross-duplicate not refused")
    direct.expect(["--uninstall", "--all", "--machine-id", "1"],
                  lambda rc, out, err: rc != 0 and "--all removes" in err,
                  "--all+selector refusal does not name --all")
    direct.expect(["--health-port", "65530"],
                  lambda rc, out, err: rc != 0
                  and "--health-port is only valid" in err,
                  "install-only --health-port not refused")
    direct.expect(["--uninstall", "--version", "latest", "--all"],
                  lambda rc, out, err: rc == 0,
                  "--uninstall --version latest refused")
    direct.expect(["--api", "https://panel.example.com", "--key",
                   "--help", "--machine-id", "1"],
                  lambda rc, out, err: rc != 0
                  and "requires a value" in err,
                  "--key --help not refused as missing key")
    direct.run()

    script = (
        STUBS
        + bodies["install-common.sh:normalize_openrc_dir"]
        + bodies["install-common.sh:validate_absolute_dir_vars"]
        + bodies["install-common.sh:validate_version_value"]
        # Real validate_args (overrides the stub): parse_args
        # runs it before showing help, so help/combination
        # masking is probed against the authority, not a stub.
        + 'binding_instance_id() { echo "$4-$2-hash"; }\n'
        + bodies["install-common.sh:validate_binding_value"]
        + bodies["install-common.sh:validate_panel_api_value"]
        + bodies["install-common.sh:validate_args"]
        + bodies["install-common.sh:parse_args"]
        + DUMP
        + '\nparse_args "$@"\ndump_vars\n'
    )
    probe_classification("install-common.sh:parse_args", script, False)
    check_upgrade(bodies)
    return bodies


UPGRADE_VALUE_FLAGS = ["version", "prefix", "config-dir",
                       "state-dir", "log-dir", "run-dir",
                       "openrc-dir"]
UPGRADE_ANCHOR = set(UPGRADE_VALUE_FLAGS + ["no-restart", "help",
                                           "-h"])


def check_upgrade(bodies):
    """audit33 L33-1-3/L33-5-1: upgrade.sh parse_args/usage
    are anchored and probed like the installers: flag set,
    printed usage, help masking, duplicates, landing
    spots, and the relative-environment-directory order."""
    parse_body = bodies["upgrade.sh:parse_args"]
    usage_body = bodies["upgrade.sh:usage"]
    found = pattern_flags(parse_body)
    if found != UPGRADE_ANCHOR:
        fail("upgrade.sh:parse_args flag set drift: "
             f"missing={sorted(UPGRADE_ANCHOR - found)} "
             f"extra={sorted(found - UPGRADE_ANCHOR)}")
    allowed = {f"--{f}" for f in UPGRADE_VALUE_FLAGS
               + ["no-restart", "help"]}
    extra = code_flag_tokens(parse_body) - allowed
    if extra:
        fail("upgrade.sh:parse_args unanchored flag tokens "
             f"in code: {sorted(extra)}")
    rc, out, err = run_probe(usage_body + "\nusage\n", [])
    printed = set()
    for line in out.splitlines():
        m = re.match(r"^  (?:-h, )?--([A-Za-z0-9][A-Za-z0-9_-]*)\b",
                     line)
        if m:
            printed.add(m.group(1))
    want_printed = set(UPGRADE_VALUE_FLAGS + ["no-restart", "help"])
    if rc != 0 or printed != want_printed:
        fail("upgrade.sh: printed usage option set drift: "
             f"missing={sorted(want_printed - printed)} "
             f"extra={sorted(printed - want_printed)}")
    prelude = """
VERSION="latest"
PREFIX="/tmp/rsnode-guard"
CONFIG_DIR="/tmp/rsnode-guard/config"
STATE_DIR="/tmp/rsnode-guard/state"
LOG_DIR="/tmp/rsnode-guard/log"
RUN_DIR="/tmp/rsnode-guard/run"
OPENRC_DIR="/tmp/rsnode-guard/init.d"
NO_RESTART=0
"""
    dump = """
printf 'VERSION=%s\\n' "$VERSION"
printf 'PREFIX=%s\\n' "$PREFIX"
printf 'OPENRC_DIR=%s\\n' "$OPENRC_DIR"
printf 'NO_RESTART=%s\\n' "$NO_RESTART"
"""
    script = prelude + usage_body + parse_body \
        + '\nparse_args "$@"\n' + dump
    jobs = ProbeJobs("upgrade.sh:parse_args", script)
    jobs.expect(["--help"],
                lambda rc, out, err: rc == 0
                and "Usage: upgrade.sh" in out,
                "--help does not show usage")
    jobs.expect(["-h"],
                lambda rc, out, err: rc == 0
                and "Usage: upgrade.sh" in out,
                "-h does not show usage")
    for args, needle in (
        (["--help", "--bogus-new"], "Unknown"),
        (["--bogus-new", "--help"], "Unknown"),
        (["--help", "--help"], "more than once"),
        (["-h", "--help"], "more than once"),
        (["--help", "--version"], "requires a value"),
        (["--help", "--version", "../x"], "Invalid version"),
        (["--version", "../x", "--help"], "Invalid version"),
        (["--help", "--no-restart=x"], "takes no value"),
        (["--help", "--prefix", "relative"],
         "absolute path"),
        (["--no-restart", "--no-restart"], "duplicate"),
        (["--version", "v1", "--version", "v2"], "duplicate"),
        (["--bogus-new"], "Unknown"),
    ):
        jobs.expect(args,
                    lambda rc, out, err, needle=needle:
                    rc != 0 and needle in err,
                    f"help/invalid masking ({needle})")
    jobs.expect(["--no-restart"],
                lambda rc, out, err: rc == 0
                and "NO_RESTART=1" in out.splitlines(),
                "--no-restart landing spot wrong")
    jobs.expect(["--version=v1.2.3", "--prefix=/tmp/rsnode-guard/x"],
                lambda rc, out, err: rc == 0
                and "VERSION=v1.2.3" in out.splitlines()
                and "PREFIX=/tmp/rsnode-guard/x" in out.splitlines(),
                "=value landing spots wrong")
    jobs.expect(["--openrc-dir", "/tmp/rsnode-guard/init.d///"],
                lambda rc, out, err: rc == 0
                and "OPENRC_DIR=/tmp/rsnode-guard/init.d"
                in out.splitlines(),
                "--openrc-dir normalization wrong")
    jobs.run()
    # Relative environment directory: --help still shows
    # usage (installer order); without help it refuses,
    # and an explicit flag overrides the bad environment.
    rel_prelude = prelude.replace(
        'PREFIX="/tmp/rsnode-guard"', 'PREFIX="relative"')
    rel_script = rel_prelude + usage_body + parse_body \
        + '\nparse_args "$@"\n' + dump
    rc, out, err = run_probe(rel_script, ["--help"])
    if rc != 0 or "Usage: upgrade.sh" not in out:
        fail("upgrade.sh: PREFIX=relative --help did not "
             f"show usage (rc={rc} err={err.strip()!r})")
    rc, out, err = run_probe(rel_script, [])
    if rc == 0 or "absolute" not in err:
        fail("upgrade.sh: PREFIX=relative without help "
             f"accepted (rc={rc})")
    rc, out, err = run_probe(
        rel_script, ["--prefix", "/tmp/rsnode-guard/x"])
    if rc != 0 or "PREFIX=/tmp/rsnode-guard/x" not in out:
        fail("upgrade.sh: --prefix did not override relative "
             f"PREFIX env (rc={rc} err={err.strip()!r})")


# ------------------------------------------------------------------
# Bootstrap: structural anchor + behavioural probe.
# ------------------------------------------------------------------

BOOTSTRAP_STUBS = """
need_cmd() { echo "need:$1" >> "$PROBE_LOG"; }
resolve_release_tag() { echo "resolve" >> "$PROBE_LOG"; printf '%s\\n' "v1.2.3"; }
detect_asset_suffix() { echo "detect" >> "$PROBE_LOG"; printf '%s\\n' "linux-amd64"; }
make_disk_tmp_root() { echo "tmp" >> "$PROBE_LOG"; printf '%s\\n' "$PROBE_TMP"; }
curl() {
  echo "curl:$*" >> "$PROBE_LOG"
  local _out="" _url="" _want_code=0 _prev=""
  local _a
  for _a in "$@"; do
    if [[ "$_prev" == "-o" ]]; then _out="$_a"; fi
    case "$_a" in *'%{http_code}'*) _want_code=1 ;; esac
    _prev="$_a"
    _url="$_a"
  done
  case "$_url" in
    *.tar.gz.sha256)
      if [[ "$PROBE_CURL_MODE" == "no-checksum" ]]; then
        return 22
      fi
      local _archive="${_out%.sha256}"
      local _hash
      _hash="$(sha256sum "$_archive" | awk '{print $1}')"
      local _name
      _name="$(basename "$_archive")"
      if [[ "$PROBE_CURL_MODE" == "wrong-name" ]]; then
        _name="rsnode-v0.0.1-linux-amd64.tar.gz"
      fi
      if [[ "$PROBE_CURL_MODE" == "legacy-wrong-name" ]]; then
        _name="rsnode-v1.2.3-linux-amd64.tar.gz"
      fi
      if [[ "$PROBE_CURL_MODE" == "bad-sha" ]]; then
        _hash="0000000000000000000000000000000000000000000000000000000000000000"
      fi
      printf '%s  %s\\n' "$_hash" "$_name" > "$_out"
      ;;
    *.tar.gz)
      # audit33 M33-1-2: legacy-name 404 fallback and
      # non-404 download failure scenarios.
      if [[ "$PROBE_CURL_MODE" == "download-500" ]]; then
        if [[ "$_want_code" -eq 1 ]]; then printf '500'; fi
        return 0
      fi
      if [[ "$PROBE_CURL_MODE" == "legacy-404" \
          || "$PROBE_CURL_MODE" == "legacy-wrong-name" ]]; then
        case "$_url" in
          */rsnode-*)
            if [[ "$_want_code" -eq 1 ]]; then printf '404'; fi
            return 0
            ;;
        esac
      fi
      printf 'bundle-bytes' > "$_out"
      if [[ "$_want_code" -eq 1 ]]; then printf '200'; fi
      ;;
    *)
      echo "curl:unexpected-url:$_url" >> "$PROBE_LOG"
      return 22
      ;;
  esac
}
verify_release_signature() {
  echo "verify:$1|$2" >> "$PROBE_LOG"
  if [[ "$PROBE_VERIFY_FAIL" == "1" ]]; then
    echo "signature verification failed" >&2
    exit 1
  fi
}
extract_release_archive() {
  echo "extract:$1|$2" >> "$PROBE_LOG"
  local _pkg
  _pkg="$(basename "$1" .tar.gz)"
  mkdir -p "$2/$_pkg/lib"
  local _s
  for _s in install.sh install-openrc.sh upgrade.sh; do
    printf '#!/usr/bin/env bash\\necho BUNDLE:%s:$*\\necho MARKER:$RSNODE_BOOTSTRAPPED:$RSNODE_BOOTSTRAP_TMP_ROOT\\n' "$_s" > "$2/$_pkg/$_s"
  done
  if [[ "$PROBE_EXTRACT_MODE" == "no-lib" ]]; then
    rmdir "$2/$_pkg/lib"
  else
    : > "$2/$_pkg/lib/install-common.sh"
  fi
  if [[ "$PROBE_EXTRACT_MODE" == "no-bundle" ]]; then
    rm -f "$2/$_pkg/install.sh" "$2/$_pkg/install-openrc.sh" "$2/$_pkg/upgrade.sh"
  fi
}
should_use_openrc() { [[ "$PROBE_OPENRC" == "1" ]]; }
REPOSITORY="emmaforge/Rust-RsNode"
OLD_NAME="noders"
"""


def probe_bootstrap_behaviour(rel, helper_body, bootstrap_body,
                              expected_bundle):
    """expected_bundle: dict openrc(0/1) -> bundle script name
    the exec must land on."""
    scenarios = [
        # (name, openrc, curl_mode, verify_fail, extract_mode,
        #  marker, expect_bundle or None, expect_log_absent)
        ("ok-systemd", "0", "ok", "0", "ok", "",
         expected_bundle["0"], []),
        ("ok-openrc", "1", "ok", "0", "ok", "",
         expected_bundle["1"], []),
        ("marker", "0", "ok", "0", "ok", "1", None, ["curl:", "extract:"]),
        ("verify-fail", "0", "ok", "1", "ok", "", None, ["extract:"]),
        ("wrong-name", "0", "wrong-name", "0", "ok", "", None,
         ["extract:"]),
        ("bad-sha", "0", "bad-sha", "0", "ok", "", None, ["extract:"]),
        ("no-checksum", "0", "no-checksum", "0", "ok", "", None,
         ["verify:", "extract:"]),
        ("no-lib", "0", "ok", "0", "no-lib", "", None, []),
        ("no-bundle", "0", "ok", "0", "no-bundle", "", None, []),
        # audit33 M33-1-2: legacy asset 404 fallback binds
        # checksum/signature/extract to the legacy name;
        # a non-404 failure must not fall back, and a
        # checksum naming the current asset under the
        # legacy download must refuse.
        ("legacy-404", "0", "legacy-404", "0", "ok", "",
         expected_bundle["0"], []),
        ("download-500", "0", "download-500", "0", "ok", "",
         None, ["verify:", "extract:"]),
        ("legacy-wrong-name", "0", "legacy-wrong-name", "0",
         "ok", "", None, ["extract:"]),
    ]
    for (name, openrc, curl_mode, verify_fail, extract_mode,
         marker, bundle, log_absent) in scenarios:
        with tempfile.TemporaryDirectory() as tmp:
            log_path = os.path.join(tmp, "probe.log")
            Path(log_path).write_text("")
            prelude = (
                f"PROBE_TMP={shlex.quote(tmp)}\n"
                f"PROBE_LOG={shlex.quote(log_path)}\n"
                f"PROBE_OPENRC={shlex.quote(openrc)}\n"
                f"PROBE_CURL_MODE={shlex.quote(curl_mode)}\n"
                f"PROBE_VERIFY_FAIL={shlex.quote(verify_fail)}\n"
                f"PROBE_EXTRACT_MODE={shlex.quote(extract_mode)}\n"
            )
            script = (prelude + BOOTSTRAP_STUBS + helper_body
                      + bootstrap_body
                      + '\nbootstrap_release "$@"\n')
            env = {}
            if marker:
                env["RSNODE_BOOTSTRAPPED"] = marker
            rc, out, err = run_probe(script, ["--version", "v1.2.3"], env)
            log = Path(log_path).read_text()
            label = f"{rel}:bootstrap[{name}]"
            if bundle is not None:
                if rc != 0:
                    fail(f"{label}: rc={rc} err={err.strip()!r} log={log!r}")
                    continue
                if f"BUNDLE:{bundle}:--version v1.2.3" not in out:
                    fail(f"{label}: exec did not land on {bundle} "
                         f"with forwarded args (out={out.strip()!r})")
                if f"MARKER:1:{tmp}" not in out:
                    fail(f"{label}: marker/tmp-root handoff missing "
                         f"(out={out.strip()!r})")
                # Verify chain order + https-only + name binding.
                order = ["need:curl", "need:tar", "need:mktemp",
                         "resolve", "detect", "tmp",
                         "curl:", "need:sha256sum", "verify:", "extract:"]
                positions = []
                cursor = 0
                ok_order = True
                for needle in order:
                    idx = log.find(needle, cursor)
                    if idx == -1:
                        ok_order = False
                        break
                    positions.append(idx)
                    cursor = idx + len(needle)
                if not ok_order:
                    fail(f"{label}: verify chain order broken, log={log!r}")
                for line in log.splitlines():
                    if line.startswith("curl:"):
                        # audit33 M33-1-2: every curl line
                        # carries the full hardening set, not
                        # just --proto.
                        for needle in ("--proto =https",
                                       "--proto-redir =https",
                                       "--connect-timeout 15",
                                       "--max-filesize"):
                            if needle not in line:
                                fail(f"{label}: curl missing "
                                     f"{needle}: {line!r}")
                        if "--max-time 600" not in line \
                                and "--max-time 60" not in line:
                            fail(f"{label}: curl missing max-time: "
                                 f"{line!r}")
                        if "https://github.com/emmaforge/Rust-RsNode/" \
                                "releases/download/v1.2.3/" not in line:
                            fail(f"{label}: curl URL drift: {line!r}")
                # Signature URL is bound to the downloaded
                # asset name (legacy name after a 404).
                _pkg = ("noders-v1.2.3-linux-amd64"
                        if name == "legacy-404"
                        else "rsnode-v1.2.3-linux-amd64")
                _sig_url = ("https://github.com/emmaforge/"
                            "Rust-RsNode/releases/download/v1.2.3/"
                            f"{_pkg}.tar.gz.sha256.sig")
                if f"verify:" not in log or _sig_url not in log:
                    fail(f"{label}: signature URL not bound to "
                         f"{_pkg}, log={log!r}")
                if name == "legacy-404" and \
                        f"{_pkg}.tar.gz.sha256" not in log:
                    fail(f"{label}: legacy checksum name not "
                         f"bound, log={log!r}")
            else:
                if rc == 0:
                    fail(f"{label}: expected refusal, got rc=0 "
                         f"out={out.strip()!r} log={log!r}")
                if "BUNDLE:" in out:
                    fail(f"{label}: bundle exec ran despite refusal "
                         f"(out={out.strip()!r})")
                for needle in log_absent:
                    if needle in log:
                        fail(f"{label}: {needle} reached despite "
                             f"refusal, log={log!r}")
                if name == "download-500" and "noders-" in log:
                    fail(f"{label}: non-404 download fell back "
                         f"to the legacy asset, log={log!r}")


def check_bootstrap(root):
    expectations = {
        "scripts/install.sh": {"calls": 2,
                               "bundle": {"0": "install.sh",
                                          "1": "install-openrc.sh"}},
        "scripts/install-openrc.sh": {"calls": 2,
                                      "bundle": {"0": "install-openrc.sh",
                                                 "1": "install-openrc.sh"}},
        "scripts/upgrade.sh": {"calls": 1,
                               "bundle": {"0": "upgrade.sh",
                                          "1": "upgrade.sh"}},
    }
    exec_line = ('RSNODE_BOOTSTRAPPED=1 '
                 'RSNODE_BOOTSTRAP_TMP_ROOT="$TMP_ROOT" '
                 'exec bash "$bundle_script" "$@"')
    bodies = {}
    for rel, expect in expectations.items():
        text = (root / rel).read_text()
        body = extract_function(text, "bootstrap_release", rel)
        helper = extract_function(text, "bootstrap_bundle_script", rel)
        if body is None or helper is None:
            continue
        bodies[rel] = body
        code_lines = [
            line.strip()
            for line in strip_comments_only(body).splitlines()
            if line.strip()
        ]
        blank_lines = [
            line.strip()
            for line in strip_comments_and_strings(body).splitlines()
            if line.strip()
        ]
        # Anti-reentry: first statement, exact polarity, exit 1
        # is the last statement of the if, no return anywhere
        # in the function (a return before the exit silently
        # disarms it; behaviour probe proves it too).
        if len(code_lines) < 3 or code_lines[1] != \
                'if [[ -n "${RSNODE_BOOTSTRAPPED:-}" ]]; then':
            fail(f"{rel}: bootstrap anti-reentry check is not the "
                 "first statement with -n polarity")
        else:
            window = code_lines[2:10]
            if "exit 1" not in window or "fi" not in window \
                    or window.index("fi") != window.index("exit 1") + 1:
                fail(f"{rel}: bootstrap anti-reentry exit is not the "
                     "last statement before fi")
        if any(re.search(r"(^|\s)return(\s|$|;)", line)
               for line in blank_lines):
            fail(f"{rel}: bootstrap_release contains a return")
        # Exactly one exec, the exact marker line, and it IS
        # the last statement (positive assertion; the old
        # negated form could never fire).
        exec_lines = [line for line in code_lines
                      if re.search(r"(^|\s)exec\s", line)]
        if exec_lines != [exec_line]:
            fail(f"{rel}: bootstrap exec line drift: {exec_lines!r}")
        if len(code_lines) < 2 or code_lines[-2] != exec_line \
                or code_lines[-1] != "}":
            fail(f"{rel}: bootstrap exec is not the last statement")
        # Bundle choice is one exact assignment through the
        # per-script helper; layout check names the lib.
        assign = 'bundle_script="$(bootstrap_bundle_script "$package_root")"'
        if code_lines.count(assign) != 1:
            fail(f"{rel}: bootstrap bundle_script assignment drift")
        if not any('"$package_root/lib/install-common.sh"' in line
                   and line.startswith("[[ -d") for line in code_lines):
            fail(f"{rel}: bootstrap layout check lost lib/install-common.sh")
        # Verify chain key lines, in order (behaviour probe
        # proves they execute; this pins their spelling).
        chain = [
            "need_cmd curl",
            "need_cmd tar",
            "need_cmd mktemp",
            'tag="$(resolve_release_tag)"',
            'asset_suffix="$(detect_asset_suffix)"',
            'TMP_ROOT="$(make_disk_tmp_root)"',
            # audit33 M33-1-2: full signature URL template
            # and every curl hardening option are anchored,
            # not just the first verify argument.
            'curl --proto \'=https\' --proto-redir \'=https\' '
            '--connect-timeout 15 --max-time 600 '
            '--max-filesize 1073741824 -sSL -w \'%{http_code}\' '
            '-o "$archive_path" "https://github.com/'
            '${REPOSITORY}/releases/download/${tag}/'
            '${package_name}.tar.gz"',
            'curl --proto \'=https\' --proto-redir \'=https\' '
            '--connect-timeout 15 --max-time 600 '
            '--max-filesize 1073741824 -fL -o "$archive_path" '
            '"https://github.com/${REPOSITORY}/releases/'
            'download/${tag}/${package_name}.tar.gz"',
            "need_cmd sha256sum",
            'curl --proto \'=https\' --proto-redir \'=https\' '
            '--connect-timeout 15 --max-time 60 '
            '--max-filesize 1048576 -fsSL '
            '-o "${archive_path}.sha256" "https://github.com/'
            '${REPOSITORY}/releases/download/${tag}/'
            '${package_name}.tar.gz.sha256"',
            'verify_release_signature "${archive_path}.sha256" '
            '"https://github.com/${REPOSITORY}/releases/'
            'download/${tag}/${package_name}.tar.gz.sha256.sig"',
            'recorded_name="${recorded_name#\\*}"',
            'actual_sha256="$(sha256sum "$archive_path"',
            'extract_release_archive "$archive_path" "$TMP_ROOT"',
            assign,
            exec_line,
        ]
        cursor = 0
        for needle in chain:
            found_at = None
            for idx in range(cursor, len(code_lines)):
                if needle in code_lines[idx]:
                    found_at = idx
                    break
            if found_at is None:
                fail(f"{rel}: bootstrap verify chain missing/out of "
                     f"order: {needle!r}")
                break
            cursor = found_at + 1
        # Call sites: exact count of anchored lines AND of
        # every code-position mention (a same-line dead call
        # `if false; then bootstrap_release "$@"; fi` counts
        # in the second and must go red).
        stripped = strip_comments_only(text)
        calls = re.findall(r'(?m)^[ \t]*bootstrap_release "\$@"[ \t]*$',
                           stripped)
        if len(calls) != expect["calls"]:
            fail(f"{rel}: expected {expect['calls']} bootstrap_release "
                 f"call sites, found {len(calls)}")
        mentions = len(re.findall(
            r"\bbootstrap_release\b", strip_comments_and_strings(text)))
        if mentions != expect["calls"] + 1:
            fail(f"{rel}: bootstrap_release mentioned {mentions} times "
                 f"in code, expected {expect['calls'] + 1} "
                 "(1 definition + call sites)")
        probe_bootstrap_behaviour(rel, helper, body, expect["bundle"])

    # The whole download+verify+exec chain is byte-identical
    # across the three lone scripts; a fix landing in only
    # some copies is drift (CI diffs it too).
    if len(bodies) == 3:
        values = list(bodies.values())
        if not (values[0] == values[1] == values[2]):
            fail("bootstrap_release drifted between lone scripts")

    # Loader call site behaviour (install/openrc identical).
    loaders = {}
    for rel in ("scripts/install.sh", "scripts/install-openrc.sh"):
        text = (root / rel).read_text()
        loader = extract_function(text, "load_common_or_bootstrap", rel)
        if loader is None:
            continue
        loaders[rel] = loader
        stubs = """
bootstrap_args_only() { echo ARGS; }
bootstrap_release() { echo BOOT; }
"""
        rc, out, err = run_probe(stubs + loader
                                 + '\nload_common_or_bootstrap "$@"\n',
                                 ["--version", "v1"])
        if rc != 0 or out.splitlines() != ["ARGS", "BOOT"]:
            fail(f"{rel}: load_common_or_bootstrap did not run "
                 f"args-only then bootstrap (rc={rc} out={out.strip()!r})")
        rc, out, err = run_probe(
            "parse_args() { :; }\n" + stubs + loader
            + '\nload_common_or_bootstrap "$@"\n', [])
        if rc != 0 or out.strip() != "":
            fail(f"{rel}: load_common_or_bootstrap bootstrapped "
                 "despite lib already loaded")
    if len(loaders) == 2 and loaders["scripts/install.sh"] != \
            loaders["scripts/install-openrc.sh"]:
        fail("load_common_or_bootstrap drifted between installers")

    # Main second-bootstrap call site behaviour.
    for rel in ("scripts/install.sh", "scripts/install-openrc.sh"):
        text = (root / rel).read_text()
        main_body = extract_function(text, "main", rel)
        if main_body is None:
            continue
        for layout_rc, want in (("1", "BOOT"), ("0", "INSTALL")):
            stubs = f"""
prescan_validate_args() {{ return 0; }}
acquire_install_lock() {{ echo LOCK; }}
load_common_or_bootstrap() {{ echo LOAD; }}
parse_args() {{ echo PARSE; UNINSTALL=0; }}
validate_args() {{ echo VALIDATE; }}
delegate_to_openrc_if_needed() {{ return 1; }}
uninstall() {{ echo UNINSTALL; }}
require_linux() {{ :; }}
release_layout_present() {{ return {layout_rc}; }}
bootstrap_release() {{ echo BOOT; }}
install_from_bundle() {{ echo INSTALL; }}
usage() {{ echo USAGE; }}
SCRIPT_DIR="/tmp/rsnode-guard"
UNINSTALL=0
"""
            rc, out, err = run_probe(stubs + main_body + '\nmain "$@"\n', [])
            if rc != 0 or want not in out.splitlines():
                fail(f"{rel}: main layout_rc={layout_rc} did not reach "
                     f"{want} (rc={rc} out={out.strip()!r} "
                     f"err={err.strip()!r})")
            other = "INSTALL" if want == "BOOT" else "BOOT"
            if other in out.splitlines():
                fail(f"{rel}: main layout_rc={layout_rc} reached both "
                     f"{want} and {other}")

    # Upgrade main call site behaviour.
    text = (root / "scripts/upgrade.sh").read_text()
    main_body = extract_function(text, "main", "scripts/upgrade.sh")
    if main_body is not None:
        stubs = """
parse_args() { echo PARSE; }
acquire_install_lock() { echo LOCK; }
require_linux() { :; }
release_layout_present() { return 1; }
bootstrap_release() { echo BOOT; }
usage() { echo USAGE; }
SCRIPT_DIR="/tmp/rsnode-guard"
"""
        rc, out, err = run_probe(stubs + main_body + '\nmain "$@"\n', [])
        if rc != 0 or "BOOT" not in out.splitlines():
            fail("scripts/upgrade.sh: main did not bootstrap when "
                 f"layout missing (rc={rc} out={out.strip()!r})")

    # OpenRC delegation polarity (install.sh only).
    text = (root / "scripts/install.sh").read_text()
    should = extract_function(text, "should_use_openrc", "scripts/install.sh")
    delegate = extract_function(text, "delegate_to_openrc_if_needed",
                                "scripts/install.sh")
    if should is not None:
        # command() stub: PROBE_TOOLS lists available tools.
        stub = """
command() {
  if [[ "$1" == "-v" ]]; then
    case " $PROBE_TOOLS " in
      *" $2 "*) printf '/usr/bin/%s\\n' "$2"; return 0 ;;
      *) return 1 ;;
    esac
  fi
  return 1
}
"""
        with tempfile.TemporaryDirectory() as tmp:
            for tools, runtime, want_rc in (
                ("systemctl rc-service rc-update start-stop-daemon",
                 tmp, 1),
                ("systemctl rc-service rc-update start-stop-daemon",
                 os.path.join(tmp, "missing"), 0),
                ("systemctl", os.path.join(tmp, "missing"), 1),
                ("rc-service rc-update", os.path.join(tmp, "missing"), 1),
            ):
                script = (f"PROBE_TOOLS={shlex.quote(tools)}\n"
                          f"RSNODE_SYSTEMD_RUNTIME_DIR={shlex.quote(runtime)}\n"
                          + stub + should + "\nshould_use_openrc\n")
                rc, out, err = run_probe(script, [])
                if (rc == 0) != (want_rc == 0):
                    fail(f"should_use_openrc tools={tools!r} "
                         f"runtime={runtime!r}: rc={rc}, want {want_rc}")
    if delegate is not None:
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "install-openrc.sh").write_text(
                '#!/usr/bin/env bash\necho DELEGATED:$*\n')
            for should_rc, want in (("0", "DELEGATED:--version v1"),
                                    ("1", None)):
                script = (f"SCRIPT_DIR={shlex.quote(tmp)}\n"
                          f"should_use_openrc() {{ return {should_rc}; }}\n"
                          + delegate
                          + '\ndelegate_to_openrc_if_needed "$@"\n')
                rc, out, err = run_probe(script, ["--version", "v1"])
                if want is not None:
                    if rc != 0 or want not in out:
                        fail("delegate_to_openrc_if_needed did not exec "
                             f"openrc installer (rc={rc} out={out.strip()!r})")
                elif rc == 0 or "DELEGATED" in out:
                    fail("delegate_to_openrc_if_needed delegated on a "
                         "systemd host")



# ------------------------------------------------------------------
# Bootstrap implementation bodies: true probes.
#
# audit33 M33-1-1/M33-5-1: the bootstrap_release probe above
# stubs verify/extract/resolve/detect/tmp, so gutting those
# bodies in all three lone scripts stayed green. The probes
# below run the REAL bodies from each copy: openssl-signed
# checksum fixtures for verify_release_signature, crafted
# tar archives for extract_release_archive, planted layouts
# for bundle_layout_ok, pin/latest resolution, asset
# detection, tmp-root creation, cleanup and the install
# lock. Structural identity across copies is also pinned
# here, so a single-copy drift goes red even where the
# release workflow's diff has not run.
# ------------------------------------------------------------------

IMPL_FUNCTIONS = [
    "verify_release_signature", "extract_release_archive",
    "bundle_layout_ok", "resolve_release_tag",
    "detect_asset_suffix", "make_disk_tmp_root", "need_cmd",
    "cleanup", "acquire_install_lock",
]


def _impl_jobs_run(jobs):
    """jobs: (label, script, args, env, predicate, message).
    Run in parallel; report failures in job order."""
    def run_one(job):
        label, script, args, env, predicate, message = job
        try:
            rc, out, err = run_probe(script, args, env)
        except Exception as exc:  # timeout etc: loud, not green
            return f"{label}: probe error {exc!r}"
        if not predicate(rc, out, err):
            return (f"{label}: {message} (rc={rc}, "
                    f"out={out.strip()!r}, err={err.strip()!r})")
        return None

    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        for failure in pool.map(run_one, jobs):
            if failure:
                fail(failure)


def check_bootstrap_impl(root):
    import io
    import shutil
    import tarfile

    lone = ["scripts/install.sh", "scripts/install-openrc.sh",
            "scripts/upgrade.sh"]
    texts = {rel: (root / rel).read_text() for rel in lone}
    common = (root / "scripts/lib/install-common.sh").read_text()
    bodies = {}
    for rel in lone:
        for fn in IMPL_FUNCTIONS:
            bodies[(rel, fn)] = extract_function(texts[rel], fn, rel)
    for fn in ("acquire_install_lock", "need_cmd"):
        # The manager lock copy lives inside the generated
        # manager heredoc in install-common.sh, so the
        # lexer-based extractor (correctly) blanks it;
        # extract that copy by raw line anchor, exactly as
        # the CI drift check's awk does, with the same
        # exactly-one-definition requirement on raw text.
        defs = re.findall(rf"(?m)^{fn}\(\) \{{", common)
        if len(defs) != 1:
            fail(f"scripts/lib/install-common.sh: expected "
                 f"exactly 1 raw definition of {fn}, "
                 f"found {len(defs)}")
            bodies[("scripts/lib/install-common.sh", fn)] = None
            continue
        start = common.index(f"{fn}() {{")
        lines = common[start:].splitlines(True)
        body_lines = []
        for line in lines:
            body_lines.append(line)
            if line.rstrip("\n") == "}":
                break
        bodies[("scripts/lib/install-common.sh", fn)] = \
            "".join(body_lines)
    if any(body is None for body in bodies.values()):
        return
    # Identity across copies (release-path diff in guard form).
    for fn in IMPL_FUNCTIONS:
        copies = [bodies[(rel, fn)] for rel in lone]
        if not (copies[0] == copies[1] == copies[2]):
            fail(f"{fn} drifted between lone scripts")
    for fn in ("acquire_install_lock", "need_cmd"):
        if bodies[("scripts/lib/install-common.sh", fn)] != \
                bodies[("scripts/install.sh", fn)]:
            fail(f"{fn} drifted between install.sh and "
                 "install-common.sh (manager copy)")

    # audit33 M33-1-2: every curl invocation in the lone
    # scripts carries its full hardening set and URL
    # template (bootstrap lines are chain-anchored above;
    # resolve/verify lines are anchored here).
    curl_anchors = {
        "resolve_release_tag": [
            "curl --proto '=https' --proto-redir '=https' "
            "--connect-timeout 15 --max-time 60 -fsSI "
            '"https://github.com/$REPOSITORY/releases/latest"',
            "curl --proto '=https' --proto-redir '=https' "
            "--connect-timeout 15 --max-time 60 -fsSL "
            '"https://api.github.com/repos/$REPOSITORY/'
            'releases/latest"',
        ],
        "verify_release_signature": [
            "curl --proto '=https' --proto-redir '=https' "
            "--connect-timeout 15 --max-time 60 "
            "--max-filesize 1048576 -sSL -w '%{http_code}' "
            '-o "$sig_file" "$sig_url"',
        ],
    }
    for rel in lone:
        for fn, anchors in curl_anchors.items():
            body = strip_comments_only(bodies[(rel, fn)])
            curl_lines = [line for line in body.splitlines()
                          if "curl --proto" in line
                          or "curl -" in line]
            if len(curl_lines) != len(anchors):
                fail(f"{rel}:{fn}: expected {len(anchors)} "
                     f"curl lines, found {len(curl_lines)}")
            for anchor in anchors:
                if anchor not in body:
                    fail(f"{rel}:{fn}: curl anchor missing: "
                         f"{anchor!r}")

    if shutil.which("openssl") is None or shutil.which("tar") is None:
        fail("openssl/tar missing; bootstrap implementation "
             "probes cannot run (refusing to skip green)")
        return

    jobs = []
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        # ---- verify fixtures: real ed25519 key + signature
        priv = tmp / "priv.pem"
        subprocess.run(["openssl", "genpkey", "-algorithm",
                        "ed25519", "-out", str(priv)],
                       check=True, capture_output=True)
        der = subprocess.run(
            ["openssl", "pkey", "-in", str(priv), "-pubout",
             "-outform", "DER"], check=True,
            capture_output=True).stdout
        pubkey_hex = der[-32:].hex()
        sha_file = tmp / "pkg.tar.gz.sha256"
        sha_file.write_text("a" * 64 + "  pkg.tar.gz\n")
        sig_file = tmp / "good.sig"
        subprocess.run(["openssl", "pkeyutl", "-sign", "-inkey",
                        str(priv), "-rawin", "-in", str(sha_file),
                        "-out", str(sig_file)],
                       check=True, capture_output=True)
        other = tmp / "other.sha256"
        other.write_text("b" * 64 + "  pkg.tar.gz\n")
        bad_sig = tmp / "bad.sig"
        subprocess.run(["openssl", "pkeyutl", "-sign", "-inkey",
                        str(priv), "-rawin", "-in", str(other),
                        "-out", str(bad_sig)],
                       check=True, capture_output=True)

        verify_stub = """
sleep() { :; }
curl() {
  local _out="" _prev="" _a
  for _a in "$@"; do
    if [[ "$_prev" == "-o" ]]; then _out="$_a"; fi
    _prev="$_a"
  done
  case "$PROBE_SIG_MODE" in
    good) cp "$PROBE_SIG_SRC" "$_out"; printf '200' ;;
    bad) cp "$PROBE_SIG_BAD" "$_out"; printf '200' ;;
    404) printf '404' ;;
    500) printf '500' ;;
  esac
}
"""
        for rel in lone:
            prelude = (
                f"RSNODE_RELEASE_PUBKEYS=({shlex.quote(pubkey_hex)})\n"
                'REPOSITORY="emmaforge/Rust-RsNode"\n'
                'DEFAULT_REPOSITORY="emmaforge/Rust-RsNode"\n'
                f"PROBE_SIG_SRC={shlex.quote(str(sig_file))}\n"
                f"PROBE_SIG_BAD={shlex.quote(str(bad_sig))}\n"
            )
            script = (prelude + verify_stub
                      + bodies[(rel, "need_cmd")]
                      + bodies[(rel, "verify_release_signature")]
                      + '\nverify_release_signature "$1" "$2"\n')
            sig_url = ("https://github.com/emmaforge/Rust-RsNode/"
                       "releases/download/v1.2.3/pkg.tar.gz.sha256.sig")
            for name, mode, env, want_rc in (
                ("good-sig", "good", {}, 0),
                ("bad-sig", "bad", {}, 1),
                ("404-fallback", "404", {}, 0),
                ("404-require", "404",
                 {"RSNODE_REQUIRE_SIGNATURE": "1"}, 1),
                ("500-fail-closed", "500", {}, 1),
            ):
                jobs.append((
                    f"{rel}:verify[{name}]",
                    f"PROBE_SIG_MODE={mode}\n" + script,
                    [str(sha_file), sig_url], env,
                    (lambda want: lambda rc, out, err:
                     (rc == 0) == (want == 0))(want_rc),
                    f"expected rc {'0' if want_rc == 0 else 'nonzero'}"))
            # Custom repository 404 must refuse; explicit
            # allowance re-enables the fallback.
            custom = script.replace(
                'REPOSITORY="emmaforge/Rust-RsNode"',
                'REPOSITORY="someone/Else"', 1)
            jobs.append((
                f"{rel}:verify[404-custom-repo]",
                "PROBE_SIG_MODE=404\n" + custom,
                [str(sha_file), sig_url], {},
                lambda rc, out, err: rc != 0
                and "custom repository" in err,
                "custom-repo unsigned fallback not refused"))
            jobs.append((
                f"{rel}:verify[404-custom-allowed]",
                "PROBE_SIG_MODE=404\n" + custom,
                [str(sha_file), sig_url],
                {"RSNODE_ALLOW_UNSIGNED_CUSTOM_REPOSITORY": "1"},
                lambda rc, out, err: rc == 0,
                "explicit custom-repo allowance refused"))

        # ---- extract fixtures: crafted tar archives
        def make_tar(path, members):
            with tarfile.open(path, "w:gz") as tf:
                for name, typ, mode, link, data in members:
                    info = tarfile.TarInfo(name)
                    info.type = typ
                    info.mode = mode
                    if link:
                        info.linkname = link
                    if typ == tarfile.CHRTYPE:
                        info.devmajor = 1
                        info.devminor = 3
                    if data is not None:
                        info.size = len(data)
                        tf.addfile(info, io.BytesIO(data))
                    else:
                        info.size = 0
                        tf.addfile(info)

        F, D = tarfile.REGTYPE, tarfile.DIRTYPE
        good_members = [
            ("pkg/", D, 0o755, "", None),
            ("pkg/install.sh", F, 0o755, "", b"#!/bin/sh\n"),
            ("pkg/lib/", D, 0o755, "", None),
            ("pkg/lib/install-common.sh", F, 0o644, "", b"x\n"),
        ]
        extract_cases = [
            ("good", good_members, True),
            ("traversal", good_members + [
                ("../evil", F, 0o644, "", b"x")], False),
            ("absolute", good_members + [
                ("/evil", F, 0o644, "", b"x")], False),
            ("symlink", good_members + [
                ("pkg/link", tarfile.SYMTYPE, 0o777,
                 "/etc/passwd", None)], False),
            ("hardlink", good_members + [
                ("pkg/hard", tarfile.LNKTYPE, 0o644,
                 "pkg/install.sh", None)], False),
            ("fifo", good_members + [
                ("pkg/fifo", tarfile.FIFOTYPE, 0o644, "", None)],
             False),
            ("device", good_members + [
                ("pkg/dev", tarfile.CHRTYPE, 0o644, "", None)],
             False),
            ("duplicate", good_members + [
                ("pkg/install.sh", F, 0o755, "", b"evil")], False),
            ("duplicate-normalized", good_members + [
                ("./pkg/install.sh", F, 0o755, "", b"evil")],
             False),
            ("outside-root", good_members + [
                ("other/x", F, 0o644, "", b"x")], False),
            ("setuid", good_members + [
                ("pkg/suid", F, 0o4755, "", b"x")], False),
            ("backslash", good_members + [
                ("pkg/a\\b", F, 0o644, "", b"x")], False),
            ("empty", [], False),
        ]
        for name, members, want_ok in extract_cases:
            case_dir = tmp / f"extract-{name}"
            case_dir.mkdir()
            archive = case_dir / "pkg.tar.gz"
            make_tar(archive, members)
            for rel in lone:
                dest = case_dir / ("dest-" + Path(rel).stem)
                dest.mkdir()
                script = (bodies[(rel, "extract_release_archive")]
                          + '\nextract_release_archive "$1" "$2"\n')
                jobs.append((
                    f"{rel}:extract[{name}]", script,
                    [str(archive), str(dest)], {},
                    (lambda ok: lambda rc, out, err:
                     (rc == 0) == ok)(want_ok),
                    f"expected {'success' if want_ok else 'refusal'}"))

        # ---- bundle_layout_ok planted layouts
        def make_layout(base, mutate):
            (base / "lib").mkdir(parents=True)
            (base / "packaging" / "systemd").mkdir(parents=True)
            files = {
                "rsnode": b"binary-bytes",
                "install.sh": b"x", "install-openrc.sh": b"x",
                "upgrade.sh": b"x", "lib/install-common.sh": b"x",
                "packaging/systemd/rsnode.service": b"x",
                "config.example.toml": b"x",
            }
            for rel_name, data in files.items():
                (base / rel_name).write_bytes(data)
                os.chmod(base / rel_name, 0o644)
            # Explicit modes: some filesystems create 770
            # directories by default, which bundle_layout_ok
            # rightly distrusts.
            for dir_name in ("", "lib", "packaging",
                             "packaging/systemd"):
                os.chmod(base / dir_name if dir_name else base,
                         0o755)
            os.chmod(base / "rsnode", 0o755)
            if mutate == "symlink-lib-file":
                (base / "lib/install-common.sh").unlink()
                os.symlink("/etc/passwd",
                           base / "lib/install-common.sh")
            elif mutate == "writable-file":
                os.chmod(base / "install.sh", 0o666)
            elif mutate == "missing-upgrade":
                (base / "upgrade.sh").unlink()
            elif mutate == "empty-rsnode":
                (base / "rsnode").write_bytes(b"")
                os.chmod(base / "rsnode", 0o755)
            elif mutate == "setuid-rsnode":
                os.chmod(base / "rsnode", 0o4755)
            elif mutate == "group-writable-dir":
                os.chmod(base / "lib", 0o775)
            elif mutate == "symlink-lib-dir":
                real = base.parent / (base.name + "-real-lib")
                real.mkdir()
                (real / "install-common.sh").write_bytes(b"x")
                shutil.rmtree(base / "lib")
                os.symlink(real, base / "lib")

        for name, want_ok in (
            ("good", True), ("symlink-lib-file", False),
            ("writable-file", False), ("missing-upgrade", False),
            ("empty-rsnode", False), ("setuid-rsnode", False),
            ("group-writable-dir", False),
            ("symlink-lib-dir", False),
        ):
            base = tmp / f"layout-{name}"
            base.mkdir()
            make_layout(base, name)
            for rel in lone:
                script = (f"SCRIPT_DIR={shlex.quote(str(base))}\n"
                          + bodies[(rel, "bundle_layout_ok")]
                          + "\nbundle_layout_ok\n")
                jobs.append((
                    f"{rel}:bundle_layout[{name}]", script, [], {},
                    (lambda ok: lambda rc, out, err:
                     (rc == 0) == ok)(want_ok),
                    f"expected {'trusted' if want_ok else 'untrusted'}"))

        # ---- resolve / detect / need_cmd / tmp / cleanup
        for rel in lone:
            resolve_script = (
                'REPOSITORY="emmaforge/Rust-RsNode"\n'
                + bodies[(rel, "need_cmd")]
                + bodies[(rel, "resolve_release_tag")]
                + "\nresolve_release_tag\n")
            # No network in the guard: a broken pin must
            # fail on the stub, not on a real download.
            no_curl = "curl() { return 22; }\n"
            jobs.append((
                f"{rel}:resolve[pin]",
                'VERSION="v9.9.9"\n' + no_curl + resolve_script,
                [], {},
                lambda rc, out, err: rc == 0
                and out.strip() == "v9.9.9",
                "--version pin not honoured"))
            jobs.append((
                f"{rel}:resolve[pin-traversal]",
                'VERSION="../x"\n' + no_curl + resolve_script,
                [], {},
                lambda rc, out, err: rc != 0,
                "traversal version accepted"))
            latest_stub = """
curl() {
  case "$*" in
    *releases/latest*)
      printf 'HTTP/2 302\\r\\nlocation: https://github.com/emmaforge/Rust-RsNode/releases/tag/v3.2.1\\r\\n\\r\\n'
      ;;
    *) return 22 ;;
  esac
}
"""
            jobs.append((
                f"{rel}:resolve[latest-redirect]",
                'VERSION="latest"\n' + latest_stub + resolve_script,
                [], {},
                lambda rc, out, err: rc == 0
                and out.strip() == "v3.2.1",
                "latest redirect tag not resolved"))
            detect_script = bodies[(rel, "detect_asset_suffix")] \
                + "\ndetect_asset_suffix\n"
            for name, stub, want in (
                ("amd64-glibc",
                 "uname() { echo x86_64; }\n"
                 "getconf() { echo 'glibc 2.39'; }\n",
                 "linux-amd64"),
                ("arm64-old-glibc",
                 "uname() { echo aarch64; }\n"
                 "getconf() { echo 'glibc 2.31'; }\n",
                 "linux-arm64-musl"),
                ("amd64-musl",
                 "uname() { echo x86_64; }\n"
                 "getconf() { return 1; }\n"
                 "ldd() { echo 'musl libc'; }\n",
                 "linux-amd64-musl"),
            ):
                jobs.append((
                    f"{rel}:detect[{name}]", stub + detect_script,
                    [], {},
                    (lambda w: lambda rc, out, err:
                     rc == 0 and out.strip() == w)(want),
                    f"expected suffix {want}"))
            jobs.append((
                f"{rel}:detect[unsupported]",
                "uname() { echo riscv64; }\n" + detect_script,
                [], {},
                lambda rc, out, err: rc != 0,
                "unsupported arch accepted"))
            need_script = bodies[(rel, "need_cmd")] \
                + '\nneed_cmd "$1"\n'
            jobs.append((
                f"{rel}:need_cmd[present]", need_script,
                ["bash"], {},
                lambda rc, out, err: rc == 0,
                "present command refused"))
            jobs.append((
                f"{rel}:need_cmd[missing]", need_script,
                ["rsnode-no-such-cmd-xyz"], {},
                lambda rc, out, err: rc != 0
                and "Missing required command" in err,
                "missing command accepted"))
            # make_disk_tmp_root with a df stub (the sandbox
            # /tmp is under the 512MiB headroom floor).
            tmp_base = tmp / ("tmpbase-" + Path(rel).stem)
            tmp_base.mkdir()
            tmp_script = (
                f"RSNODE_TMP_DIR={shlex.quote(str(tmp_base))}\n"
                f"PREFIX={shlex.quote(str(tmp))}\n"
                f"HOME={shlex.quote(str(tmp))}\n"
                "df() { printf 'Filesystem 1024-blocks Used "
                "Available Capacity Mounted\\n"
                "/dev/x 99999999 1 99999998 1%% /\\n'; }\n"
                + bodies[(rel, "make_disk_tmp_root")]
                + "\nmake_disk_tmp_root\n")
            jobs.append((
                f"{rel}:make_disk_tmp_root", tmp_script, [], {},
                lambda rc, out, err: rc == 0
                and "/rsnode." in out.strip()
                and Path(out.strip()).is_dir()
                and (Path(out.strip())
                     / ".rsnode-tmp-marker").exists(),
                "tmp root not created with marker"))
            # cleanup: marked dir removed, lookalike survives.
            marked = tmp / ("rsnode.marked-" + Path(rel).stem)
            marked.mkdir()
            (marked / ".rsnode-tmp-marker").write_text(
                f"{marked.name}:12345\n")
            lookalike = tmp / ("rsnode.look-" + Path(rel).stem)
            lookalike.mkdir()
            cleanup_script = (
                f"TMP_ROOT={shlex.quote(str(marked))}\n"
                f"RSNODE_BOOTSTRAP_TMP_ROOT="
                f"{shlex.quote(str(lookalike))}\n"
                + bodies[(rel, "cleanup")] + "\ncleanup\n")
            jobs.append((
                f"{rel}:cleanup", cleanup_script, [], {},
                (lambda m, l: lambda rc, out, err:
                 rc == 0 and not m.exists() and l.exists())
                (marked, lookalike),
                "marked tmp not removed or lookalike removed"))

        # ---- install lock bodies (4 copies)
        lock_rels = lone + ["scripts/lib/install-common.sh"]
        for rel in lock_rels:
            lock_file = tmp / ("lock-" + Path(rel).stem
                               + ("-common" if "common" in rel
                                  else ""))
            lock_file.write_text("x")
            os.chmod(lock_file, 0o644)
            script = (bodies[(rel, "acquire_install_lock")]
                      + "\nacquire_install_lock\n"
                      + "echo HELD=$RSNODE_INSTALL_LOCK_HELD\n")
            env = {
                "RSNODE_LOCK_FILE": str(lock_file),
                "RSNODE_LOCK_FALLBACK_FILE": str(tmp / "lock-fb"),
                "RSNODE_LOCK_WAIT": "0",
            }
            jobs.append((
                f"{rel}:lock[wide-tightened]", script, [], env,
                (lambda lf: lambda rc, out, err:
                 rc == 0 and "HELD=1" in out
                 and (lf.stat().st_mode & 0o777) == 0o600)
                (lock_file),
                "wide lock not acquired/tightened to 600"))
        # chmod failure: rotation to a fresh tight inode;
        # chmod+mv failure: loud refusal, never wide-held.
        for name, stub, want_ok in (
            ("chmod-fails-rotates",
             "chmod() { return 1; }\n", True),
            ("chmod-mv-fail-refuses",
             "chmod() { return 1; }\nmv() { return 1; }\n",
             False),
        ):
            lock_file = tmp / f"lock-{name}"
            lock_file.write_text("x")
            os.chmod(lock_file, 0o644)
            script = (stub
                      + bodies[("scripts/install.sh",
                                "acquire_install_lock")]
                      + "\nacquire_install_lock\n"
                      + "echo HELD=$RSNODE_INSTALL_LOCK_HELD\n")
            env = {
                "RSNODE_LOCK_FILE": str(lock_file),
                "RSNODE_LOCK_FALLBACK_FILE": str(tmp / "lock-fb2"),
                "RSNODE_LOCK_WAIT": "0",
            }
            jobs.append((
                f"lock[{name}]", script, [], env,
                (lambda ok: lambda rc, out, err:
                 (rc == 0 and "HELD=1" in out) == ok
                 and (ok or "wide lock" in err))(want_ok),
                f"expected {'rotation' if want_ok else 'loud refusal'}"))

        _impl_jobs_run(jobs)

        # Deadline overflow: a 19-digit preset deadline must
        # be discarded (fresh wait), not read as expired.
        # Hold the lock briefly; the probe must wait and win.
        held = tmp / "lock-deadline"
        held.write_text("x")
        os.chmod(held, 0o600)
        holder = subprocess.Popen(
            ["flock", str(held), "sleep", "2"])
        try:
            import time
            time.sleep(0.3)
            script = (bodies[("scripts/install.sh",
                              "acquire_install_lock")]
                      + "\nacquire_install_lock\n"
                      + "echo HELD=$RSNODE_INSTALL_LOCK_HELD\n")
            start = time.time()
            rc, out, err = run_probe(script, [], {
                "RSNODE_LOCK_FILE": str(held),
                "RSNODE_LOCK_FALLBACK_FILE": str(tmp / "lock-fb3"),
                "RSNODE_LOCK_WAIT": "10",
                "_RSNODE_LOCK_DEADLINE": "9" * 19,
                "_RSNODE_LOCK_DEADLINE_OWNED": "1",
            })
            elapsed = time.time() - start
            if rc != 0 or "HELD=1" not in out or elapsed < 1:
                fail("lock[deadline-overflow]: huge preset "
                     "deadline was not discarded "
                     f"(rc={rc} elapsed={elapsed:.1f} "
                     f"out={out.strip()!r} err={err.strip()!r})")
        finally:
            holder.wait(timeout=10)


def check_pubkeys(root):
    """Run the sign script's own parse_pubkeys over the
    three lone scripts; one identical nonempty key set."""
    sign = root / "scripts/sign-release-assets.sh"
    if not sign.exists():
        fail("scripts/sign-release-assets.sh missing; pubkey "
             "contract cannot be checked")
        return
    parser = extract_function(sign.read_text(), "parse_pubkeys",
                              "scripts/sign-release-assets.sh")
    if parser is None:
        return
    sets = []
    for rel in ("scripts/install.sh", "scripts/install-openrc.sh",
                "scripts/upgrade.sh"):
        script = parser + '\nparse_pubkeys "$1"\n'
        rc, out, err = run_probe(script, [str(root / rel)])
        keys = sorted(set(out.split()))
        if rc != 0 or not keys:
            fail(f"{rel}: parse_pubkeys rejected or empty "
                 f"(rc={rc} err={err.strip()!r})")
            return
        sets.append(keys)
    if not (sets[0] == sets[1] == sets[2]):
        fail("release pubkey set drifted between lone scripts")


def main():
    root = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 \
        else Path(__file__).resolve().parent.parent
    check_lexer()
    check_prescan(root)
    check_bootstrap(root)
    check_bootstrap_impl(root)
    check_pubkeys(root)
    if FAILURES:
        print(f"installer guards FAILED ({len(FAILURES)} failures)",
              file=sys.stderr)
        return 1
    print(
        "installer guards OK "
        f"({len(VALUE_FLAGS)} value / {len(TRIPLE_FLAGS)} triple / "
        f"{len(BOOL_FLAGS)} bool / {len(HELP_FLAGS)} help flags anchored; "
        "bootstrap verify chain + implementation bodies "
        "probed; pubkeys pinned)"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
