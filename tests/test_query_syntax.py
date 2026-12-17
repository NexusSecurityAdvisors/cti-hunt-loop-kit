#!/usr/bin/env python3
"""
Static checks for the hand-written KQL and SPL hunt queries (queries/kql, queries/spl).

Sigma rules are executed against the lab dataset by tests/test_lab_detections.py. KQL and SPL
need a Kusto or Splunk engine to run, so this script checks what can be checked without one:

  KQL   - strings and comments are lexed; brackets balance; statements end with ';' ; every
          pipeline operator is a known KQL operator; the query starts from a known table
          (or a let variable); no pipeline segment is empty.
  SPL   - ``` comments and quotes are lexed; brackets and subsearches balance; every pipeline
          command is a known SPL command; every function called in eval/where/stats is a known
          SPL function; the search starts with a search term, not a pipe.

It is a syntax and vocabulary check, not a result check. A query that parses but filters the
wrong field still passes here. Use the answer key tests for logic.

The script also runs a self-test: deliberately broken queries must be rejected, or the checks
themselves are broken and the script exits non-zero.

    python tests/test_query_syntax.py
"""
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

KQL_OPERATORS = {
    "where", "extend", "summarize", "project", "project-away", "project-rename", "project-reorder",
    "project-keep", "order", "sort", "join", "top", "take", "limit", "distinct", "mv-apply", "mv-expand",
    "parse", "count", "render", "union", "make-series", "serialize", "search", "find", "as",
    "evaluate", "top-nested", "sample", "partition", "fork", "lookup", "getschema", "invoke",
}
KQL_TABLES = {
    "DeviceProcessEvents", "DeviceNetworkEvents", "DeviceRegistryEvents", "DeviceFileEvents",
    "DeviceEvents", "DeviceLogonEvents", "DeviceNetworkInfo", "SecurityEvent", "SigninLogs",
    "AuditLogs", "AADServicePrincipalSignInLogs", "DnsEvents", "CloudAppEvents", "OfficeActivity",
    "AzureActivity", "AWSCloudTrail", "Syslog", "CommonSecurityLog", "AzureDiagnostics",
}

SPL_COMMANDS = {
    "eval", "where", "stats", "eventstats", "streamstats", "table", "sort", "rex", "join", "convert",
    "search", "dedup", "fields", "rename", "head", "tail", "mvexpand", "top", "rare", "timechart",
    "makemv", "lookup", "append", "appendcols", "fillnull", "bin", "bucket", "return", "format",
    "transaction", "xyseries", "chart", "spath", "regex", "collect", "outputlookup", "inputlookup",
    "tstats", "addinfo", "fieldformat", "map", "eventcount", "metadata", "rest", "set", "replace",
}
SPL_FUNCTIONS = {
    "abs", "case", "cidrmatch", "coalesce", "count", "ctime", "dc", "earliest", "exact", "floor", "if",
    "isnotnull", "isnull", "json_extract", "len", "length", "like", "lower", "ltrim", "match", "max",
    "min", "mvappend", "mvcount", "mvdedup", "mvfilter", "mvindex", "mvjoin", "mvzip", "now", "null",
    "num", "round", "rtrim", "split", "strftime", "strptime", "substr", "sum", "tonumber", "tostring",
    "trim", "typeof", "upper", "values", "avg", "latest", "first", "last", "replace", "spath", "terms",
    "sha256", "md5", "stdev", "var", "list", "rex", "urldecode", "base64", "ceiling", "exp", "log",
    "memk", "searchmatch", "in", "isint", "isstr", "true", "false", "min", "pow", "sqrt", "strlen",
    "relative_time", "time", "date", "if", "ipmask", "isbool", "isnum", "tonumber", "mvfind",
}

# Words that take a parenthesis but are not functions (boolean operators, grouping, the eval wrapper in stats).
SPL_KEYWORDS_WITH_PARENS = {"where", "and", "or", "not", "xor", "eval", "by", "as", "search"}

PAIRS = {")": "(", "]": "[", "}": "{"}


def strip_kql(text):
    """Remove // comments and blank out string literals, keeping their length, so position-based
    scans of brackets and pipes see only code."""
    out, i, n = [], 0, len(text)
    while i < n:
        c = text[i]
        if text.startswith("//", i):
            j = text.find("\n", i)
            j = n if j == -1 else j
            out.append(" " * (j - i))
            i = j
        elif c == "@" and i + 1 < n and text[i + 1] == '"':  # verbatim string: "" escapes a quote
            j = i + 2
            while j < n:
                if text[j] == '"':
                    if j + 1 < n and text[j + 1] == '"':
                        j += 2
                        continue
                    break
                j += 1
            out.append(" " * (j + 1 - i))
            i = j + 1
        elif c in "\"'":
            j = i + 1
            while j < n and text[j] != c:
                j += 2 if text[j] == "\\" else 1
            out.append(" " * (min(j, n - 1) + 1 - i))
            i = min(j, n - 1) + 1
        else:
            out.append(c)
            i += 1
    return "".join(out)


def check_kql(text, name):
    errors = []
    code = strip_kql(text)
    stack = []
    for pos, ch in enumerate(code):
        if ch in "([{":
            stack.append((ch, pos))
        elif ch in PAIRS:
            if not stack or stack[-1][0] != PAIRS[ch]:
                errors.append(f"{name}: unmatched '{ch}' at offset {pos}")
                break
            stack.pop()
    if stack:
        errors.append(f"{name}: unclosed '{stack[-1][0]}' at offset {stack[-1][1]}")
    statements = [s.strip() for s in code.split(";") if s.strip()]
    if not statements:
        errors.append(f"{name}: no statements")
        return errors
    lets = set()
    for idx, stmt in enumerate(statements):
        if stmt.startswith("let "):
            m = re.match(r"let\s+([A-Za-z_]\w*)\s*=", stmt)
            if not m:
                errors.append(f"{name}: malformed let statement #{idx + 1}")
                continue
            lets.add(m.group(1))
            continue
    # A file may hold several queries (run one at a time in the portal); each must start from a known source.
    for stmt in statements:
        if stmt.startswith("let "):
            continue
        head = re.match(r"([A-Za-z_]\w*)", stmt)
        if not head:
            errors.append(f"{name}: query does not start with a table or let variable")
        elif head.group(1) not in KQL_TABLES and head.group(1) not in lets:
            errors.append(f"{name}: unknown source '{head.group(1)}' (not a known table or let variable)")
    for segment_start in [m.end() for m in re.finditer(r"\|", code)]:
        m = re.match(r"\s*([A-Za-z][\w-]*)", code[segment_start:])
        if not m:
            errors.append(f"{name}: empty pipeline segment near offset {segment_start}")
        elif m.group(1).lower() not in KQL_OPERATORS:
            errors.append(f"{name}: unknown KQL operator '{m.group(1)}'")
    return errors


def strip_spl(text):
    """Remove ``` comments and blank out quoted strings and single-quoted field names."""
    text = re.sub(r"```.*?```", lambda m: " " * len(m.group(0)), text, flags=re.S)
    out, i, n = [], 0, len(text)
    while i < n:
        c = text[i]
        if c in "\"'":
            j = i + 1
            while j < n and text[j] != c:
                j += 2 if text[j] == "\\" else 1
            if j >= n:
                return None  # unterminated string
            out.append(" " * (j + 1 - i))
            i = j + 1
        else:
            out.append(c)
            i += 1
    return "".join(out)


def split_top_level(code, sep):
    parts, depth, start = [], 0, 0
    for i, ch in enumerate(code):
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        elif ch == sep and depth == 0:
            parts.append(code[start:i])
            start = i + 1
    parts.append(code[start:])
    return parts


def check_spl(text, name):
    errors = []
    code = strip_spl(text)
    if code is None:
        return [f"{name}: unterminated quoted string"]
    depth = []
    for pos, ch in enumerate(code):
        if ch in "([":
            depth.append((ch, pos))
        elif ch in ")]":
            want = "(" if ch == ")" else "["
            if not depth or depth[-1][0] != want:
                return errors + [f"{name}: unmatched '{ch}' at offset {pos}"]
            depth.pop()
    if depth:
        return errors + [f"{name}: unclosed '{depth[-1][0]}' at offset {depth[-1][1]}"]
    segments = split_top_level(code, "|")
    if not segments[0].strip():
        errors.append(f"{name}: query starts with a pipe")
    for seg in segments[1:]:
        m = re.match(r"\s*([A-Za-z_]\w*)", seg)
        if not m:
            errors.append(f"{name}: empty pipeline segment")
            continue
        cmd = m.group(1).lower()
        if cmd not in SPL_COMMANDS:
            errors.append(f"{name}: unknown SPL command '{m.group(1)}'")
        for fn in re.findall(r"([A-Za-z_]\w*)\s*\(", seg):
            if fn.lower() in SPL_KEYWORDS_WITH_PARENS:
                continue
            if fn.lower() not in SPL_FUNCTIONS:
                errors.append(f"{name}: unknown SPL function '{fn}' in '{cmd}' segment")
    return errors


def main():
    queries = {
        "kql": sorted((ROOT / "queries" / "kql").glob("*.kql")),
        "spl": sorted((ROOT / "queries" / "spl").glob("*.spl")),
    }
    errors = []
    for path in queries["kql"]:
        errors += check_kql(path.read_text(), path.relative_to(ROOT).as_posix())
    for path in queries["spl"]:
        errors += check_spl(path.read_text(), path.relative_to(ROOT).as_posix())

    # Self-test: the checks must reject these. If they pass, the harness itself is broken.
    must_fail = [
        ("kql", check_kql("DeviceProcessEvents | where (FileName == 'x'", "selftest-kql-paren")),
        ("kql", check_kql("DeviceProcessEvents | frobnicate FileName", "selftest-kql-operator")),
        ("kql", check_kql("DevicProcessEvents | take 5", "selftest-kql-table")),
        ("spl", check_spl('index=windows EventCode=1 | eval x=mvindexx(a,0)', "selftest-spl-function")),
        ("spl", check_spl('index=windows EventCode=1 | frobnicate x', "selftest-spl-command")),
        ("spl", check_spl('index=windows | stats count BY "host', "selftest-spl-quote")),
    ]
    for kind, errs in must_fail:
        if not errs:
            errors.append(f"self-test: {kind} check accepted a broken query ({errs})")
    must_pass = [
        check_kql("let x = 1; DeviceProcessEvents | where FileName has 'a|b' | take 5", "selftest-ok-kql"),
        check_spl('index=windows EventCode=1 | eval x=coalesce(a,"b") | stats count BY x', "selftest-ok-spl"),
    ]
    for errs in must_pass:
        if errs:
            errors.append(f"self-test: a valid query was rejected: {errs}")

    if errors:
        for e in errors:
            print("FAIL", e)
        print(f"{len(errors)} problem(s)")
        sys.exit(1)
    print(f"PASS: {len(queries['kql'])} KQL and {len(queries['spl'])} SPL queries checked; self-test passed")


if __name__ == "__main__":
    main()
