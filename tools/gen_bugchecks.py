#!/usr/bin/env python3
"""Mechanically convert ntoseye's src/nt/bugchecks/table.rs (the
`bugcheck_descriptor` match) into nt/bugchecks/bugchecks.yaml.

Usage: gen_bugchecks.py <ntoseye-checkout> <output>

The table is tokenized and parsed against the exact shape it has:

    match code {
        0x0000000a => Some(BugcheckDescriptor {
            name: "...",
            description: Some("...") | None,
            arguments: ["...", "...", "...", "..."],
        }),
        ...
        _ => None,
    }

Anything else (another field, a pattern with `|`, a range, a const, a raw
string, an unknown escape, a duplicate code) stops the script with a
non-zero exit instead of being dropped.

Output schema (YAML; every string is double-quoted, with `"`, `\\` and
anything outside printable ASCII escaped):

    count: 379                    # number of descriptors below
    descriptors:
      - code: 0x0000000A          # u32 bugcheck code, YAML hex integer
        name: "IRQL_NOT_LESS_OR_EQUAL"
        description: "..."        # or null for description: None
        arguments:                # always exactly four strings ("" = none)
          - "..."

Descriptors keep the table's order. The output depends only on table.rs.
"""
import re
import sys

SOURCE = "src/nt/bugchecks/table.rs"
ARGUMENT_COUNT = 4


def fail(msg):
    sys.exit(f"gen_bugchecks.py: {msg}")


# ---- tokenizer --------------------------------------------------------------

TOKEN = re.compile(
    r"""
      (?P<ws>\s+)
    | (?P<comment>//[^\n]*)
    | (?P<string>")
    | (?P<int>0x[0-9a-fA-F_]+|[0-9][0-9_]*)
    | (?P<ident>[A-Za-z_][A-Za-z0-9_]*)
    | (?P<arrow>=>)
    | (?P<thinarrow>->)
    | (?P<punct>::|[{}()\[\],:;<>&_])
    """,
    re.X,
)

ESCAPES = {"n": "\n", "r": "\r", "t": "\t", "\\": "\\", "0": "\0", '"': '"', "'": "'"}


def read_string(src, pos):
    """Decode the Rust string literal whose opening quote is at src[pos-1]."""
    out = []
    while True:
        if pos >= len(src):
            fail("unterminated string literal")
        ch = src[pos]
        if ch == '"':
            return "".join(out), pos + 1
        if ch != "\\":
            out.append(ch)
            pos += 1
            continue
        esc = src[pos + 1]
        if esc in ESCAPES:
            out.append(ESCAPES[esc])
            pos += 2
        elif esc == "\n":
            # Line continuation: skip the newline and leading whitespace.
            pos += 2
            while pos < len(src) and src[pos] in " \t\r\n":
                pos += 1
        elif esc == "x":
            out.append(chr(int(src[pos + 2 : pos + 4], 16)))
            pos += 4
        elif esc == "u":
            m = re.match(r"\{([0-9a-fA-F_]{1,6})\}", src[pos + 2 :])
            if not m:
                fail(f"bad \\u escape at offset {pos}")
            out.append(chr(int(m.group(1).replace("_", ""), 16)))
            pos += 2 + m.end()
        else:
            fail(f"unknown escape \\{esc} at offset {pos}")


def tokenize(src):
    tokens = []
    pos = 0
    while pos < len(src):
        m = TOKEN.match(src, pos)
        if not m:
            line = src.count("\n", 0, pos) + 1
            fail(f"unexpected character {src[pos]!r} at line {line}")
        kind = m.lastgroup
        line = src.count("\n", 0, pos) + 1
        if kind == "string":
            value, pos = read_string(src, m.end())
            tokens.append(("string", value, line))
            continue
        pos = m.end()
        if kind in ("ws", "comment"):
            continue
        text = m.group()
        if kind == "punct" and text == "_":
            kind = "ident"
        tokens.append((kind if kind != "punct" else text, text, line))
    return tokens


# ---- parser -----------------------------------------------------------------


class Parser:
    def __init__(self, tokens):
        self.tokens = tokens
        self.i = 0

    def peek(self, offset=0):
        if self.i + offset >= len(self.tokens):
            return ("eof", "", -1)
        return self.tokens[self.i + offset]

    def take(self, kind, text=None):
        tok = self.peek()
        if tok[0] != kind or (text is not None and tok[1] != text):
            want = text if text is not None else kind
            fail(f"line {tok[2]}: expected {want!r}, found {tok[1]!r} ({tok[0]})")
        self.i += 1
        return tok[1]

    def ident(self, text):
        return self.take("ident", text)

    def comma_opt(self):
        if self.peek()[0] == ",":
            self.i += 1

    def descriptor(self):
        self.ident("Some")
        self.take("(")
        self.ident("BugcheckDescriptor")
        self.take("{")
        fields = {}
        while self.peek()[0] != "}":
            field = self.take("ident")
            if field in fields:
                fail(f"line {self.peek()[2]}: duplicate field {field}")
            self.take(":")
            if field == "name":
                fields[field] = self.take("string")
            elif field == "description":
                if self.peek()[1] == "None":
                    self.i += 1
                    fields[field] = None
                else:
                    self.ident("Some")
                    self.take("(")
                    fields[field] = self.take("string")
                    self.comma_opt()
                    self.take(")")
            elif field == "arguments":
                self.take("[")
                args = []
                while self.peek()[0] != "]":
                    args.append(self.take("string"))
                    if self.peek()[0] != "]":
                        self.take(",")
                self.take("]")
                if len(args) != ARGUMENT_COUNT:
                    fail(f"line {self.peek()[2]}: {len(args)} arguments, want {ARGUMENT_COUNT}")
                fields[field] = args
            else:
                fail(f"line {self.peek()[2]}: unknown BugcheckDescriptor field {field!r}")
            self.comma_opt()
        self.take("}")
        self.take(")")
        missing = {"name", "description", "arguments"} - fields.keys()
        if missing:
            fail(f"line {self.peek()[2]}: missing fields {sorted(missing)}")
        return fields

    def table(self):
        # Skip to `fn bugcheck_descriptor(code: u32) -> Option<BugcheckDescriptor> {`.
        while not (self.peek()[0] == "ident" and self.peek()[1] == "fn" and self.peek(1)[1] == "bugcheck_descriptor"):
            if self.peek()[0] == "eof":
                fail("fn bugcheck_descriptor not found")
            self.i += 1
        for kind, text in (("ident", "fn"), ("ident", "bugcheck_descriptor"), ("(", None), ("ident", "code"),
                           (":", None), ("ident", "u32"), (")", None)):
            self.take(kind, text)
        self.take("thinarrow")
        self.ident("Option")
        self.take("<")
        self.ident("BugcheckDescriptor")
        self.take(">")
        self.take("{")
        self.ident("match")
        self.ident("code")
        self.take("{")
        entries = []
        seen = {}
        while True:
            tok = self.peek()
            if tok[0] == "ident" and tok[1] == "_":
                self.i += 1
                self.take("arrow")
                self.ident("None")
                self.comma_opt()
                self.take("}")
                break
            code = int(self.take("int").replace("_", ""), 0)
            if code > 0xFFFFFFFF:
                fail(f"line {tok[2]}: code {code:#x} does not fit in u32")
            if code in seen:
                fail(f"line {tok[2]}: duplicate code {code:#x} (first at line {seen[code]})")
            seen[code] = tok[2]
            self.take("arrow")
            fields = self.descriptor()
            fields["code"] = code
            entries.append(fields)
            self.comma_opt()
        self.take("}")
        return entries


def q(s):
    """A YAML double-quoted scalar: printable ASCII as is, everything else
    escaped (\\uXXXX, or \\UXXXXXXXX outside the BMP; YAML, unlike JSON,
    does not join surrogate pairs)."""
    out = []
    for ch in s:
        c = ord(ch)
        if ch in ('"', "\\"):
            out.append("\\" + ch)
        elif 0x20 <= c < 0x7F:
            out.append(ch)
        elif c <= 0xFFFF:
            out.append(f"\\u{c:04X}")
        else:
            out.append(f"\\U{c:08X}")
    return '"' + "".join(out) + '"'


def main():
    if len(sys.argv) != 3:
        fail("usage: gen_bugchecks.py <ntoseye-checkout> <output>")
    src = open(f"{sys.argv[1]}/{SOURCE}", encoding="utf-8").read()
    # Count independently of the parser, so a parser bug cannot drop entries.
    counted = len(re.findall(r"=>\s*Some\(\s*BugcheckDescriptor\s*\{", src))
    entries = Parser(tokenize(src)).table()
    if len(entries) != counted:
        fail(f"parsed {len(entries)} descriptors but the source has {counted}")

    out = [
        f"# Code generated by tools/gen_bugchecks.py from ntoseye {SOURCE}. DO NOT EDIT.",
        "# Regenerate: python3 tools/gen_bugchecks.py <ntoseye-checkout> nt/bugchecks/bugchecks.yaml",
        f"count: {len(entries)}",
        "descriptors:",
    ]
    for e in entries:
        out.append(f"  - code: 0x{e['code']:08X}")
        out.append(f"    name: {q(e['name'])}")
        out.append(f"    description: {'null' if e['description'] is None else q(e['description'])}")
        out.append("    arguments:")
        for arg in e["arguments"]:
            out.append(f"      - {q(arg)}")
    with open(sys.argv[2], "w", encoding="utf-8", newline="\n") as f:
        f.write("\n".join(out) + "\n")
    print(f"gen_bugchecks.py: wrote {len(entries)} descriptors to {sys.argv[2]}")


if __name__ == "__main__":
    main()
