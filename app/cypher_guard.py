"""Allow only read-only Cypher.

A first line of defence. BloodHound also keeps mutations off by default
(bhe_enable_cypher_mutations=false); leave it that way.
"""
import re

_SKIP = re.compile(r"""'(?:\\.|[^'\\])*'|"(?:\\.|[^"\\])*"|`[^`]*`|//[^\n]*|/\*.*?\*/""", re.S)
_FORBIDDEN = re.compile(
    r"\b(CREATE|MERGE|DELETE|DETACH|SET|REMOVE|DROP|CALL|LOAD|FOREACH|GRANT|REVOKE|ALTER)\b",
    re.I)
MAX_LENGTH = 5000


def check_read_only(query: str) -> None:
    """Raise ValueError unless the query looks safe to run."""
    if not query or not query.strip():
        raise ValueError("Query is empty")
    if len(query) > MAX_LENGTH:
        raise ValueError(f"Query is longer than {MAX_LENGTH} characters")
    if "\\u" in query.lower():
        raise ValueError("Unicode escapes are not allowed")  # can hide keywords
    bare = _SKIP.sub(" ", query)
    if any(mark in bare for mark in ("'", '"', "`", "/*")):
        raise ValueError("Unclosed quote or comment")
    if not bare.isascii() or "\\" in bare or ";" in bare:
        raise ValueError("Unsupported character outside a string (such as ';')")
    found = _FORBIDDEN.search(bare)
    if found:
        raise ValueError(f"{found[1].upper()} is not allowed: queries must be read-only")
    if not re.match(r"\s*(MATCH|OPTIONAL\s+MATCH)\b", bare, re.I):
        raise ValueError("Query must start with MATCH")
    if not re.search(r"\bRETURN\b", bare, re.I):
        raise ValueError("Query must have a RETURN")
    for part in re.split(r"\bRETURN\b", bare, flags=re.I)[1:]:
        part = re.split(r"\b(?:ORDER\s+BY|SKIP|LIMIT|UNION)\b", part, flags=re.I)[0]
        part = re.sub(r"^\s*DISTINCT\b", "", part, flags=re.I)
        for item in part.split(","):
            if not re.fullmatch(r"\s*(\*|[A-Za-z_]\w*(\s+AS\s+\w+)?)\s*", item, re.I):
                raise ValueError("RETURN paths or nodes (for example RETURN p), not columns "
                                 "or functions: table results cannot become findings")
