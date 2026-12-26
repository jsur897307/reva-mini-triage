"""reva-mini: 50-line binary triage workbench (REVA-style MCP demo)."""
import hashlib, math, json, sys
from collections import Counter
from pathlib import Path

MAGIC = {
    b"\x7fELF": "ELF",
    b"MZ": "PE/Windows",
    b"\xca\xfe\xba\xbe": "Mach-O fat",
    b"\xcf\xfa\xed\xfe": "Mach-O 64",
    b"PK\x03\x04": "ZIP",
    b"\x1f\x8b": "GZIP",
}

def shannon_entropy(data):
    if not data:
        return 0.0
    freq = Counter(data)
    n = len(data)
    return -sum((c / n) * math.log2(c / n) for c in freq.values())

def detect_format(data):
    for sig, name in MAGIC.items():
        if data.startswith(sig):
            return name
    return "unknown"

def extract_strings(data, min_len=6, limit=8):
    out, cur = [], bytearray()
    for b in data:
        if 32 <= b < 127:
            cur.append(b)
        else:
            if len(cur) >= min_len:
                out.append(cur.decode("ascii", "ignore"))
            cur.clear()
            if len(out) >= limit:
                break
    return out

def analyze(path):
    raw = Path(path).read_bytes()
    return {
        "file": Path(path).name,
        "size": len(raw),
        "sha256": hashlib.sha256(raw).hexdigest(),
        "format": detect_format(raw),
        "entropy": round(shannon_entropy(raw), 3),
        "strings": extract_strings(raw),
    }

TOOLS = {"analyze": analyze}

def handle(request):
    fn = TOOLS.get(request.get("tool"))
    if not fn:
        return {"error": "unknown tool: %s" % request.get("tool")}
    return {"result": fn(**request.get("args", {}))}

if __name__ == "__main__":
    target = sys.argv[1] if len(sys.argv) > 1 else __file__
    print(json.dumps(handle({"tool": "analyze", "args": {"path": target}}), indent=2))