#!/usr/bin/env python3
"""Independent OASIS SARIF 2.1.0 schema validation; developer/CI only.
The upstream schema is obtained verbatim and checksum-pinned, not distributed.
Never sends report bytes to any network service; --fetch downloads only the public schema.
"""
import hashlib
import importlib.metadata
import json
from pathlib import Path
import sys
import urllib.request

COMMIT = "1742a253eb654bf8a4ed7c60eaef7412b2c23553"
URL = f"https://raw.githubusercontent.com/oasis-tcs/sarif-spec/{COMMIT}/sarif-2.1/schema/sarif-schema-2.1.0.json"
SHA256 = "c3b4bb2d6093897483348925aaa73af03b3e3f4bd4ca38cef26dcb4212a2682e"
SCHEMA_ID = "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json"
MAX_REPORT = 1_048_576
MAX_SCHEMA = 131_072

def load_json(raw):
    def unique(pairs):
        out = {}
        for k,v in pairs:
            if k in out: raise ValueError("duplicate JSON member")
            out[k] = v
        return out
    return json.loads(raw.decode("utf-8"), object_pairs_hook=unique, parse_constant=lambda _: (_ for _ in ()).throw(ValueError("invalid JSON constant")))

def schema_bytes(path):
    with open(path, "rb") as f:
        data = f.read(MAX_SCHEMA+1)
    if len(data)>MAX_SCHEMA or hashlib.sha256(data).hexdigest()!=SHA256:
        raise ValueError("upstream schema checksum mismatch")
    schema = load_json(data)
    if schema.get("id")!=SCHEMA_ID or schema.get("$schema")!="http://json-schema.org/draft-04/schema#":
        raise ValueError("unsupported upstream schema")
    return schema

def provider():
    from jsonschema import Draft4Validator, FormatChecker
    return Draft4Validator, FormatChecker, importlib.metadata.version("jsonschema")

def main():
    if len(sys.argv)!=3 or sys.argv[1] not in ("--fetch","--check-schema","--schema"):
        raise ValueError("usage: validate-sarif.py --fetch SCHEMA_PATH | --check-schema SCHEMA_PATH | --schema SCHEMA_PATH (SARIF stdin)")
    path = Path(sys.argv[2])
    Validator, Formats, version = provider()
    if sys.argv[1]=="--fetch":
        # Pinned URL only, no user-provided destination host or report data.
        with urllib.request.urlopen(URL, timeout=20) as response:
            raw=response.read(MAX_SCHEMA+1)
        if len(raw)>MAX_SCHEMA or hashlib.sha256(raw).hexdigest()!=SHA256:
            raise ValueError("upstream schema checksum mismatch")
        path.parent.mkdir(parents=True,exist_ok=True)
        with path.open("xb") as f: f.write(raw)
        schema = schema_bytes(path)
        Validator.check_schema(schema)
        print(json.dumps({"marker":"C19_UPSTREAM_SCHEMA_READY","schema_commit":COMMIT,"sha256":SHA256,"validator":"python-jsonschema","validator_version":version}))
        return
    schema=schema_bytes(path)
    if sys.argv[1]=="--check-schema":
        Validator.check_schema(schema)
        print(json.dumps({"marker":"C19_UPSTREAM_SCHEMA_READY","schema_commit":COMMIT,"sha256":SHA256,"validator":"python-jsonschema","validator_version":version}))
        return
    raw=sys.stdin.buffer.read(MAX_REPORT+1)
    if len(raw)>MAX_REPORT: raise ValueError("SARIF size limit")
    value=load_json(raw)
    # The pinned official schema uses only local definition references.
    Validator(schema, format_checker=Formats()).validate(value)
    print(json.dumps({"marker":"C19_OFFICIAL_SARIF_SCHEMA_PASS","schema_sha256":SHA256,"validator_version":version}))
if __name__=="__main__":
    try: main()
    except Exception as exc:
        # Never echo an arbitrary untrusted report or validation value.
        print("C19 SARIF VALIDATION FAILED: "+type(exc).__name__,file=sys.stderr)
        sys.exit(2)
