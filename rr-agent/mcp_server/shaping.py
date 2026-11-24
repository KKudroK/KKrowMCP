"""Conservative redaction and bounded, content-addressed evidence envelopes."""
from __future__ import annotations

import hashlib
import json
import re

SENSITIVE = re.compile(r"(?i)(?:token|password|passwd|authorization|cookie|private.?key|api.?key|secret|(?:^|[._-])key(?:$|[._-])|key_bytes|key_hex|key_material|plaintext|decrypted_preview|raw_bytes|payload|buffer|content_hex)")
JWT = re.compile(r"\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b")
ASSIGNMENT = re.compile(r"(?i)\b([A-Za-z0-9_]*(?:password|passwd|token|api[_-]?key|secret)[A-Za-z0-9_]*)\s*[:=]\s*[^\r\n,;]+")
HEADERS = re.compile(r"(?im)\b(authorization|proxy-authorization|cookie|set-cookie)\s*:\s*[^\r\n]+")
PEM = re.compile(r"-----BEGIN [^-]*PRIVATE KEY-----.*?-----END [^-]*PRIVATE KEY-----", re.S)


def canonical(value) -> bytes:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")


def digest(value) -> str:
    return hashlib.sha256(canonical(value)).hexdigest()


def redact(value, roots=(), *, secret_context=False):
    if isinstance(value, dict):
        label = " ".join(str(value.get(k, "")) for k in ("label", "name", "kind", "category", "type"))
        secret = secret_context or bool(SENSITIVE.search(label))
        out = {}
        for k, v in value.items():
            # Preserve secret identity, hash and provenance, never its actual contents.
            safe_metadata = k in {"kind", "category", "type", "name", "label", "id", "secret_id", "token_id", "sha256", "key_sha256", "key_label", "decrypted_status", "decrypted_basis", "evidence", "source", "confidence", "status", "process_key", "object_key", "thread_key", "capture_id", "container_key"}
            safe_metadata = safe_metadata or (k == "payload_hash_verified" and type(v) is bool)
            safe_metadata = safe_metadata or (type(v) in {int,float,bool} and (k.endswith(("_count","_bytes","_length")) or k in {"secrets","session_buffers","tls_buffers","key_objects"}))
            if (SENSITIVE.search(k) and not safe_metadata) or "preview" in k.lower() or k in {"raw_value","raw","raw_data"} or (secret and k in {"value", "text", "bytes", "hex", "data", "preview"}):
                out[k] = "[REDACTED]"
            else:
                out[k] = redact(v, roots, secret_context=secret and k not in {"evidence", "source", "decrypted_basis"})
        return out
    if isinstance(value, list):
        out=[]
        for i,v in enumerate(value):
            previous=value[i-1] if i else None
            secret_argument=isinstance(previous,str) and previous.startswith("-") and (SENSITIVE.search(previous.lstrip("-")) or previous in {"--auth","--credential"})
            out.append("[REDACTED]" if secret_argument else redact(v,roots,secret_context=secret_context))
        return out
    if isinstance(value, str):
        if value[:1] in {"{","["}:
            try:
                return json.dumps(redact(json.loads(value),roots),ensure_ascii=False)
            except (json.JSONDecodeError,RecursionError):
                pass
        text = PEM.sub("[REDACTED PRIVATE KEY]", value)
        text = JWT.sub("[REDACTED JWT]", text)
        text = HEADERS.sub(lambda m:m.group(1)+": [REDACTED]",text)
        text = re.sub(r"(?i)(https?://)[^/@\s]+@",r"\1[REDACTED]@",text)
        text = ASSIGNMENT.sub(lambda m: m.group(1)+"=[REDACTED]", text)
        text = re.sub(r"(?i)\bBearer\s+\S+", "Bearer [REDACTED]", text)
        for root in sorted(map(str, roots), key=len, reverse=True):
            if root:
                text = text.replace(root, "[LOCAL_PATH]").replace(root.replace("\\", "/"), "[LOCAL_PATH]")
        return text
    return value


def bounded(value, budget: int):
    if len(canonical(value)) <= budget:
        return value, False
    if isinstance(value, list):
        kept = []
        for item in value:
            if len(canonical(kept + [item])) > budget:
                break
            kept.append(item)
        if kept:
            return kept, True
    # A structured prefix is explicitly partial, never parsed back as full evidence.
    prefix = canonical(value)[:max(0, budget - 100)].decode("utf-8", errors="ignore")
    return {"partial_json_preview": prefix, "bytes_total":len(canonical(value))}, True


def shape(run_id: str, view: str, data, budget: int, roots=(), selector=None) -> dict:
    raw_hash = digest(data)
    safe = redact(data, roots, secret_context=view == "secrets")
    safe, truncated = bounded(safe, budget)
    scope = {"run_id":run_id,"view":view,"selector":selector or {},"sha256":raw_hash}
    return {"id":"E-"+digest(scope)[:16],"run_id":run_id,"view":view,"selector":selector or {},"data":safe,"sha256":raw_hash,"truncated":truncated,"interpretation":"rrudrok observation; presence does not establish execution or causality"}

