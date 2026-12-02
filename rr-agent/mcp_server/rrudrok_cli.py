"""rrudrok `show` (Schema v13) as JSON, one subprocess per call.

rrudrok 27204e2 (12-02) rebuilt `show` around 43 commands and an rr-agent
JSON profile (RRUDROK_JSON_PROFILE=rr-agent): lists come back as a bare array,
single items as a bare object, pod rows carry node_name and
target_dump_count, and errors also go to stderr as "error [code]: message".

rr-agent keeps three selectors of its own (kind, query, section). COMMANDS
says which rrudrok flag each one becomes for each command. A command that
does not accept a selector never gets it. Global filters (--pod, --node,
--pid) are passed only to commands that list them in
`rrudrok show capabilities --json` (GLOBAL_FILTERS is that list for
27204e2; the service replaces it with the live one, see Service.capabilities).
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import tempfile

PROFILE = "rr-agent"
POSITIONAL = "<positional>"

# rr-agent command -> {selector: rrudrok flag}. section is pod-only and is
# applied by rr-agent itself (rrudrok 27204e2 has no `pod --section`).
COMMANDS = {
    "summary": {}, "nodes": {}, "inputs": {"kind": "--kind"}, "coverage": {"query": "--subsystem"},
    "diagnostics": {"kind": "--severity", "query": "--code"},
    "pods": {"kind": "--state"}, "pod": {"section": None},
    "processes": {"kind": "--lifecycle", "query": "--comm"},
    "threads": {"query": "--syscall"}, "anomalies": {"kind": "--kind"},
    "namespaces": {"kind": "--kind"}, "open-files": {"kind": "--kind", "query": "--path"},
    "files": {"query": "--path"}, "pipes": {},
    "sockets": {"kind": "--protocol", "query": "--ip"}, "conntrack": {"kind": "--protocol", "query": "--ip"},
    "neighbors": {"query": "--ip"}, "buffers": {"kind": "--kind", "query": "--search"},
    "host-accesses": {"kind": "--kind"}, "log": {"query": "--search"},
    "carved": {"kind": "--kind", "query": "--search"},
    "code": {"kind": "--dialect", "query": "--name"}, "flow": {"query": POSITIONAL},
    "goroutines": {"query": "--func"}, "objects": {"kind": "--kind", "query": "--search"},
    "secrets": {"kind": "--kind"}, "sessions": {"kind": "--protocol", "query": "--search"},
    "between": {"kind": "--kind", "query": "--peer"}, "drift": {"kind": "--kind", "query": "--path"},
    "diff": {"kind": "--category", "query": "--stem"}, "indicators": {"kind": "--kind", "query": "--value"},
    "activities": {"kind": "--verb", "query": "--object"}, "timeline": {"kind": "--state"},
    "find": {"query": POSITIONAL},
}
VIEWS = frozenset(COMMANDS)
# `show capabilities --json` global_filters for rrudrok 27204e2 (fallback only).
GLOBAL_FILTERS = {
    "summary": (), "nodes": ("node",), "inputs": ("node",), "coverage": ("node",), "diagnostics": ("node",),
    "pods": ("node", "pod"), "pod": ("node",), "processes": ("node", "pod", "pid"),
    "threads": ("node", "pod", "pid"), "anomalies": ("node", "pod", "pid"), "namespaces": ("node",),
    "open-files": ("node", "pod", "pid"), "files": ("node",), "pipes": ("node",),
    "sockets": ("node", "pod", "pid"), "conntrack": ("node",), "neighbors": ("node",),
    "buffers": ("node", "pod", "pid"), "host-accesses": ("node", "pod", "pid"), "log": ("node",),
    "carved": ("node", "pod"), "code": ("node", "pod", "pid"), "flow": ("node", "pod", "pid"),
    "goroutines": ("node", "pod", "pid"), "objects": ("node", "pod", "pid"), "secrets": ("node", "pod"),
    "sessions": ("node", "pod", "pid"), "between": ("node", "pod"), "drift": ("node", "pod", "pid"),
    "diff": ("node", "pod"), "indicators": ("node", "pod", "pid"), "activities": ("node", "pod"),
    "timeline": ("node", "pod"), "find": ("node", "pod"),
}
CODE_VIEWS = ("summary", "pseudocode", "disasm", "rust-like", "cfg", "calls", "literals", "all")


def selector(value, name="selector") -> str:
    if not isinstance(value,str) or not value or len(value)>512 or value.startswith("-") or any(ord(c)<32 for c in value):
        raise ValueError(f"Invalid {name}")
    return value


def unwrap(value):
    """Without the rr-agent profile rrudrok wraps results: {"schema","items",...} / {"schema","item"}."""
    if isinstance(value,dict) and "schema" in value and ("items" in value or "item" in value):
        return value.get("items",value.get("item"))
    return value


class CLIError(RuntimeError):
    pass


def error_text(raw: str) -> str:
    """The rrudrok error line ("error [code]: message") without the rest of stderr."""
    for line in raw.splitlines():
        if line.startswith("error ["):
            return line.strip()
    return raw.strip()


class RrudrokCLI:
    def __init__(self, executable="rrudrok", *, timeout_s=60, max_bytes=16777216):
        self.executable, self.timeout_s, self.max_bytes = executable, timeout_s, max_bytes
        self.global_filters = dict(GLOBAL_FILTERS)

    def run_json(self,args):
        # Temporary streams avoid unbounded in-memory capture; raw bytes never reach the model.
        env = dict(os.environ, RRUDROK_JSON_PROFILE=PROFILE)
        with tempfile.TemporaryFile() as stdout, tempfile.TemporaryFile() as stderr:
            try:
                p=subprocess.run([self.executable,"--json","--color","never",*map(str,args)],shell=False,stdout=stdout,stderr=stderr,timeout=self.timeout_s,env=env)
            except subprocess.TimeoutExpired as exc:
                raise CLIError("rrudrok query timed out") from exc
            except OSError as exc:
                raise CLIError("rrudrok executable is unavailable; configure paths.rrudrok") from exc
            if stdout.tell()>self.max_bytes:
                raise CLIError("rrudrok JSON exceeds configured raw result limit; narrow the query")
            stdout.seek(0); stderr.seek(0)
            raw=stdout.read(self.max_bytes).decode("utf-8",errors="replace")
            error=stderr.read(4096).decode("utf-8",errors="replace")
            if p.returncode:
                raise CLIError(f"rrudrok exited {p.returncode}: {error_text(error)}")
            try:
                value=json.loads(raw)
            except json.JSONDecodeError as exc:
                raise CLIError("rrudrok returned invalid JSON") from exc
            return unwrap(value)

    def check(self,case_file:Path):
        return self.run_json(["analyze","--case",case_file,"--check-inputs"])

    def capabilities(self) -> dict:
        """`show capabilities`: {schema_version, commands: {name: {global, filters}}}."""
        raw=self.run_json(["show","capabilities"])
        commands={}
        for item in raw.get("commands",[]) if isinstance(raw,dict) else []:
            if isinstance(item,dict) and isinstance(item.get("command"),str):
                commands[item["command"]]={"global":tuple(f.lstrip("-") for f in item.get("global_filters") or [] if isinstance(f,str)),
                                           "filters":tuple(f for f in item.get("command_filters") or [] if isinstance(f,str))}
        return {"schema_version":raw.get("schema_version") if isinstance(raw,dict) else None,"commands":commands}

    def use_capabilities(self,caps:dict):
        for name,item in (caps.get("commands") or {}).items():
            if name in COMMANDS:
                self.global_filters[name]=tuple(item.get("global") or ())

    def _globals(self,args,view,pod,node,pid):
        allowed=self.global_filters.get(view,())
        for key,value in (("pod",pod),("node",node)):
            if value is not None:
                if key not in allowed: raise ValueError(f"show {view} does not take --{key}")
                args += ["--"+key,selector(value,key)]
        if pid is not None:
            if type(pid) is not int or pid<1: raise ValueError("Invalid host PID")
            if "pid" not in allowed: raise ValueError(f"show {view} does not take --pid")
            args += ["--pid",str(pid)]

    def show(self, result_dir:Path, view:str, *, pod=None,kind=None,query=None,section=None,limit=50,offset=0,pid=None,node=None,detail=False,all=False):
        if view not in COMMANDS:
            raise ValueError("Unsupported rrudrok view")
        if type(limit) is not int or not 1<=limit<=1000 or type(offset) is not int or offset<0:
            raise ValueError("Invalid pagination")
        args=["show","--out",str(result_dir),"--limit",str(limit),"--offset",str(offset)]
        if all is True: args.append("--all")  # every row; the service counts and pages them
        if detail: args.append("--detail")
        # `show pod` takes its Pod as the selector only (rrudrok refuses "--pod X pod X").
        self._globals(args,view,None if view=="pod" else pod,node,pid)
        args.append(view)
        flags=COMMANDS[view]
        if view=="pod":
            args.append(selector(pod,"pod"))
        if query is not None:
            if "query" not in flags: raise ValueError("This view does not accept a query")
            if flags["query"]==POSITIONAL: args.append(selector(query,"query"))
            else: args += [flags["query"],selector(query,"query")]
        elif flags.get("query")==POSITIONAL and view=="find":
            raise ValueError("This view requires query")
        if kind is not None:
            if "kind" not in flags: raise ValueError("This view does not support kind")
            args += [flags["kind"],selector(kind,"kind")]
        if section is not None and view!="pod":
            raise ValueError("Only the pod view has sections")
        return self.run_json(args)

    def code_unit(self, result_dir:Path, unit:str, *, view="pseudocode", pod=None, pid=None, node=None):
        """One reconstructed function: `show code <unit_id|name|0xaddr> --view V`."""
        if view not in CODE_VIEWS: raise ValueError("Invalid code view")
        args=["show","--out",str(result_dir)]
        self._globals(args,"code",pod,node,pid)
        args += ["code",selector(unit,"unit"),"--view",view]
        return self.run_json(args)
