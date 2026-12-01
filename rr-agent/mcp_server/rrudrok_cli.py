from __future__ import annotations

import json
from pathlib import Path
import subprocess
import tempfile

VIEWS = frozenset("summary nodes pods diff pod attack between chains sessions drift secrets timeline processes process net files objects goroutines code find requests control-sockets share-host fds threads vfs slab printk".split())
KINDS = {"drift", "secrets", "chains", "timeline", "share-host"}
QUERIES = {"secrets", "objects", "goroutines", "code", "find", "drift", "files", "process"}
SECTIONS = frozenset("boundary slab tree tty runtime net vfs gaps chains secrets sessions drift control share-host host-access api".split()) | {f"{i:02d}" for i in range(1,17)}


def selector(value, name="selector") -> str:
    if not isinstance(value,str) or not value or len(value)>512 or value.startswith("-") or any(ord(c)<32 for c in value):
        raise ValueError(f"Invalid {name}")
    return value


class CLIError(RuntimeError):
    pass


class RrudrokCLI:
    def __init__(self, executable="rrudrok", *, timeout_s=60, max_bytes=16777216):
        self.executable, self.timeout_s, self.max_bytes = executable, timeout_s, max_bytes

    def run_json(self,args):
        # Temporary streams avoid unbounded in-memory capture; raw bytes never reach the model.
        with tempfile.TemporaryFile() as stdout, tempfile.TemporaryFile() as stderr:
            try:
                p=subprocess.run([self.executable,"--json","--color","never",*map(str,args)],shell=False,stdout=stdout,stderr=stderr,timeout=self.timeout_s)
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
                raise CLIError(f"rrudrok exited {p.returncode}: {error}")
            try:
                return json.loads(raw)
            except json.JSONDecodeError as exc:
                raise CLIError("rrudrok returned invalid JSON") from exc

    def check(self,case_file:Path):
        return self.run_json(["analyze","--case",case_file,"--check-inputs"])

    def show(self, result_dir:Path, view:str, *, pod=None,kind=None,query=None,section=None,limit=50,offset=0,pid=None,node=None,left=None,right=None,namespace=None,detail=False,all=False):
        if view not in VIEWS:
            raise ValueError("Unsupported rrudrok view")
        if type(limit) is not int or not 1<=limit<=1000 or type(offset) is not int or offset<0:
            raise ValueError("Invalid pagination")
        args=["show","--out",str(result_dir),"--limit",str(limit),"--offset",str(offset)]
        if all is True: args.append("--all")  # every row; the service counts and pages them
        # `show pod` takes its Pod as the selector only: rrudrok 1.0.1 refuses
        # "--pod X pod X" ("Specify the Pod once"; 12-01 RS01, every Pod question failed).
        for key,value in (("pod",None if view=="pod" else pod),("node",node)):
            if value is not None: args += ["--"+key,selector(value,key)]
        if pid is not None:
            if type(pid) is not int or pid<1: raise ValueError("Invalid host PID")
            args += ["--pid",str(pid)]
        if detail or view=="summary": args.append("--detail")
        args.append(view)
        if view=="pod":
            args.append(selector(pod,"pod"))
        if view=="diff":
            if right and not left: raise ValueError("A target requires an explicit baseline")
            if left: args.append(selector(left))
            if right: args.append(selector(right))
            if namespace: args += ["--namespace",selector(namespace)]
        if query is not None:
            if view not in QUERIES: raise ValueError("This view does not accept a query")
            args.append(selector(query,"query"))
        elif view in {"process","find"}:
            raise ValueError("This view requires query")
        if kind is not None:
            if view not in KINDS: raise ValueError("This view does not support kind")
            args += ["--kind",selector(kind,"kind")]
        if section is not None:
            sections=section.split(",") if isinstance(section,str) else section
            if view!="pod" or not isinstance(sections,list) or not sections or any(s not in SECTIONS for s in sections):
                raise ValueError("Invalid pod section")
            args += ["--section",",".join(sections)]
        return self.run_json(args)
