#!/usr/bin/env python3
"""Offline analyzer for PS4 14.05 WebKit Boundary Lab. Standard library only."""
import argparse, hashlib, json, zipfile, tempfile
from pathlib import Path

def sha_file(p):
    h=hashlib.sha256()
    with open(p,"rb") as f:
        for chunk in iter(lambda:f.read(1024*1024),b""): h.update(chunk)
    return h.hexdigest()

def load_json(p): return json.loads(Path(p).read_text(encoding="utf-8"))
def report(path):
    d=load_json(path); checks=d.get("checks",[]); counts={}
    for c in checks: counts[c.get("status","UNKNOWN")]=counts.get(c.get("status","UNKNOWN"),0)+1
    return {"file":str(path),"created":d.get("created"),"firmwareTarget":d.get("firmwareTarget"),
            "userAgent":d.get("userAgent"),"counts":counts,"checks":checks,
            "warning":"Browser observations do not prove process-level sandbox escape."}
def compare_reports(a,b):
    x,y=load_json(a),load_json(b); mx={c["id"]:c for c in x.get("checks",[])}; my={c["id"]:c for c in y.get("checks",[])}
    return {"first":str(a),"second":str(b),"status_changes":[{"id":k,"from":mx[k].get("status"),"to":my[k].get("status")} for k in sorted(mx.keys()&my.keys()) if mx[k].get("status")!=my[k].get("status")],
            "added":sorted(my.keys()-mx.keys()),"removed":sorted(mx.keys()-my.keys()),
            "warning":"A status change is an observation to investigate, not proof of vulnerability."}
def inventory(root):
    root=Path(root); return {p.relative_to(root).as_posix():sha_file(p) for p in root.rglob("*") if p.is_file()}
def diff_dirs(a,b):
    x,y=inventory(a),inventory(b); common=x.keys()&y.keys()
    return {"counts":{"old":len(x),"new":len(y),"unchanged":sum(x[k]==y[k] for k in common),"changed":sum(x[k]!=y[k] for k in common),"added":len(y.keys()-x.keys()),"removed":len(x.keys()-y.keys())},
            "changed_files":sorted(k for k in common if x[k]!=y[k]),"added_files":sorted(y.keys()-x.keys()),"removed_files":sorted(x.keys()-y.keys()),
            "warning":"Hash differences do not explain semantic changes or prove exploitability."}
def write(obj,out=None):
    s=json.dumps(obj,ensure_ascii=False,indent=2)
    if out: Path(out).write_text(s,encoding="utf-8"); print("Saved:",out)
    else: print(s)
def main():
    p=argparse.ArgumentParser(description="PS4 WebKit Boundary Lab offline analyzer"); sp=p.add_subparsers(dest="cmd",required=True)
    for name in ("report",):
        q=sp.add_parser(name); q.add_argument("json_file"); q.add_argument("-o","--output")
    q=sp.add_parser("compare-reports"); q.add_argument("first"); q.add_argument("second"); q.add_argument("-o","--output")
    q=sp.add_parser("diff"); q.add_argument("old_dir"); q.add_argument("new_dir"); q.add_argument("-o","--output")
    q=sp.add_parser("zip-diff"); q.add_argument("old_zip"); q.add_argument("new_zip"); q.add_argument("-o","--output")
    q=sp.add_parser("hash"); q.add_argument("path")
    a=p.parse_args()
    if a.cmd=="report": result=report(a.json_file)
    elif a.cmd=="compare-reports": result=compare_reports(a.first,a.second)
    elif a.cmd=="diff": result=diff_dirs(a.old_dir,a.new_dir)
    elif a.cmd=="hash": result={"path":a.path,"sha256":sha_file(a.path)}
    else:
        with tempfile.TemporaryDirectory() as t:
            x,y=Path(t)/"old",Path(t)/"new"; x.mkdir(); y.mkdir()
            with zipfile.ZipFile(a.old_zip) as z: z.extractall(x)
            with zipfile.ZipFile(a.new_zip) as z: z.extractall(y)
            result=diff_dirs(x,y)
    write(result,getattr(a,"output",None))
if __name__=="__main__": main()
