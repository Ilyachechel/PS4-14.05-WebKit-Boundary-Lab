#!/usr/bin/env python3
import argparse, json, hashlib
from pathlib import Path
def load(p): return json.loads(Path(p).read_text(encoding="utf-8"))
def main():
 p=argparse.ArgumentParser(); s=p.add_subparsers(dest="cmd",required=True)
 r=s.add_parser("report"); r.add_argument("file")
 c=s.add_parser("compare"); c.add_argument("first"); c.add_argument("second")
 h=s.add_parser("hash"); h.add_argument("file")
 a=p.parse_args()
 if a.cmd=="report":
  d=load(a.file); counts={}
  for x in d.get("checks",[]): counts[x.get("status","UNKNOWN")]=counts.get(x.get("status","UNKNOWN"),0)+1
  out={"created":d.get("created"),"userAgent":d.get("userAgent"),"counts":counts,"checks":d.get("checks",[])}
 elif a.cmd=="compare":
  x,y=load(a.first),load(a.second); X={z["id"]:z for z in x.get("checks",[])}; Y={z["id"]:z for z in y.get("checks",[])}
  out={"changed":[{"id":k,"from":X[k].get("status"),"to":Y[k].get("status")} for k in X.keys()&Y.keys() if X[k].get("status")!=Y[k].get("status")]}
 else:
  h=hashlib.sha256(Path(a.file).read_bytes()).hexdigest(); out={"file":a.file,"sha256":h}
 print(json.dumps(out,ensure_ascii=False,indent=2))
if __name__=="__main__": main()
