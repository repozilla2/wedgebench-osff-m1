"""Local event trace comparator. No model, telemetry, external dependency or device access."""
import argparse
import json
import re

LIMIT=1_048_576
MAX_EVENTS=4096

def load(path):
    def unique(pairs):
        d={}
        for k,v in pairs:
            if k in d:raise ValueError("duplicate JSON key")
            d[k]=v
        return d
    with open(path,"rb") as stream:
        data=stream.read(LIMIT+1)
    if len(data)>LIMIT:raise ValueError("file too large")
    return json.loads(data,object_pairs_hook=unique,parse_constant=lambda _: (_ for _ in ()).throw(ValueError("non-finite number")))

def ident(x):
    return type(x) is str and 0<len(x)<=128 and x.isprintable() and bool(x.strip())
def count(x):
    return type(x) is int and 0<=x<=2**31-1
def contract(doc,full):
    if type(doc) is not dict:raise ValueError("object required")
    keys={"schema","scenario","input_sha256","bytes","events"}
    if full:keys|={"complete","crash","stall"}
    if set(doc)!=keys or type(doc["schema"]) is not int or doc["schema"]!=1 or not ident(doc["scenario"]):
        raise ValueError("unsupported schema or missing field")
    if type(doc["input_sha256"]) is not str or not re.fullmatch("[0-9a-f]{64}",doc["input_sha256"]):
        raise ValueError("input digest required")
    if not count(doc["bytes"]) or type(doc["events"]) is not list or len(doc["events"])>MAX_EVENTS:
        raise ValueError("invalid byte or event count")
    if full and any(type(doc[k]) is not bool for k in ("complete","crash","stall")):raise ValueError("strict status flags required")
    prev=0
    for item in doc["events"]:
        shape={"kind","id","at"} if full else {"kind","id","earliest","latest"}
        if type(item) is not dict or set(item)!=shape or not ident(item["kind"]) or not ident(item["id"]):raise ValueError("invalid event")
        a,b=(item["at"],item["at"]) if full else (item["earliest"],item["latest"])
        if not (count(a) and count(b) and 0<=a<=b<=doc["bytes"] and a>=prev):
            raise ValueError("invalid event offset")
        prev=a
    return doc
def compare(expected,observed):
    try:
        e,o=contract(expected,False),contract(observed,True)
    except ValueError as ex:return {"result":"hold","reason":str(ex)}
    for k in ("scenario","input_sha256","bytes"):
        if e[k]!=o[k]:return {"result":"hold","reason":"different "+k}
    if o["crash"] or o["stall"]:return {"result":"mismatch","reason":"reported crash or stall"}
    if not o["complete"]:return {"result":"hold","reason":"incomplete trace"}
    for i,(a,b) in enumerate(zip(e["events"],o["events"])):
        if a["kind"]!=b["kind"] or a["id"]!=b["id"]:
            return {"result":"mismatch","reason":"identity or order","event_index":i}
        if not a["earliest"]<=b["at"]<=a["latest"]:
            return {"result":"mismatch","reason":"delivery outside window","event_index":i}
    if len(e["events"])!=len(o["events"]):
        return {"result":"mismatch","reason":"extra or missing event","event_index":min(len(e["events"]),len(o["events"]))}
    return {"result":"match","events":len(e["events"]),"scope":"supplied trace only"}

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("expected")
    p.add_argument("observed")
    args=p.parse_args()
    try:r=compare(load(args.expected),load(args.observed))
    except (OSError,ValueError,UnicodeError,RecursionError) as ex:r={"result":"hold","reason":type(ex).__name__}
    print(json.dumps(r,sort_keys=True))
    return {"match":0,"mismatch":1,"hold":2}[r["result"]]
if __name__=="__main__":raise SystemExit(main())
