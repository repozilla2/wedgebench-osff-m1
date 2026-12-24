"""All data are invented. Generate local fixtures and compare outcomes."""
import hashlib,json,copy
from pathlib import Path
from tracecheck import compare

wire=b'A!\n?\nB!\n'
def base():
    common={"schema":1,"scenario":"toy-recovery-v1","input_sha256":hashlib.sha256(wire).hexdigest(),"bytes":len(wire)}
    # Labels are opaque IDs. This example permits delivery on a chunk boundary.
    e={**common,"events":[{"kind":"frame","id":"A","earliest":3,"latest":4},{"kind":"error","id":"bad","earliest":5,"latest":6},{"kind":"frame","id":"B","earliest":8,"latest":8}]}
    o={**common,"complete":True,"crash":False,"stall":False,"events":[{"kind":"frame","id":"A","at":3},{"kind":"error","id":"bad","at":5},{"kind":"frame","id":"B","at":8}]}
    return e,o
def examples():
    e,o=base()
    for tag in ['good','lost','duplicate','late','ordered_wrong','stall','crash_partial','partial','stale']:
        x=copy.deepcopy(o)
        if tag=='lost':x['events'].pop()
        if tag=='duplicate':x['events'][2]['id']='A'
        if tag=='late':x['events'][0]['at']=5
        if tag=='ordered_wrong':x['events'][0]['id'],x['events'][2]['id']=x['events'][2]['id'],x['events'][0]['id']
        if tag=='stall':x['stall']=True
        if tag=='crash_partial':x['crash']=True;x['complete']=False
        if tag=='partial':x['complete']=False
        if tag=='stale':x['input_sha256']='0'*64
        yield tag,e,x
if __name__=='__main__':
    directory=Path('fixtures')
    directory.mkdir(exist_ok=True)
    for tag,e,o in examples():
        (directory/'expect.json').write_text(json.dumps(e,indent=2)+'\n')
        (directory/(tag+'.json')).write_text(json.dumps(o,indent=2)+'\n')
        print(tag,compare(e,o))
