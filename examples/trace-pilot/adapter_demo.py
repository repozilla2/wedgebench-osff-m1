"""Demonstrates a test-runner adapter, using an invented line protocol only."""
from example import base,wire
from tracecheck import compare
from itertools import product
import hashlib

def scenario(chunks):
    # Include chunk lengths, not payloads. Stable for each partition.
    return 'toy-recovery-v1-' + '-'.join(str(len(c)) for c in chunks)

def expected(chunks):
    e,_=base()
    e['scenario']=scenario(chunks)
    ends=[];fed=0
    for chunk in chunks:
        fed+=len(chunk);ends.append(fed)
    for event in e['events']:
        event['latest']=next(end for end in ends if end>=event['earliest'])
    return e

def observed(chunks,mutation=None):
    _,o=base()
    data=b"".join(chunks)
    o["input_sha256"]=hashlib.sha256(data).hexdigest()
    o["bytes"]=len(data)
    o["scenario"]=scenario(chunks)
    o['events']=[]
    buf=[];fed=0;bad=False
    for chunk in chunks:
        fed+=len(chunk)
        for byte in chunk:
            buf.append(byte)
            if byte!=10:continue
            line=bytes(buf);buf.clear()
            if line in (b'A!\n',b'B!\n'):
                label=chr(line[0])
                if bad and mutation=='drop':continue
                if bad and mutation=='repeat':label='A'
                o['events'].append(dict(kind='frame',id=label,at=fed))
            else:
                bad=True
                o['events'].append(dict(kind='error',id='bad',at=fed))
    o['complete']=not buf and fed==len(data)
    return o
def partitions(data):
    for bits in product((0,1),repeat=len(data)-1):
        ends=[0]+[i+1 for i,b in enumerate(bits) if b]+[len(data)]
        yield [data[a:b] for a,b in zip(ends,ends[1:])]
def run():
    result={}
    for mode in (None,'drop','repeat'):
        matches=mismatches=holds=0
        for chunks in partitions(wire):
            r=compare(expected(chunks),observed(chunks,mode))['result']
            matches+=r=='match';mismatches+=r=='mismatch';holds+=r=='hold'
        result[mode or 'control']=(matches,mismatches,holds)
    return result
if __name__=='__main__':
    r=run()
    assert r=={'control':(128,0,0),'drop':(0,128,0),'repeat':(0,128,0)}
    print(r)
