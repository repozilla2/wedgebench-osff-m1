import unittest,copy,tempfile,subprocess,sys,json
from pathlib import Path
from tracecheck import compare,load
from example import examples,base,wire
from adapter_demo import expected,observed,run
class Test(unittest.TestCase):
    def test_examples(self):
        for tag,e,o in examples():
            with self.subTest(tag=tag):
                self.assertEqual(compare(e,o)['result'], 'match' if tag=='good' else 'hold' if tag in ('partial','stale') else 'mismatch')
    def test_controls(self):
        e,o=base();o['events'][0]['at']=4
        self.assertEqual(compare(e,o)['result'],'match')
        for key,value in [('complete',1),('bytes',True),('schema',True),('scenario',''),('events',[])]:
            x=copy.deepcopy(o);x[key]=value
            self.assertEqual(compare(e,x)['result'],'mismatch' if key=='events' else 'hold')
        x=copy.deepcopy(o);x['events'].append(copy.deepcopy(x['events'][-1]))
        self.assertEqual(compare(e,x)['result'],'mismatch')
        x=copy.deepcopy(o);x['events'][1]['at']=1
        self.assertEqual(compare(e,x)['result'],'hold')
    def test_adapter(self):
        self.assertEqual(run(), {"control":(128,0,0),"drop":(0,128,0),"repeat":(0,128,0)})
        self.assertEqual([x['at'] for x in observed([wire])['events']],[8,8,8])
        self.assertEqual([x['latest'] for x in expected([wire[:3],wire[3:5],wire[5:]])['events']],[3,5,8])
        self.assertEqual(compare(expected([wire]),observed([wire[:3],wire[3:]]))['result'],'hold')
        e=expected([wire])
        self.assertEqual(compare(e,observed([wire.replace(b"B!",b"A!")]))["result"],"hold")
    def test_cli(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)
            for tag,e,o in examples():
                (p/'e').write_text(json.dumps(e));(p/'o').write_text(json.dumps(o))
                x=subprocess.run([sys.executable,'-B',str(Path(__file__).with_name('tracecheck.py')),str(p/'e'),str(p/'o')],capture_output=True,text=True)
                result='match' if tag=='good' else 'hold' if tag in ('partial','stale') else 'mismatch'
                self.assertEqual(x.returncode,{'match':0,'hold':2,'mismatch':1}[result])
                self.assertEqual(json.loads(x.stdout)['result'],result)
            (p/'o').write_text('{"schema":1,"schema":2}')
            with self.assertRaises(ValueError):load(p/'o')
if __name__=='__main__':unittest.main()
