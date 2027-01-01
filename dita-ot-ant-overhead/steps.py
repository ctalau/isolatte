"""Side-by-side per-pipeline-step seconds: steps.py a.tsv b.tsv ..."""
import sys,os
T=[]
for p in sys.argv[1:]:
    d={}
    for l in open(p):
        t,k,ms,n=l.rstrip('\n').split('\t'); key=t if k=='pipeline' else 'JVM total' if t=='_jvm' else 'all other Ant tasks'
        d[key]=d.get(key,0)+float(ms)/1000
    d['outside tasks (JVM start, build-file parse)']=d['JVM total']-sum(v for k,v in d.items() if k!='JVM total')
    T.append(d)
print(f'{"":46}'+''.join(f'{os.path.basename(p)[:-4][:11]:>12}' for p in sys.argv[1:]))
for k in sorted(T[0],key=lambda k:-T[0][k]): print(f'{k:46}'+''.join(f'{t.get(k,0):12.2f}' for t in T))
