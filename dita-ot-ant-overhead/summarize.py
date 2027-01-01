"""summarize.py runs.tsv: median [min-max] wall and CPU seconds per configuration (label = config.round)."""
import sys,collections,statistics as s
d=collections.OrderedDict()
for l in open(sys.argv[1]):
    f=l.rstrip('\n').split('\t')
    if f[4]!='rc=0': print('FAILED',l)
    d.setdefault(f[0].rsplit('.',1)[0],[]).append((float(f[1]),float(f[2])+float(f[3])))
b=None
for k,v in d.items():
    w=[x[0] for x in v]; m=s.median(w); b=b or m
    print(f'{k:16} n={len(w)}  wall {m:5.1f} [{min(w):.1f}-{max(w):.1f}]  cpu {s.median([x[1] for x in v]):5.1f}  {b/m:4.2f}x  {100*(m-b)/b:+.0f}%')
