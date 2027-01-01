"""compare.py A B: compare two output trees. HTML ids built from XSLT generate-id() (d12e345) are numbered by
document load order, so they are renumbered by first appearance in each file before comparing. All else is byte-exact."""
import sys,os,re,filecmp
A,B=sys.argv[1:3]
def tree(r): return {os.path.relpath(os.path.join(d,f),r) for d,_,fs in os.walk(r) for f in fs}
def norm(p):
    m={}
    return re.sub(rb'\bd\d+e\d+\b|(?<=_)d\d+e\d+\b',lambda x:m.setdefault(x[0],b'GID%d'%len(m)),open(p,'rb').read())
a,b=tree(A),tree(B); exact=ids=0; bad=[]
for f in sorted(a&b):
    p,q=os.path.join(A,f),os.path.join(B,f)
    if filecmp.cmp(p,q,False): exact+=1
    elif f.endswith('.html') and norm(p)==norm(q): ids+=1
    else: bad.append(f)
print(f'{os.path.basename(B)}: {len(a)} vs {len(b)} files; identical {exact}; generate-id only {ids}; DIFFERENT {len(bad)}; missing {len(a-b)}; extra {len(b-a)}')
for f in bad[:5]+sorted(a-b)[:3]+sorted(b-a)[:3]: print('   ',f)
sys.exit(bool(bad or a!=b))
