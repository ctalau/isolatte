"""Classify jdk.ExecutionSample stacks (output of `jfr print --stack-depth 64`).
Innermost frame that matches a rule decides the category. Frames without line info (Xerces) must be kept."""
import sys,re,collections
ev=open(sys.argv[1]).read().split('jdk.ExecutionSample {')[1:]
RULES=[('Job.getFileInfo scan',r'dost\.util\.Job\.(lambda\$)?getFileInfo'),
('stylesheet compile',r'XsltCompiler\.compile'),
('serialize',r'saxon\.serialize'),
('file I/O',r'^java\.io\.(File|Unix|Random)|^sun\.nio\.(fs|ch)|^java\.nio\.file'),
('catalog resolver',r'org\.xmlresolver'),
('DITA-OT Java filters',r'^org\.dita\.dost|^org\.ditang'),
('XML parse',r'org\.apache\.xerces\.(impl|parsers|util|xni|jaxp)'),
('tree build / DOM',r'saxon\.(tree|event|dom|om)|w3c\.dom|xerces\.dom'),
('XSLT execution',r'net\.sf\.saxon'),
('Ant',r'org\.apache\.tools\.ant')]
cat=collections.Counter();incl=collections.Counter();mod=collections.defaultdict(collections.Counter)
for e in ev:
    st=re.findall(r'^\s{4}([\w.$/<>]+)\(',e,re.M)
    if not st: continue
    full='\n'.join(st); c='other (JDK, class loading)'
    if 'XsltCompiler.compile' in full: c='stylesheet compile'
    else:
        for f in st:
            m=next((n for n,r in RULES if re.search(r,f)),None)
            if m: c=m;break
    cat[c]+=1
    for f in set(x for x in st if x.startswith('org.dita.dost')): incl[f]+=1
    ms=[f for f in st if f.startswith('org.dita.dost') and re.search(r'Module\w*\.execute$',f)]
    mod[ms[-1].split('.')[-2] if ms else '(truncated stack)'][c]+=1
n=sum(cat.values())
print(n,'samples')
for k,v in cat.most_common(): print(f'{k:30}{v:6}{100*v/n:6.1f}%')
print('\nby module')
for m,c in sorted(mod.items(),key=lambda x:-sum(x[1].values()))[:14]: print(f'{m:28}{sum(c.values()):5} ',', '.join(f'{k} {v}' for k,v in c.most_common(5)))
print('\ninclusive, org.dita.dost')
for k,v in incl.most_common(45): print(f'{v:5} {100*v/n:5.1f}% {k}')
