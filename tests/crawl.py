exec(open('t2.py').read().replace("print(","(lambda *a,**k:None)("))
import io, contextlib, re as _re
SKIP=_re.compile(r'(dd|:go|del|upd|reboot|restart|rst|apply|heal|fix|clean|forget|:x$|xx|wgt|wgm|sw[a-z]*:|zt:|bk:|os:|gw:|vs:|sub:|adm:|acc|rej|em:test|mon|speed|svm:t|svm:storm|diag:stack|diag:auto|inc:now|incre|prt:.*:(on|off)|wgq|wgf|wgc|:q$|:f$|:new|:a$|srvclean|test|wgepm|wgepc|wgepx|ninc|nmenu|ok$)')
seen=set(); queue=['menu','wg','prt','svm','wgops','diag','status']
errs=[]
buf=io.StringIO()
B.log=lambda *a: buf.write(' '.join(map(str,a))+'\n')
while queue and len(seen)<400:
    d=queue.pop(0)
    if d in seen: continue
    seen.add(d)
    n=len(buf.getvalue())
    try:
        t,kb=press(d)
    except Exception as e:
        errs.append((d,repr(e))); continue
    out=buf.getvalue()[n:]
    if 'Traceback' in out: errs.append((d,out[-600:]))
    for b in buttons(kb):
        if b not in seen and not SKIP.search(b) and b!='noop': queue.append(b)
print(len(seen),'screens'); 
for e in errs: print('ERR',e)
