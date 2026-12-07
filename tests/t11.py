import io,contextlib
with contextlib.redirect_stdout(io.StringIO()):
    exec(open('t2.py').read())
import time as T
peers=B.wg_state()['peers']
# add many peers
for i in range(20):
    t,kb=press('wgadd:phone'); say(f'Тест {i}')
    if B.awg_on() or B.vless_on():
        pass
print(len(peers))
t,kb=press('wg'); print(t.count('\n'), [b for b in buttons(kb) if 'wg:' in b or b in('wgfind','wgidle')])
t,kb=press('wgfind'); t,kb=say('тест 1'); print(t[:200]); 
t,kb=press('wgfind'); t,kb=say('Телефон Ивана'); print(t[:80])
# idle: make old peers
old=T.time()-90*86400
for pub,p in list(peers.items())[:6]:
    p['created']=old; p['stats']={}; p['eps']={}
t,kb=press('wgidle'); print(t); print(buttons(kb))
t,kb=press('wgidle:30:off'); print(t[:120]); print(buttons(kb))
t,kb=press('wgidle:30:offgo'); print(t[-120:])
print(sum(1 for p in peers.values() if p.get('off_reason')=='idle'))
# shared: flapping
pub=[k for k,v in peers.items() if v['enabled'] and v['kind']!='mikrotik'][0]; p=peers[pub]
n=len(sent)
for i in range(14):
    B.share_note(pub,p,{'wg':{'age':5,'endpoint':('1.2.3.4' if i%2 else '5.6.7.8')+':1111'}})
print([x[1]['text'][:200] for x in sent[n:] if x[0]=='sendMessage'])
t,kb=press(f'wgp:{B.tag(pub)}'); print([l for l in t.split(chr(10)) if 'несколько' in l])
t,kb=press('wg'); print([l for l in t.split(chr(10)) if '👥 ключ' in l][:2])
