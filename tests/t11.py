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
# «ключ у нескольких»: только одновременное использование
cands=[k for k,v in peers.items() if v['enabled'] and v['kind']!='mikrotik']
pub=cands[0]; p=peers[pub]
def ep(pk, ip, ts): B.share_note(pk, peers[pk], {'wg':{'age':5,'endpoint':ip+':1111'}}, now=ts)
n=len(sent); T0=1_800_000_000
# 1) ездит: дом → мобильный → работа → мобильный → дом, 5 сетей за день — не признак
for k,(ip,h_) in enumerate([('1.1.1.5',8),('2.2.2.5',9),('3.3.3.5',10),('2.2.3.5',18),('4.4.4.5',19),('1.1.1.5',20)]):
    for m in range(0,60,1): ep(pub, ip, T0+h_*3600+m*60)
# 2) слабый Wi-Fi дома: 12 раз туда-обратно, но только в одном часе — не признак
for m in range(24): ep(pub, '1.1.1.5' if m%2 else '2.2.2.5', T0+22*3600+m*60)
assert not p.get('shared'), p.get('shared')
# 3) двое одновременно: каждую минуту прыгает 2 часа подряд — признак
pub2=cands[1]
for m in range(120): ep(pub2, '1.1.1.5' if m%2 else '5.6.7.8', T0+m*60)
assert peers[pub2].get('shared'), 'двое одновременно не замечены'
# 4) VLESS: старое соединение висит после смены сети — несколько замеров не признак; час одновременного трафика — признак
pub3=cands[2]; peers[pub3]['vless']={'on':True}
for t in range(5): B.share_vless({pub3:{'1.1.1.5','2.2.2.5'}}, now=T0+t*10)
assert not peers[pub3].get('shared')
for t in range(400): B.share_vless({pub3:{'1.1.1.5','2.2.2.5'}}, now=T0+t*10)
assert peers[pub3].get('shared'), 'VLESS одновременно не замечен'
print([x[1]['text'][:300] for x in sent[n:] if x[0]=='sendMessage'])
pub=pub2
t,kb=press(f'wgp:{B.tag(pub)}'); print([l for l in t.split(chr(10)) if 'несколько' in l])
t,kb=press('wg'); print([l for l in t.split(chr(10)) if '👥 ключ' in l][:2])
