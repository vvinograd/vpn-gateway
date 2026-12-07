exec(open('t1.py').read().split("# VLESS on")[0])
import io
t,kb=press('prt:vl:on:443:go')
t,kb=press('wgadd:phone'); t,kb=say('Телефон Ивана'); print(t); print(buttons(kb))
tg_=[b for b in buttons(kb) if b.endswith(':vless:new')][0]
n=len(sent); t,kb=press(tg_); 
for m,p in sent[n:]: print('>>',m,(p.get('text') or p.get('caption') or '')[:400])
cfg=open(f'{SB}/etc/mihomo/config.yaml').read(); print(cfg[cfg.find('listeners'):])
pub=[k for k,v in B.wg_state()['peers'].items() if v['name']=='Телефон Ивана'][0]
print('wg_off', B.wg_state()['peers'][pub].get('wg_off'), 'PUBinwg0', pub in open(f'{SB}/etc/wireguard/wg0.conf').read())
T=B.tag(pub)
t,kb=press(f'wgp:{T}'); print(t); print(buttons(kb))
t,kb=press(f'wgo:{T}:awg'); print(t); print(buttons(kb))
t,kb=press(f'wgo:{T}:awg:a'); print(t[-200:]); print(buttons(kb))
print(open(f'{SB}/etc/amnezia/amneziawg/awg0.conf').read()[-250:])
n=len(sent); press(f'wgo:{T}:awg:f')
for m,p in sent[n:]:
    if m=='sendDocument': print(p['content'].decode())
# fake vless conn
FAKE['conns']=[{'id':'c1','upload':1000,'download':50000,'metadata':{'inboundUser':T,'sourceIP':'85.140.1.2','host':'x.com'},'chains':['NL']}]
B.vless_tick(); FAKE['conns'][0]['download']=150000; B.vless_tick()
print('stats', B.wg_state()['peers'][pub].get('stats'))
B.state['ipops']={'85.140.1.2':['МТС',time.time()],'1.2.3.4':['Ростелеком',time.time()]}
t,kb=press(f'wgp:{T}'); print(t)
t,kb=press(f'wgk:{T}'); print(t)
t,kb=press('wgops'); print(t)
t,kb=press('wg'); print(t)
# disable
t,kb=press(f'wgt:{T}'); cfg=open(f'{SB}/etc/mihomo/config.yaml').read(); print('vless in cfg after disable:', 'vpngw-vless' in cfg, ' awg peer:', 'Телефон' in open(f'{SB}/etc/amnezia/amneziawg/awg0.conf').read())
t,kb=press(f'wgt:{T}'); cfg=open(f'{SB}/etc/mihomo/config.yaml').read(); print('after enable:', 'vpngw-vless' in cfg)
t,kb=press('wgk:'+B.tag('MTPUB=')); print(t)
