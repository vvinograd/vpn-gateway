import io,contextlib
with contextlib.redirect_stdout(io.StringIO()):
    exec(open('t2.py').read())
FAKE['awg_up']=True
pub=[k for k,v in B.wg_state()['peers'].items() if v['name']=='Телефон Ивана'][0]
p=B.wg_state()['peers'][pub]
# storm
conns=[{'id':f'c{i}','metadata':{'host':'ifconfig.me','sourceIP':'192.168.0.90'},'chains':['DIRECT'],'rule':'Match'} for i in range(500)]
n=len(sent); calls.clear()
B.storm_rt['prev']={'ifconfig.me':300}
B.storm_tick(conns)
dels=[c for c in calls if isinstance(c,tuple) and c[2]=='DELETE']
print('deleted',len(dels)); print([x[1]['text'][:500] for x in sent[n:] if x[0]=='sendMessage'])
# storm no growth
n=len(sent); B.storm_tick(conns); print('second same count ->', len(sent)-n, 'msgs')
# svcmon
class FR:
    status=200
    def read(self,n=0): return b''
    def __enter__(self): return self
    def __exit__(self,*a): pass
import urllib.error
def op(req,timeout=10):
    u=req.full_url
    if 'chatgpt' in u: raise urllib.error.HTTPError(u,403,'x',{},None)
    if '91.108.56.130' in u: raise OSError('timed out')
    return FR()
B.proxy_opener=type('O',(),{'open':staticmethod(op)})()
B.svcmon_cfg()['on']=True
for i in range(3): B.svcmon_tick(force=True)
t,kb=press('svm'); print(t)
print([x[1]['text'][:200] for x in sent[-6:] if x[0]=='sendMessage'])
# inc chain
i={'kind':'vpn','diag_ts':time.time(),'ts':time.time()-60,'layers':[B.lay('net',True,'ok'),B.lay('mihomo',True,'ok'),B.lay('server',False,'NL нет ответа')]}
print(B.inc_text(i)[0][:400] if isinstance(B.inc_text(i),tuple) else B.inc_text(i)[:400])
# route_tick awg
FAKE_rules=None
orig=B.run
def r2(cmd,timeout=30,inp=None):
    if cmd[:3]==['ip','rule','show']: return R(0,'100: from all iif wg0 lookup 100\n101: from all iif wg0 prohibit\n')
    return orig(cmd,timeout,inp)
B.run=r2; calls.clear()
B.route_tick(); B.route_tick()
print([c for c in calls if isinstance(c,list) and c[:3]==['ip','rule','add']])
B.run=orig
# expiry disables all
p['expires']=time.time()-10
B.peers_tick({})
print('enabled',p['enabled'], 'vless in cfg', 'vpngw-vless' in open(f'{SB}/etc/mihomo/config.yaml').read(), 'awg', 'Телефон' in open(f'{SB}/etc/amnezia/amneziawg/awg0.conf').read())
# apply_vpn_config with vless failing
p['expires']=None; p['enabled']=True; B.peers_apply()
def r3(cmd,timeout=30,inp=None):
    if '-t' in cmd and 'vpngw-vless' in open(cmd[cmd.index('-f')+1]).read(): return R(1,'listener vless: bad reality')
    return orig(cmd,timeout,inp)
B.run=r3; B.geo_download=lambda: None
B.apply_vpn_config(B.vpn())
print('vless after bad apply', B.state['vless'].get('on'), B.state['vless'].get('err'))
B.run=orig
# tun ping
mt=B.wg_state()['peers']['MTPUB=']
lv={'age':20,'endpoint':'1.2.3.4:1','rx':1,'tx':1}
FAKE['ping_ok']=True; B.tun_ping_tick('MTPUB=',mt,lv); print('ping_seen',mt.get('ping_seen'))
FAKE['ping_ok']=False
n=len(sent)
for k in range(3):
    B.tunping_rt['MTPUB=']['ts']=0; B.tun_ping_tick('MTPUB=',mt,lv)
print([x[1]['text'][:200] for x in sent[n:] if x[0]=='sendMessage'])
