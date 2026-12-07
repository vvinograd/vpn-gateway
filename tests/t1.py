from harness import *
import time, threading
open(f'{SB}/etc/os-release','w').write('ID=ubuntu\n')
# x25519 RFC 7748 vector
k=bytes.fromhex('a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4')
u=int.from_bytes(bytes.fromhex('e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c'),'little')
assert B._x25519(k,u).hex()=='c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552'
pr,pu=B.reality_keypair(); assert B.reality_pub(pr)==pu
B.site_via_gateway=lambda h,p:{'rule':'MATCH','payload':'','chains':['NL','AUTO','PROXY'],'code':204,'err':'','ms':120}
B.mode_and_current=lambda:('auto','NL')
t,kb=press('prt'); print(t); print(buttons(kb))
# AWG on
FAKE['awg_installed']=True
B.shutil.which=lambda x: '/usr/bin/'+x
t,kb=press('prt:awg:on'); print(t[:200]); print(buttons(kb))
t,kb=press('prt:awg:on:go'); 
for _ in range(50):
    if not B.proto_rt.get('job'): break
    time.sleep(0.1)
FAKE['awg_up']=True
print(open(f'{SB}/etc/amnezia/amneziawg/awg0.conf').read())
print(sent[-1][1].get('text','')[:300])
# VLESS on
t,kb=press('prt:vl:on'); print(t[:300]); print(buttons(kb))
t,kb=press('prt:vl:on:443:go'); print(t[:1500]); print(buttons(kb))
