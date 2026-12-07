import io,contextlib
with contextlib.redirect_stdout(io.StringIO()):
    exec(open('t2.py').read())
pub=[k for k,v in B.wg_state()['peers'].items() if v['name']=='Телефон Ивана'][0]; T=B.tag(pub)
B.state['ipops']={'85.140.1.2':['МТС',time.time()]}
SS={'out':''}
orig=B.run
def r(cmd,timeout=30,inp=None):
    if cmd[:2]==['ss','-Hnti']: return R(0,SS['out'])
    if cmd[:1]==['ss']: return R(0,'LISTEN 0 4096 *:443 *:* users:(("mihomo",pid=1,fd=3))')
    return orig(cmd,timeout,inp)
B.run=r
def sock(port,acked,unacked,lastack):
    return (f'0      0      192.168.0.90:443     [::ffff:85.140.1.2]:{port}\n'
            f'\t cubic wscale:7,7 rto:204 rtt:1.5/0.75 mss:1448 bytes_sent:30000 bytes_acked:{acked} bytes_received:500 lastsnd:100 lastrcv:100 lastack:{lastack} unacked:{unacked} retrans:0/2\n')
def conn(port,down):
    return {'id':f'c{port}','upload':500,'download':down,'metadata':{'inboundUser':T,'sourceIP':'85.140.1.2','sourcePort':str(port),'host':'instagram.com'}}
# round 1: 30 good conns + 25 stalled
SS['out']=''.join(sock(1000+i,50000,0,100) for i in range(30))+''.join(sock(2000+i,16000,12,15000) for i in range(25))
FAKE['conns']=[conn(1000+i,50000) for i in range(30)]+[conn(2000+i,16000) for i in range(25)]
B.vless_tick(); 
FAKE['conns']=[c|{'download':c['download']+20000} for c in FAKE['conns']]
B.vless_tick()
SS['out']=''; FAKE['conns']=[]
n=len(sent); B.vlq_rt['alert_ts']=0; B.vless_tick()
print(B.vlq_stats('peer',pub,3600), B.vlq_stats('op','МТС',3600))
print([x[1]['text'][:300] for x in sent[n:] if x[0]=='sendMessage'])
t,kb=press(f'wgo:{T}:vless'); print(t)
t,kb=press('wgops'); print(t[-500:])
t,kb=press('prt'); print(t[-600:])
