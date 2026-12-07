import io,contextlib
with contextlib.redirect_stdout(io.StringIO()):
    exec(open('t2.py').read())
FAKE['awg_up']=True
c=B.block_cfg(); slot=B.block_slot()
c['base']={'all':{slot:[20.0,30]}, 'wg':{slot:[15.0,30]}, 'vless':{slot:[3.0,30]}, 'wg|МТС':{slot:[8.0,30]}}
B.online_groups=lambda: {'all':4,'wg':1,'vless':3,'awg':0}
n=len(sent); B.block_tick(); B.block_tick()
print([x[1]['text'] for x in sent[n:] if x[0]=='sendMessage'])
print('alert', list(c['alert']))
B.online_groups=lambda: {'all':19,'wg':14,'vless':3,'wg|МТС':8}
n=len(sent); B.block_tick()
print([x[1]['text'][:300] for x in sent[n:] if x[0]=='sendMessage'])
# wg only cut
c['alert']={}
B.online_groups=lambda: {'all':12,'wg':1,'vless':3,'awg':0}
c['base']['all'][slot]=[14.0,30]
n=len(sent); B.block_tick(); B.block_tick()
print([x[1]['text'] for x in sent[n:] if x[0]=='sendMessage'])
# check-host
def ch_get(path, timeout=15):
    if path.startswith('/nodes'): return {'nodes':{'ru1.node.check-host.net':{'location':['ru','Russia','Moscow']},'ru2.node.check-host.net':{'location':['ru','Russia','SPb']},'de1.node.check-host.net':{'location':['de','Germany','F']}}}
    if path.startswith('/check-tcp'): return {'ok':1,'request_id':'abc'}
    return {'ru1.node.check-host.net':[{'error':'Connection timed out'}],'ru2.node.check-host.net':[{'error':'Connection timed out'}],'de1.node.check-host.net':[{'time':0.05,'address':'1.2.3.4'}]}
B.ch_get=ch_get; B.time.sleep=lambda x: None
B.lan_ip=lambda: '198.51.100.30'
B.port_busy=lambda port, proto='tcp': 'sshd' if port==22 else 'mihomo'
n=len(sent)
B.ch_tick(force=True); B.ch_tick(force=True)
print(B.block_cfg()['ext_res']['verdict'])
print([x[1]['text'] for x in sent[n:] if x[0]=='sendMessage'])
t,kb=press('blk'); print(t); print(buttons(kb))
