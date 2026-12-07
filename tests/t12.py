from harness import *
import threading, json as J
os.makedirs(os.path.dirname(B.BK_KEY), exist_ok=True)
open(B.BK_KEY,'w').write('superpass123')
os.makedirs(os.path.dirname(B.INSTALLER), exist_ok=True); open(B.INSTALLER,'w').write('#!/bin/bash\necho hi\n')
B.state.setdefault('nodes',{})['n1']={'v':2,'name':'zapret','host':'198.51.100.20','port':22,'paired':True,'err':''}
class FakeLink:
    def __init__(s): s.info={}; s.since=time.time(); s.synced=None
    def send(s,obj):
        if obj.get('t')=='bkreq':
            path,man=B.bk_make(obj['pw'],why='для главного бота')
            data=open(path,'rb').read()
            msg={'t':'bkdata','id':obj['id'],'name':os.path.basename(path),'b64':B.base64.b64encode(data).decode(),'man':man}
            def deliver():
                time.sleep(0.2); slot=B.node_bk_wait.get(msg['id'])
                if slot: slot[1]=msg; slot[0].set()
            threading.Thread(target=deliver).start()
    def close(s): pass
B.links['n1']=FakeLink()
t,kb=press('gw:n:n1'); print(t); print(buttons(kb))
t,kb=press('gw:bk:n1'); print(t.split(chr(10))[-1])
print(B.node_bk_list('n1'))
# migration
cmds=[]
def fake_ssh(vs, command, auth=None, inp=None, timeout=90, on_line=None, **kw):
    cmds.append(command[:120])
    if 'id -u' in command: return 0,'0\nubuntu 24.04\nx86_64\n',''
    if 'installed' in command: return 0,'0\n',''
    if '--restore-auto' in command:
        assert inp=='superpass123\n'
        for l in ['== Устанавливаю пакеты','== Восстанавливаю файлы…','== Готово']: on_line and on_line(l)
        return 0,'== Готово\n',''
    if 'systemctl is-active' in command: return 0,'active active active \n51920\nsmtp465 closed\nsmtp587 closed\nvpn 204\nStatus: inactive\n',''
    return 0,'',''
B.ssh_exec=fake_ssh
t,kb=press('gw:mv:n1'); print(t[:300])
t,kb=say('root@203.0.113.50')
print(t[:200])
n=len(sent)
B.handle_message({'from':{'id':100,'first_name':'O'},'chat':{'id':100,'type':'private'},'text':'Pa$$w0rd','message_id':99})
print([m for m,p in sent[n:]])
print([p.get('text','')[:200] for m,p in sent[n:] if m=='sendMessage'])
B.gw_online=lambda nid: True
B.gw_ensure_connectors=lambda: None
t,kb=press('gw:mvgo:n1')
for _ in range(50):
    if B.mv_rt['n1'].get('done'): break
    time.sleep(0.2)
print([p.get('text','') for m,p in sent if m=='editMessageText'][-1])
print(B.gw_nodes()['n1']['host'], B.mv_rt['n1']['ctx']['auth'])
print(cmds)
assert B.gw_nodes()['n1']['host'] == '203.0.113.50' and B.gw_nodes()['n1']['port'] == 22
assert B.mv_rt['n1']['ctx']['auth'] is None, 'пароль должен стираться после переезда'
assert any('--restore-auto' in c for c in cmds)
assert len(B.node_bk_list('n1')) == 2   # ручная + свежая перед переездом
