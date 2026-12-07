import io,contextlib
with contextlib.redirect_stdout(io.StringIO()):
    exec(open('t2.py').read())
FAKE['awg_up']=True
pub=[k for k,v in B.wg_state()['peers'].items() if v['name']=='Телефон Ивана'][0]
p=B.wg_state()['peers'][pub]; p['mail']='ivan@example.ru'
B.awg_add(pub)
B.email_cfg=lambda: {'smtp':{'host':'smtp.x'}}
t,kb=press('wg'); print(buttons(kb))
t,kb=press('wgmm'); print(t); print(buttons(kb))
n=len(sent); B.time.sleep=lambda x: None
t,kb=press(buttons(kb)[0]); print(t[-300:])
print([ (m,x['k'].get('to') if m=='mail' else '') for m,x in sent[n:] if m=='mail'])
print([x['a'][0] for m,x in sent[n:] if m=='mail'])
# vless dest screens
B.vless_scan=lambda: [{'dom':'jitsi.example.net','dest':'10.0.0.5','ms':40,'same':False},{'dom':'shop.example.org','dest':'shop.example.org','ms':30,'same':True}]
t,kb=press('prt'); print(t[-400:])
t,kb=press('prt:vl:scan'); print(t); print(buttons(kb))
t,kb=press('prt:vl:pick:1'); print(t[-300:])
cfg=open(f'{SB}/etc/mihomo/config.yaml').read(); print(cfg[cfg.find('reality'):])
print(B.vless_link(pub))
