import io,contextlib
with contextlib.redirect_stdout(io.StringIO()):
    exec(open('t2.py').read())
FAKE['awg_up']=True
pub=[k for k,v in B.wg_state()['peers'].items() if v['name']=='Телефон Ивана'][0]
B.awg_add(pub)
B.wg_state()['peers'][pub]['expires']=time.time()+30*86400
got=[]
B.send_mail=lambda subj,text,to=None,html_body=None,attachments=(),inline=(): got.append((subj,text,html_body,[a[0] for a in attachments]))
B.proto_mail(pub,'x@y.ru','awg'); B.proto_mail(pub,'x@y.ru','vless')
for g in got:
    print(g[0], g[3]); print(g[1]); print('-----')
open(f'{SB}/mail_awg.html','w').write(got[0][2]); open(f'{SB}/mail_vless.html','w').write(got[1][2])
