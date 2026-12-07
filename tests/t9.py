from harness import *
import socket, ssl, subprocess, threading
# самоподписанный сертификат для поддельного почтового сервера — создаём на лету, в репозитории ключей нет
CERT, KEY = f'{SB}/c.pem', f'{SB}/k.pem'
if subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1', '-subj', '/CN=localhost',
                   '-keyout', KEY, '-out', CERT], capture_output=True).returncode:
    print('openssl нет — проверка почты пропущена'); sys.exit(0)
got={'data':b'','dest':None}
def smtp_srv(ls):
    ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); ctx.load_cert_chain(CERT, KEY)
    c,_=ls.accept(); c=ctx.wrap_socket(c,server_side=True); f=c.makefile('rwb')
    def w(x): f.write(x.encode()+b'\r\n'); f.flush()
    w('220 fake')
    while True:
        l=f.readline()
        if not l: break
        cmd=l.decode().strip().upper()
        if cmd.startswith('EHLO'): w('250-fake'); w('250 AUTH PLAIN LOGIN')
        elif cmd.startswith('AUTH'): w('235 ok')
        elif cmd.startswith(('MAIL','RCPT')): w('250 ok')
        elif cmd=='DATA':
            w('354 go')
            while True:
                d=f.readline(); got['data']+=d
                if d in (b'.\r\n',b'.\n'): break
            w('250 queued')
        elif cmd=='QUIT': w('221 bye'); break
        else: w('250 ok')
def socks_srv(ls, target):
    c,_=ls.accept()
    c.recv(3); c.sendall(b'\x05\x00')
    h=c.recv(4); n=c.recv(1)[0]; host=c.recv(n); port=c.recv(2); got['dest']=(host,int.from_bytes(port,'big'))
    u=socket.create_connection(target)
    c.sendall(b'\x05\x00\x00\x01'+b'\x00'*4+b'\x00\x00')
    def pipe(a,b):
        try:
            while True:
                x=a.recv(4096)
                if not x: break
                b.sendall(x)
        except Exception: pass
        try: b.shutdown(socket.SHUT_WR)
        except Exception: pass
    threading.Thread(target=pipe,args=(c,u),daemon=True).start(); pipe(u,c)
s1=socket.socket(); s1.bind(('127.0.0.1',0)); s1.listen(1)
s2=socket.socket(); s2.bind(('127.0.0.1',0)); s2.listen(1)
threading.Thread(target=smtp_srv,args=(s1,),daemon=True).start()
threading.Thread(target=socks_srv,args=(s2,s1.getsockname()),daemon=True).start()
B.PROBE_PORT=s2.getsockname()[1]
uctx=ssl.create_default_context(); uctx.check_hostname=False; uctx.verify_mode=ssl.CERT_NONE
B.ssl.create_default_context=lambda *a,**k: uctx
B.state['email']={'enabled':True,'to':['a@b.ru'],'smtp':{'host':'smtp.invalid','port':465,'user':'u@x.ru','pass':'p'},'last_error':'','kinds':{}}
from email.message import EmailMessage
m=EmailMessage(); m['Subject']='t'; m['From']='u@x.ru'; m['To']='a@b.ru'; m.set_content('Привет')
with B.smtp_connect(B.state['email']['smtp']) as sm: sm.send_message(m)
print('dest', got['dest'], 'via', B.mail_rt['via'], 'bytes', len(got['data']))
t,kb=press('em') if 'em' in B.SCREENS else (None,None)
print([l for l in (t or '').split('\n') if 'VPN' in l])
