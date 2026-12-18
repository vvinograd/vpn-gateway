from harness import *
# Веб-панель: пароль, второй фактор, подбор пароля, сеансы, CSRF, Host, заголовки безопасности, экранирование
import http.client, importlib.util, socket, ssl as SSL, subprocess, urllib.parse

# --- пароль и TOTP ---
assert B.pw_problem('короткий') and B.pw_problem('aaaaaaaaaaaa') and B.pw_problem('1234567890')
assert not B.pw_problem('лошадь-батарея-скрепка')
hsh = B.pw_hash('лошадь-батарея-скрепка')
assert B.pw_check('лошадь-батарея-скрепка', hsh) and not B.pw_check('лошадь-батарея-скрепкА', hsh)
assert not B.pw_check('x', 'мусор') and not B.pw_check('x', '')
rfc = 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ'           # RFC 6238: «12345678901234567890», T=59 → …287082
assert B.totp_at(rfc, 1) == '287082', B.totp_at(rfc, 1)
B.panel_rt['totp_last'] = 0
assert B.totp_check(rfc, '287082', now=59) and not B.totp_check(rfc, '287082', now=59), 'повтор кода принят'
for ip, ok in (('192.168.0.5', True), ('10.90.10.7', True), ('127.0.0.1', True), ('100.64.1.1', True),
               ('8.8.8.8', False), ('77.88.8.8', False), ('0.0.0.0', False), ('::ffff:192.168.1.2', True), ('мусор', False)):
    assert B.panel_ip_ok(ip) == ok, ip

# внутренние адреса: локальная сеть и VPN — да; публичный, TUN mihomo и docker — нет
real_run = B.run
B.run = lambda cmd, *a, **k: (R(0, """1: lo    inet 127.0.0.1/8 scope host lo
2: ens3    inet 192.168.0.90/24 brd 192.168.0.255 scope global ens3
3: ens4    inet 77.88.8.8/24 scope global ens4
4: wg0    inet 10.90.10.1/24 scope global wg0
5: mihomo    inet 198.18.0.1/30 scope global mihomo
6: docker0    inet 172.17.0.1/16 scope global docker0
""") if cmd[:3] == ['ip', '-4', '-o'] else real_run(cmd, *a, **k))
assert B.panel_binds() == ['127.0.0.1', '192.168.0.90', '10.90.10.1'], B.panel_binds()
t, kb = press('pnl'); assert 'https://192.168.0.90:8444' in t and 'https://10.90.10.1:8444' in t and '77.88' not in t
B.run = real_run

# --- экран в боте: пароль задаётся и сообщение удаляется ---
t, kb = press('pnl'); assert 'не задан' in t and 'pnl:pw' in buttons(kb)
assert 'Будет открываться по адресам' in t and 'ssh -L 8444:127.0.0.1:8444' in t, t
press('pnl:pw'); n = len(sent)
t, kb = say('корот'); assert 'Не подходит' in t and 'pw' not in B.panel_cfg()
assert any(m == 'deleteMessage' for m, _ in sent[n:]), 'сообщение с паролем не удалено'
press('pnl:pw'); t, kb = say('Очень-Длинный пароль 42')
assert 'сохранён' in t and B.pw_check('Очень-Длинный пароль 42', B.panel_cfg()['pw'])
assert 'Длинный' not in json.dumps(B.state, ensure_ascii=False), 'пароль попал в состояние открытым текстом'

# --- сервер панели на 127.0.0.1 со своим сертификатом ---
crt, key = os.path.join(SB, 'p.crt'), os.path.join(SB, 'p.key')
subprocess.run(['openssl', 'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1', '-nodes',
                '-days', '1', '-subj', '/CN=t', '-keyout', key, '-out', crt], check=True, capture_output=True)
B.PANEL_CERT, B.PANEL_KEY = crt, key
s0 = socket.socket(); s0.bind(('127.0.0.1', 0)); port = s0.getsockname()[1]; s0.close()
B.panel_cfg().update(port=port)
press('pnl:tog'); assert B.panel_ready() and '127.0.0.1' in B.panel_rt['srv'], B.panel_rt['srv']
ctx = SSL.create_default_context(); ctx.check_hostname = False; ctx.verify_mode = SSL.CERT_NONE
HOST = f'127.0.0.1:{port}'


def req(method, path, body=None, cookie='', host=HOST, origin=None, raw=None):
    c = http.client.HTTPSConnection('127.0.0.1', port, context=ctx, timeout=15)
    hdr = {'Host': host, 'User-Agent': 'test'}
    if cookie:
        hdr['Cookie'] = cookie
    if origin:
        hdr['Origin'] = origin
    data = raw if raw is not None else (urllib.parse.urlencode(body).encode() if body is not None else None)
    if data is not None:
        hdr['Content-Type'] = 'application/x-www-form-urlencoded'
    c.request(method, path, body=data, headers=hdr)
    r = c.getresponse()
    out = (r.status, dict(r.getheaders()), r.read().decode('utf-8', 'replace'))
    c.close()
    return out


st, hd, body = req('GET', '/')
assert st == 200 and 'Пароль' in body
for k in ('Content-Security-Policy', 'X-Frame-Options', 'X-Content-Type-Options', 'Cache-Control'):
    assert k in hd, k
assert "script-src" not in hd['Content-Security-Policy'] and "default-src 'none'" in hd['Content-Security-Policy']
assert req('GET', '/', host='evil.example:443')[0] == 421, 'чужой Host (DNS rebinding) принят'
assert req('GET', '/clients')[0] == 303, 'страница без входа открылась'

# подбор пароля: 5 неверных — адрес заблокирован, даже верный пароль не пускает
n = len(sent)
for i in range(5):
    st, hd, body = req('POST', '/login', {'pw': f'неверный-пароль-{i}'})
    assert st == 403 and 'Set-Cookie' not in hd
st, hd, body = req('POST', '/login', {'pw': 'Очень-Длинный пароль 42'})
assert st == 403 and 'подождите' in body, 'после 5 ошибок вход не заблокирован'
tg_txt = ' '.join(p.get('text', '') for m, p in sent[n:])
assert 'неверный пароль' in tg_txt and 'заблокирован' in tg_txt, tg_txt[:300]
B.panel_rt['fails'].clear()

# общий замок: 20 ошибок за час с разных адресов
for i in range(20):
    B.panel_fail(f'10.0.0.{i + 1}', 'x')
assert B.panel_blocked('192.168.5.5'), 'подбор с разных адресов не закрыл вход'
B.panel_rt.update(all_lock=0, all=[]); B.panel_rt['fails'].clear()

# правильный вход
n = len(sent)
st, hd, body = req('POST', '/login', {'pw': 'Очень-Длинный пароль 42'})
assert st == 303, (st, body[:200])
ck = hd['Set-Cookie']
for flag in ('Secure', 'HttpOnly', 'SameSite=Strict'):
    assert flag in ck, ck
cookie = ck.split(';')[0]
assert any('Вход в веб-панель' in p.get('text', '') for m, p in sent[n:]), 'о входе не сообщили'
st, hd, body = req('GET', '/', cookie=cookie)
assert st == 200 and 'Состояние' in body and 'Выйти' in body
assert req('GET', '/', cookie=cookie + 'x')[0] == 200 and 'Выйти' not in req('GET', '/', cookie=cookie + 'x')[2]
tok = cookie.split('=', 1)[1]
assert B.panel_sess(tok, '10.0.0.99') is None, 'сеанс принят с другого адреса'
st, hd, body = req('GET', '/', cookie=cookie)
assert 'Выйти' not in body, 'сеанс не закрылся после попытки с чужого адреса'   # привязка к адресу строгая
st, hd, body = req('POST', '/login', {'pw': 'Очень-Длинный пароль 42'}); cookie = hd['Set-Cookie'].split(';')[0]

# зависший клиент (открыл соединение и молчит) не мешает остальным
idle = socket.create_connection(('127.0.0.1', port))
t0 = time.time(); assert req('GET', '/', cookie=cookie)[0] == 200 and time.time() - t0 < 5, 'панель зависла'
idle.close()

# клиенты: экранирование имени и CSRF
peers = B.wg_state()['peers']
press('wgadd:phone'); say('<script>alert(1)</script>')
st, hd, body = req('GET', '/clients', cookie=cookie)
assert '<script>alert(1)</script>' not in body and '&lt;script&gt;' in body, 'имя клиента не экранировано'
pub = next(k for k, v in peers.items() if v['name'].startswith('<script>'))
csrf = re.search(r'name="csrf" value="([^"]+)"', body).group(1)
assert req('POST', '/clients', {'act': 'tog', 't': B.tag(pub)}, cookie=cookie)[0] == 403, 'POST без CSRF принят'
assert req('POST', '/clients', {'act': 'tog', 't': B.tag(pub), 'csrf': 'подделка'}, cookie=cookie)[0] == 403
assert req('POST', '/clients', {'act': 'tog', 't': B.tag(pub), 'csrf': csrf}, cookie=cookie,
           origin='https://evil.example')[0] == 403, 'чужой Origin принят'
assert peers[pub]['enabled']
st, hd, body = req('POST', '/clients', {'act': 'tog', 't': B.tag(pub), 'csrf': csrf}, cookie=cookie,
                   origin=f'https://{HOST}')
assert st == 200 and not peers[pub]['enabled'], (st, body[-300:])
assert req('POST', '/clients', raw=b'x' * (B.PANEL_BODY_MAX + 10), cookie=cookie)[0] == 413

# конфиг клиента скачивается только после входа
peers[pub]['enabled'] = True
assert req('GET', f'/clients/conf?t={B.tag(pub)}')[0] == 303
st, hd, body = req('GET', f'/clients/conf?t={B.tag(pub)}', cookie=cookie)
assert st == 200 and '[Interface]' in body and 'attachment' in hd.get('Content-Disposition', '')
for path in ('/servers', '/subs', '/logs', '/logs?u=mihomo', '/svc', '/nope'):
    st, hd, body = req('GET', path, cookie=cookie)
    assert st in (200, 404) and 'Traceback' not in body, (path, st)

# второй фактор: без кода не пускает, код одноразовый
B.panel_cfg()['totp'] = rfc
B.panel_rt['totp_last'] = 0
B.panel_rt['fails'].clear()
assert req('POST', '/login', {'pw': 'Очень-Длинный пароль 42'})[0] == 403
code = B.totp_at(rfc, int(time.time() // 30))
st, hd, _ = req('POST', '/login', {'pw': 'Очень-Длинный пароль 42', 'code': code})
assert st == 303
assert req('POST', '/login', {'pw': 'Очень-Длинный пароль 42', 'code': code})[0] == 403, 'код принят повторно'

# выход и выключение
csrf = re.search(r'name="csrf" value="([^"]+)"', req('GET', '/', cookie=cookie)[2]).group(1)
assert req('POST', '/logout', {'csrf': csrf}, cookie=cookie)[0] == 303
assert 'Выйти' not in req('GET', '/', cookie=cookie)[2], 'сеанс жив после выхода'
press('pnl:tog'); assert not B.panel_rt['srv']
try:
    req('GET', '/'); raise AssertionError('панель отвечает после выключения')
except OSError:
    pass

# консольный пароль (vpngw panel-password) совместим с ботом
spec = importlib.util.spec_from_file_location('vpngw', os.path.join(HERE, '..', 'src', 'vpngw.py'))
V = importlib.util.module_from_spec(spec); spec.loader.exec_module(V)
st_file = os.path.join(SB, 'cli-state.json'); json.dump({}, open(st_file, 'w'))
V.STATE = st_file
V.sh = lambda *a, **k: types.SimpleNamespace(returncode=1, stdout='', stderr='')
import getpass
getpass.getpass = lambda prompt='': 'Консольный пароль 7'
V.cmd_panel_password()
assert B.pw_check('Консольный пароль 7', json.load(open(st_file))['panel']['pw'])
print('ok')
