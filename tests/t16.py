from harness import *
# Запасной протокол AnyTLS, ссылки разных протоколов, выбор кандидатов, массовый отказ протокола
import subprocess

# --- ссылки ---
pin = 'ab' * 32
p = B.link_to_proxy(f'anytls://s3cret@198.51.100.7:8443?sni=www.samsung.com&pin={pin}&fp=chrome#srv-anytls')
assert p == {'name': 'srv-anytls', 'type': 'anytls', 'server': '198.51.100.7', 'port': 8443, 'password': 's3cret',
             'udp': True, 'client-fingerprint': 'chrome', 'sni': 'www.samsung.com', 'fingerprint': pin}, p
assert 'skip-cert-verify' not in p, 'с отпечатком проверка сертификата не должна выключаться'
t = B.link_to_proxy('trojan://pw@198.51.100.8:443?sni=a.example&type=ws&path=%2Fx&allowInsecure=1#tr')
assert t['type'] == 'trojan' and t['ws-opts']['path'] == '/x' and t['skip-cert-verify'] is True
hy = B.link_to_proxy('hysteria2://pw@198.51.100.9:4443?sni=b.example&obfs=salamander&obfs-password=zz#hy')
assert hy['type'] == 'hysteria2' and hy['obfs'] == 'salamander' and hy['obfs-password'] == 'zz'
assert B.link_to_proxy('hy2://pw@198.51.100.9:4443#h')['type'] == 'hysteria2'
for bad in ('anytls://198.51.100.7:8443', 'trojan://pw@:443', 'ss://abc', 'anytls://pw@host:notaport', ''):
    assert B.link_to_proxy(bad) is None, bad
vl = ('vless://11111111-2222-3333-4444-555555555555@198.51.100.7:443?type=tcp&security=reality&pbk=PBK&fp=chrome'
      '&sni=www.samsung.com&sid=ab&flow=xtls-rprx-vision#srv')
assert B.link_to_proxy(vl)['type'] == 'vless'
assert B.sub_names(vl + '\n' + f'anytls://s3cret@198.51.100.7:8443?pin={pin}#srv-anytls') == ['srv', 'srv-anytls']

# подписка из ссылок разных протоколов
pid, n = B.save_sub(None, 'Смешанная', vl + '\n' + f'anytls://s3cret@198.51.100.7:8443?pin={pin}#srv-anytls', None)
txt = open(os.path.join(B.PROV_DIR, f'{pid}.yaml')).read()
assert n == 2 and '"type": "anytls"' in txt and '"type": "vless"' in txt
try:
    B.save_sub(None, 'Пусто', 'ss://xxx', None); raise AssertionError('принята пустая подписка')
except RuntimeError as e:
    assert 'https://' in str(e)

# --- свой сервер: AnyTLS ставится рядом с VLESS и попадает в ту же подписку ---
B.state.setdefault('vps', {})
vid = 'v1'
B.vps_all()[vid] = {'host': '198.51.100.7', 'port': 22, 'user': 'root', 'name': 'srv',
                    'vless': {'port': 443, 'sni': 'www.samsung.com', 'ver': 'v26.1.1'}, 'sub': pid}
atl = f'anytls://s3cret@198.51.100.7:8443?sni=www.samsung.com&pin={pin}&fp=chrome#srv-anytls'
calls_vs = []
def fake_vs_call(vs, mode, env=None, timeout=900, on_step=None):
    calls_vs.append(mode)
    if mode == 'anytls':
        on_step and on_step('AnyTLS: скачиваю mihomo')
        return {'ANYLINK': atl, 'ANYPORT': '8443', 'OK': ''}
    if mode == 'show':
        return {'LINK': vl, 'PORT': '443', 'SNI': 'www.samsung.com', 'OK': ''}
    if mode == 'status':
        return {'XRAY': 'active', 'PORT': '443', 'SNI': 'www.samsung.com', 'VER': 'v26.1.1', 'SELFTEST': 'ok',
                'ANYTLS': 'active 8443', 'ANYLINK': atl, 'HARD': 'yes', 'OK': ''}
    if mode == 'anytls-remove':
        return {'OK': ''}
    return {'OK': ''}
B.vs_call = fake_vs_call
B.vless_check = lambda link, geo=True: {'ok': True, 'ms': 77, 'ip': '198.51.100.7', 'gl': 'LV'}
B.tcp_open = lambda *a, **k: True
t, kb = press(f'vs:v:{vid}'); assert 'Запасной протокол: нет' in t and f'vs:at:{vid}' in buttons(kb), t
t, kb = press(f'vs:at:{vid}'); print(t[-300:])
assert 'AnyTLS установлен' in t and 'рядом с VLESS' in t, t
txt = open(os.path.join(B.PROV_DIR, f'{pid}.yaml')).read()
assert '"type": "anytls"' in txt and '"type": "vless"' in txt
assert B.anytls_in_sub(pid, atl) and B.link_in_sub(pid, vl)
# повторная проверка: всё совпадает — не «устаревшая ссылка»; ключи VLESS сменились — AnyTLS не теряется
B.vs_check(vid)
assert not B.vps_all()[vid]['last'].get('stale') and B.vps_all()[vid]['last']['anytls']['ok']
t, kb = press(f'vs:v:{vid}'); assert 'AnyTLS: порт 8443' in t and '🟢' in t
vl2 = vl.replace('PBK', 'PBK2')
B.vs_attach(vid, vl2)
txt = open(os.path.join(B.PROV_DIR, f'{pid}.yaml')).read()
assert 'PBK2' in txt and '"type": "anytls"' in txt, 'при смене ключей VLESS пропал AnyTLS'
# AnyTLS не отвечает из России — в шлюз не добавляем
B.vless_check = lambda link, geo=True: {'ok': False, 'err': 'i/o timeout'}
B.vps_all()[vid].pop('anytls', None)
B.save_sub(pid, 'Смешанная', vl, None)
t, kb = press(f'vs:at:{vid}')
assert 'не отвечает' in t and not B.anytls_in_sub(pid, atl)
# удаление
B.vless_check = lambda link, geo=True: {'ok': True, 'ms': 50}
t, kb = press(f'vs:atdel:{vid}'); assert 'Удалить запасной' in t
t, kb = press(f'vs:atdel!:{vid}'); assert 'AnyTLS удалён' in t and 'anytls' not in B.vps_all()[vid]

# --- выбор кандидатов: сначала другой протокол и другая подписка ---
fake = []
def srv(name, typ, prov, d):
    return {'name': name, 'type': typ, '_prov': prov, 'alive': True, 'history': [{'delay': d}]}
fake[:] = [srv(f'VL{i}', 'Vless', 'sub', 30 + i) for i in range(10)] + [srv('AT1', 'AnyTLS', 'own', 90),
                                                                         srv('OTH', 'Vless', 'sub2', 60)]
B.servers = lambda: [dict(x) for x in fake]
c = B.svc_candidates(B.vpn(), 'VL0')
assert c[0] == 'AT1' and 'OTH' in c[:3] and len(c) <= 8, c

# --- массовый отказ протокола (есть запасной → в тихом режиме только журнал; здесь проверяем сами тексты) ---
B.state['quiet'] = False
n = len(sent)
for x in fake:
    if x['type'] == 'Vless':
        x['history'] = [{'delay': 0}]
B.proto_tick(now=1000)
assert not any('Массовый отказ' in p.get('text', '') for m, p in sent[n:]), 'сообщил после первого же замера'
B.proto_tick(now=1300)
msg = [p['text'] for m, p in sent[n:] if 'Массовый отказ' in p.get('text', '')]
assert msg and 'VLESS' in msg[0] and 'AnyTLS' in msg[0], msg
B.proto_tick(now=1400)
assert len([1 for m, p in sent[n:] if 'Массовый отказ' in p.get('text', '')]) == 1, 'повторное сообщение'
for x in fake:
    x['history'] = [{'delay': 40}]
B.proto_tick(now=2000)
assert any('снова работает' in p.get('text', '') for m, p in sent[n:])
assert 'VLESS' in B.proto_line() and 'AnyTLS' in B.proto_line()

# --- скрипт сервера: ссылка AnyTLS собирается правильно ---
d = os.path.join(SB, 'at'); os.makedirs(d)
subprocess.run(['openssl', 'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1', '-nodes',
                '-days', '1', '-subj', '/CN=www.samsung.com', '-keyout', f'{d}/key.pem', '-out', f'{d}/cert.pem'],
               check=True, capture_output=True)
open(f'{d}/sni', 'w').write('www.samsung.com\n')
open(f'{d}/config.yaml', 'w').write('listeners:\n  - name: anytls-in\n    port: 8443\n    users:\n      gw: "pw123"\n')
script = os.path.join(HERE, '..', 'server', 'install-vless.sh')
body = open(script, encoding='utf-8').read()
fns = body[body.index('AT_DIR=${AT_DIR'):body.index('\ndo_anytls() {')]
sh = f'busy() {{ return 1; }}\npub_ip() {{ echo 198.51.100.7; }}\nINFO=/nonexistent\nNAME=srv\n{fns}\nat_link\n'
r = subprocess.run(['bash', '-c', sh], capture_output=True, text=True, env=dict(os.environ, AT_DIR=d))
link = r.stdout.strip()
pp = B.link_to_proxy(link)
fp = subprocess.run(['openssl', 'x509', '-noout', '-fingerprint', '-sha256', '-in', f'{d}/cert.pem'],
                    capture_output=True, text=True).stdout.split('=')[1].strip().replace(':', '').lower()
assert pp and pp['password'] == 'pw123' and pp['port'] == 8443 and pp['fingerprint'] == fp, (link, r.stderr)
print('ok')
