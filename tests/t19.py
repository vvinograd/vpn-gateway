from harness import *
# 2.13: чёрный ящик, неделя цифрами, файл для диагностики. Главное: личное не попадает ни на диск, ни в файл
import threading
peers = B.wg_state()['peers']
press('wgadd:phone'); say('Иван Петров'); pub = next(k for k, p in peers.items() if p['name'] == 'Иван Петров')
SERVERS = [{'name': 'topitop.su Рига', 'history': [{'delay': 330}, {'delay': 0}]}, {'name': 'Test', 'history': []}]
B.servers = lambda: SERVERS
B.server_ep = lambda n: ('127.0.0.1', 9)
B.tcp_ms = lambda h, p, timeout=3: 12 if h != '127.0.0.1' else 0
UUID = '3b0e4a2c-1111-2222-3333-444455556666'
B.state['vless'] = {'on': True, 'priv': 'PRIVKEYsecretvalue1', 'port': 443}
B.state['mail'] = {'password': 'qwertyuiop'}
LOG = '\n'.join(
    [f'time="2026-12-22T14:00:0{i}+03:00" level=warning msg="[TCP] dial PROXY (match DomainSuffix/instagram.com) '
     f'10.10.10.5:5{i}123 --> scontent.instagram.com:443 error: topitop.su Рига connect error: dial tcp '
     f'89.0.0.35:443: i/o timeout"' for i in range(5)]
    + ['time="x" level=info msg="[TCP] 10.10.10.5:40000 --> secret-site.ru:443 match GeoSite"',
       'time="x" level=error msg="dns lookup pornhub.com failed, 2a02:6b8::feed:0ff, user ivan@mail.ru"',
       f'time="x" level=warning msg="REALITY uuid {UUID} key {pub}"'])
run0 = B.run
def run1(c, *a, **k):
    if isinstance(c, list) and c[0] == 'journalctl':
        return R(0, LOG if 'mihomo' in c else 'mihomo: segfault\n[UFW BLOCK] SRC=1.2.3.4 DST=5.6.7.8\n')
    return run0(c, *a, **k)
B.run = run1
LEAK = ['instagram', 'secret-site', 'pornhub', '10.10.10.5', '89.0.0.35', 'ivan@', 'Иван', 'Петров', UUID, pub, '6b8',
        'PRIVKEY', 'qwertyuiop', '1.2.3.4', 's3cr3t']
clean = lambda t: [x for x in LEAK if x.lower() in t.lower()]

s = B.scrub_maker()
for a, b in (('12:05:33 ok', '12:05:33 ok'), ('mihomo.service и config.yaml', 'mihomo.service и config.yaml'),
             ('v1.19.2 ядро 6.8.0-45-generic', 'v1.19.2 ядро 6.8.0-45-generic'), ('77.88.8.8 и 5.6.7.8', '77.88.8.8 и 5.6.x.x'),
             ('Иван Петров: выключен', 'клиент-'), ('https://a.ru/b?c=1', '<ссылка>'), ('*.ya.ru', '<сайт>'),
             ('topitop.su Рига 5%', 'topitop.su Рига 5%'), ('wg-quick@wg0 active', 'wg-quick@wg0 active')):
    assert b in s(a), (a, s(a))
assert s(s(LOG)) == s(LOG)

# снимок
b = B.box_save('man', 'Иван Петров жалуется на youtube.com')
raw = open(B.box_path(b['id']), encoding='utf-8').read()
assert not clean(raw) and 'youtube' not in raw, clean(raw)
assert oct(os.stat(B.box_path(b['id'])).st_mode)[-3:] == '600'
assert b['log'][0].startswith('5× warning') and 'topitop.su Рига' in b['log'][0] and '89.0.x.x:443: i/o timeout' in b['log'][0], b['log']
assert not any('secret' in x for x in b['log']) and len(b['kern']) == 1
assert b['net']['Яндекс'] == 12 and b['srv'][0] == {'n': 'topitop.su Рига', 'tcp': 0, 'd': [330, 0]}
t, kb = press('box'); assert f'box:v{b["id"]}' in buttons(kb)
t, kb = press(f'box:v{b["id"]}'); assert 'topitop' in t and 'НЕТ' in t and not clean(t)
press('box:v../../x'); press('box:v999')

# сбой: снимок снимается ДО проверки и починки, итог дописывается
order = []
save0 = B.box_save
B.box_save = lambda *a: (order.append('снимок'), save0(*a))[1]
B.inc_run = lambda first=True: order.append('проверка')
i = B.inc_open('vpn', 'Test', 'auto')
for _ in range(100):
    if len(order) == 2: break
    time.sleep(.05)
assert order == ['снимок', 'проверка'], order
i.update(cause='не работает сервер Test', why='Порт сайта bad-site.ru закрыт', layers=[B.lay('net', True, 'есть')])
B.inc_close()
r = B.box_read(i['id']); assert r['cause'] == 'не работает сервер Test' and r['how'] and 'bad-site' not in str(r) and r['ev'], r
assert f'box:v{i["id"]}' in buttons(press('inc:d0')[1])

# частые смены сервера — не чаще раза в полчаса; хранится 20
th = lambda: [x for x in threading.enumerate() if x is not threading.current_thread() and not x.daemon] 
n = []; B.box_save = lambda *a: n.append(a)
B.flap_hit(); B.flap_hit(); time.sleep(.2); assert len(n) == 1 and n[0][0] == 'sw', n
B.box_save = save0
for x in range(1, 30): B.box_write(dict(b, id=x))
assert len(B.box_ids()) == B.BOX_KEEP and b['id'] in B.box_ids()

# неделя
now = time.time(); H = int(now // 3600)
B.HIST[:] = [{'t': int(now), 'c': 40, 'm': 50, 'T': None, 'l': 1}]
B.state['srvq'] = {'Test': {'h': {str(H): [30, 3, 5400]}, 'falls': [], 'last': '', 'ok': True}}
B.week_tick(now); B.HIST[0]['c'] = 80; B.week_tick(now)
assert B.WEEK['h'][str(H)] == {'n': 2, 'c': 120, 'C': 80, 'm': 50} and B.WEEK['s']['Test'][str(H)] == [30, 3, 5400]
B.WEEK['h'][str(H - 200)] = {'n': 1, 'c': 1, 'C': 1, 'm': 1}; B.WEEK['s']['old'] = {str(H - 200): [9, 9, 0]}
B.week_tick(now); assert str(H - 200) not in B.WEEK['h'] and 'old' not in B.WEEK['s']
B.week_save(); B.WEEK['h'], B.WEEK['s'] = {}, {}; B.week_load(); assert B.WEEK['s']['Test'][str(H)] == [30, 3, 5400]
lt = lambda k: time.localtime(k * 3600).tm_hour
B.WEEK['s']['Вечер'] = {str(k): [30, 15 if 18 <= lt(k) < 21 else 0, 3000] for k in range(H - 160, H)}
B.WEEK['s']['Ровный'] = {str(k): [30, 3, 3000] for k in range(H - 160, H)}
t, _ = press('wk7'); assert 'чаще всего 18–21 ч' in t and t.count('чаще всего') == 1, t

# файл
B.add_event('Иван Петров: сайт instagram.com, 10.10.10.5')
B.add_event('Кто-то удалил клиента «Олег Дачный»'); B.add_event('Пропала связь: Олег Дачный'); B.add_event('Пропала связь: Склад')
LEAK += ['Олег', 'Склад']
B.quiet_log('почта ivan@mail.ru')
f = B.diag_file()
assert not clean(f), clean(f)
assert 'не собрать' not in f, [x for x in f.splitlines() if 'не собрать' in x]
for x in ('===== Общее', '===== Прямо сейчас', '===== Снимки', 'Вечер', 'не работает сервер Test'): assert x in f, x
n = len(sent); press('box:exp')
for _ in range(100):
    if any(m == 'sendDocument' for m, p in sent[n:]): break
    time.sleep(.05)
assert any(m == 'sendDocument' for m, p in sent[n:]), sent[n:]
assert {'box', 'wk7', 'box:exp'} <= set(buttons(press('diag')[1]))
if os.environ.get('SHOW'): print(f)
print('ok')
