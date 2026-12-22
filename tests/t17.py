from harness import *
# 2.11.2: оценка серверов, умный порядок, тихий режим, предложение AnyTLS, процессор в процентах
V = B.vpn(); V.update(mode='priority', manual=False, excluded=[], priority=['topitop', 'Test', 'topitop-anytls'])
T0 = int(time.time()) // 3600 * 3600 + 60
puts, sel, probes = [], ['topitop'], {}
SV = {}


def srv(name, typ, prov):
    SV[name] = {'name': name, 'type': typ, '_prov': prov, 'alive': True, 'history': []}


srv('topitop', 'Vless', 'own'); srv('Test', 'Vless', 'gw'); srv('topitop-anytls', 'AnyTLS', 'own')
B.servers = lambda: [dict(x, history=list(x['history'])) for x in SV.values()]


def meas(t, **d):
    """Замер всех серверов в момент t: задержка в мс, 0 — не ответил."""
    for n, ms in d.items():
        x = SV[n.replace('_', '-')]
        x['history'] = (x['history'] + [{'time': time.strftime('%Y-%m-%dT%H:%M:%S', time.gmtime(t)), 'delay': ms}])[-10:]
        x['alive'] = bool(ms)
    B.srvq_tick(now=t)


def api(path, method='GET', body=None, timeout=8):
    if method == 'PUT' and path == '/proxies/PROXY':
        puts.append(body['name']); sel[0] = body['name']
    if path == '/proxies/PROXY':
        return {'now': sel[0]}
    return {}


B.api = api
B.svc_probe = lambda name, url, tries=2: probes.get(name, True)
real_time = B.time.time
NOW = [T0]
B.time = types.SimpleNamespace(**{k: getattr(time, k) for k in dir(time) if not k.startswith('_')})
B.time.time = lambda: NOW[0]
B.time.sleep = lambda s: None

# --- как на Fenix: VLESS то есть, то нет, AnyTLS ровно ---
for i in range(40):
    NOW[0] = T0 + i * 120
    meas(NOW[0], topitop=0 if i % 5 in (1, 2) else 330, Test=0 if i % 5 in (1, 3) else 400, topitop_anytls=215)
assert B.srv_stat('topitop')['n'] == 40 and B.srv_stat('topitop')['fail'] == 16, B.srv_stat('topitop')
B.srvq_tick(now=NOW[0]); assert B.srv_stat('topitop')['n'] == 40, 'один замер посчитан дважды'
assert [B.srv_tier(n) for n in ('topitop', 'Test', 'topitop-anytls')] == [2, 2, 0]
assert B.prio_order(V, B.servers())[0] == 'topitop' and B.prio_rank(V, B.servers())[0] == 'topitop-anytls'
B.prio_streak.clear(); n = len(sent)
B.prio_tick(); B.prio_tick(); assert sel[0] == 'topitop-anytls', sel
puts.clear()
for i in range(40, 80):
    NOW[0] = T0 + i * 120
    meas(NOW[0], topitop=0 if i % 5 in (1, 2) else 330, Test=0 if i % 5 in (1, 3) else 400, topitop_anytls=215)
    B.prio_tick()
assert puts == [], ('карусель не прекратилась', puts)
t, kb = press('swp'); assert 'Умный порядок включён' in t and 'swrk' in buttons(kb) and '🔴' in t and '🟢' in t, t
press('swrk'); assert V['auto_rank'] is False and B.prio_rank(V, B.servers())[0] == 'topitop'
press('swrk'); assert V['auto_rank'] is True

# одна сорвавшаяся проверка, а сервер отвечает — не прыгаем; не отвечает — уходим
sel[0] = 'topitop-anytls'; NOW[0] += 120; meas(NOW[0], topitop=330, Test=400, topitop_anytls=0)
probes['topitop-anytls'] = True; puts.clear(); B.prio_tick(); assert puts == [], puts
probes['topitop-anytls'] = False; B.prio_tick(); assert puts and puts[-1] != 'topitop-anytls'
probes.clear()

# молчат все сразу — это интернет шлюза, рейтинг серверов не портим
was = B.srv_stat('topitop')['fail']; NOW[0] += 120; meas(NOW[0], topitop=0, Test=0, topitop_anytls=0)
assert B.srv_stat('topitop')['fail'] == was
NOW[0] += 120; meas(NOW[0], topitop=330, Test=400, topitop_anytls=215)
assert B.srv_stat('topitop')['fail'] == was, 'общий обрыв засчитан серверу задним числом'

# забракованный самим ботом сервер (не пускает в Telegram) по приоритету не берём, пока есть другие
B.state['srvq'] = {}; B.svc_bad.clear()
for x in SV.values(): x['history'] = []
NOW[0] += 120; meas(NOW[0], topitop=0, Test=300, topitop_anytls=215); sel[0] = 'topitop'; probes['topitop'] = False
B.mark_bad('Test', 'не пускает в Telegram')
B.prio_tick(); assert sel[0] == 'topitop-anytls', sel
B.svc_bad.clear(); probes.clear()

# чем чаще падал, тем дольше ждём возвращения
r = B.state['srvq']['topitop']
r.update(falls=[NOW[0]], bad_ts=NOW[0])
assert not B.srv_ready('topitop', NOW[0] + 500) and B.srv_ready('topitop', NOW[0] + 700)
r['falls'] = [NOW[0]] * 4
assert not B.srv_ready('topitop', NOW[0] + 4000) and B.srv_ready('topitop', NOW[0] + 5000)

# --- тихий режим ---
n = len(sent); q = len(B.state.get('quiet_log') or [])
B.notify('switch', '🔁 <b>Переключился</b>', auto=True)
assert len(sent) == n and len(B.state['quiet_log']) == q + 1
B.notify('dead', 'важное'); assert any(m == 'sendMessage' for m, _ in sent[n:])
t, kb = press('notif'); assert 'Тихий режим включён' in t and {'ntq', 'ntl'} <= set(buttons(kb))
t, kb = press('ntl'); assert 'Переключился' in t, t
press('ntq'); n = len(sent); B.notify('switch', 'x', auto=True); assert len(sent) > n; press('ntq'); assert B.quiet_on()

# много переключений — одна сводка в сутки
B.state['flaps'] = []; B.state['flap_told'] = 0; n = len(sent)
for i in range(20): B.flap_hit(NOW[0] + i * 60)
assert len([1 for m, p in sent[n:] if 'нестабильны' in p.get('text', '')]) == 1

# сбой короче 3 минут — молча; длиннее — карточка и итог
B.threading = types.SimpleNamespace(Thread=lambda **k: types.SimpleNamespace(start=lambda: None))
B.diagnose = lambda s=None: ([], {}); B.verdict = lambda l, d: ('причина не найдена', '', None)
n = len(sent)
B.inc_open('vpn', 'topitop', 'priority'); B.inc_run(); NOW[0] += 100; B.inc_close()
assert not [1 for m, p in sent[n:] if m == 'sendMessage'], sent[n:]
assert not B.inc() and B.state['inc_hist'], 'короткий сбой не попал в историю'
B.inc_open('vpn', 'topitop', 'priority'); B.inc_run(); assert not [1 for m, p in sent[n:] if m == 'sendMessage']
NOW[0] += 200; B.inc_run(False); assert [1 for m, p in sent[n:] if m == 'sendMessage'], 'о долгом сбое не сообщили'
B.inc_close(); assert any('снова работает' in p.get('text', '') for m, p in sent[n:])

# --- предложение AnyTLS ---
B.sub_by_id = lambda pid: {'id': pid, 'name': 'own'} if pid == 'own' else None
B.state['vps'] = {'v1': {'host': '198.51.100.7', 'port': 22, 'user': 'root', 'name': 'topitop',
                         'vless': {'port': 443}, 'sub': 'own'}}
B.state['srvq'] = {}
for x in SV.values(): x['history'] = []
for i in range(40):
    NOW[0] += 120; meas(NOW[0], topitop=330, Test=400)
n = len(sent); B.at_offer_tick(NOW[0]); assert len(sent) == n, 'предложил для исправного сервера'
for i in range(40):
    NOW[0] += 120; meas(NOW[0], topitop=0 if i % 5 == 1 else 330, Test=400)
B.at_offer_tick(NOW[0])
off = [p for m, p in sent[n:] if 'AnyTLS' in p.get('text', '')]
assert len(off) == 1 and 'vs:at:v1' in buttons(off[0]['reply_markup']['inline_keyboard']), off
B.at_offer_tick(NOW[0] + 3600); assert len([1 for m, p in sent[n:] if 'AnyTLS' in p.get('text', '')]) == 1
press('vs:atno:v1'); n = len(sent); B.at_offer_tick(NOW[0] + 30 * 86400); assert len(sent) == n

# --- процессор в процентах ---
B.HIST[:] = [{'t': int(NOW[0]) - 30 * i, 'c': 40, 'm': 50, 'T': None, 'l': 7.5} for i in range(12)]
assert round(B.cpu_avg(5)) == 40
for scr in ('srv', 'srvthr'):
    t, kb = press(scr); assert 'нагрузка' not in t.lower() and 'на ядро' not in str(kb), t
B.srv_cfg()['alerts'] = {'load': True}
for x in B.HIST: x['c'] = 97
n = len(sent)
for i in range(3): B.srv_tick()
assert any('Процессор занят на 97%' in p.get('text', '') for m, p in sent[n:]) and 'load' not in B.srv_cfg()['alerts']
press('srvt:cpu:95'); assert B.srv_cfg()['cpu'] == 95
print('ok')
