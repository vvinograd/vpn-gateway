from harness import *
# 2.12: сверка клиентов и самоэкзамен (сам туннель проверен отдельно на настоящем WireGuard; здесь — решения бота)
B.time = types.SimpleNamespace(**{k: getattr(time, k) for k in dir(time) if not k.startswith('_')})
NOW = [time.time()]
B.time.time = lambda: NOW[0]
B.time.sleep = lambda s: NOW.__setitem__(0, NOW[0] + s)
peers = B.wg_state()['peers']
press('wgadd:phone'); say('Иван'); press('wgadd:phone'); say('Мария')
ivan, maria = (next(k for k, p in peers.items() if p['name'] == n) for n in ('Иван', 'Мария'))
texts = lambda n: [p.get('text', '') for m, p in sent[n:] if m == 'sendMessage']

# --- сверка ---
assert B.recon_diff() == [] and B.recon_run()[0] == 'ok'
real = lambda *skip: ''.join(f'{k}\t{p["ip"]}/32\n' for k, p in peers.items() if k not in skip)
peers[maria]['enabled'] = False
FAKE['allowed'] = {'wg0': real(ivan)}                 # Ивана нет, Мария выключена, но всё ещё пущена
d = B.recon_diff()
assert ('WireGuard', 'Иван', ivan, 'нет доступа') in d and ('WireGuard', 'Мария', maria, 'лишний доступ') in d and len(d) == 2, d
n = len(sent); st, left = B.recon_run()
assert st == 'bad' and any('исправить не вышло' in t for t in texts(n)), (st, texts(n))
n = len(sent); B.recon_run(); assert not texts(n), 'повторяет одно и то же каждый час'
orig = B.wg_write
def fixing():
    orig(); FAKE['allowed'] = {'wg0': real(maria)}
B.wg_write = fixing; n = len(sent); q = len(B.state.get('quiet_log') or [])
assert B.recon_run()[0] == 'fixed' and not texts(n) and len(B.state['quiet_log']) > q, 'починил сам — должен молчать'
# ключ мимо бота: закрываем и говорим
FAKE['allowed'] = {'wg0': real(maria) + 'CHUZHOY=\t10.10.10.99/32\n'}
n = len(sent); assert B.recon_run()[0] == 'fixed' and any('мимо бота' in t for t in texts(n)), texts(n)
# временный ключ самоэкзамена — не чужой
B.exam_rt['pub'] = 'EXAM='; FAKE['allowed'] = {'wg0': real(maria) + 'EXAM=\t10.10.10.254/32\n'}
assert B.recon_diff() == []; B.exam_rt['pub'] = None
FAKE['allowed'] = {'wg0': real(maria)}
# интерфейс лежит — это не «у всех нет доступа»
run0 = B.run
B.run = lambda c, *a, **k: R(1, '', 'no device') if c[-1] == 'allowed-ips' else run0(c, *a, **k)
assert B.recon_diff() == []; B.run = run0
# VLESS: в работающем конфиге остался выключенный клиент
B.state['vless'] = {'on': True, 'port': 443, 'priv': 'x', 'pub': 'y', 'sid': 'ab', 'dest': 'ya.ru:443'}
for k, u in ((ivan, 'uuid-ivan'), (maria, 'uuid-maria')): peers[k]['vless'] = {'uuid': u}
cfg0 = open(B.MIHOMO_CFG).read()
open(B.MIHOMO_CFG, 'a').write(f'\nlisteners:\n  - name: {B.VLESS_NAME}\n    users:\n        uuid: uuid-ivan\n        uuid: uuid-maria\n    reality-config:\n')
assert B.recon_diff() == [('VLESS', 'Мария', 'uuid-maria', 'лишний доступ')], B.recon_diff()
open(B.MIHOMO_CFG, 'w').write(cfg0); B.state['vless'] = {}; FAKE['allowed'] = None; B.wg_write = orig

# --- самоэкзамен: решения ---
OK = [('подключение', True, ''), ('DNS', True, ''), ('YouTube', True, '')]
NODNS = [('подключение', True, ''), ('DNS', False, 'имена сайтов не находятся')]
NOHS = [('подключение', False, 'нет рукопожатия')]
plan = []
B.exam_once = lambda: {'WireGuard': plan.pop(0) if len(plan) > 1 else plan[0]}
restarts = lambda i: [c[2] for c in calls[i:] if isinstance(c, list) and c[:2] == ['systemctl', 'restart']]
plan[:] = [OK]; n = len(sent); assert B.exam_night() and B.state['exam']['ok'] and not texts(n)
# починилось обновлением клиентов — службы не трогаем, молчим
plan[:] = [NODNS, OK]; n, i = len(sent), len(calls); B.exam_night()
assert B.state['exam']['fixed'] and not texts(n) and restarts(i) == [], restarts(i)
# нужен перезапуск mihomo
plan[:] = [NODNS, NODNS, OK]; n, i = len(sent), len(calls); B.exam_night()
assert B.state['exam']['fixed'] and restarts(i) == ['mihomo'] and not texts(n), restarts(i)
# нет рукопожатия — перезапуск WireGuard, а не mihomo; не помогло — пишем
plan[:] = [NOHS]; n, i = len(sent), len(calls); B.exam_night()
assert set(restarts(i)) == {'wg-quick@wg0'} and any('Самоэкзамен не пройден' in t for t in texts(n)), restarts(i)
# днём по кнопке службы не перезапускаем
plan[:] = [NODNS]; i = len(calls); rec = B.exam_run(); assert not rec['ok'] and restarts(i) == []
# проверить нечем — это не поломка: не чиним и не пугаем
B.exam_once = lambda: {'WireGuard': 'не проверен: ip netns: нет такой команды'}
n, i = len(sent), len(calls); B.exam_night(); assert B.state['exam']['ok'] and not texts(n) and restarts(i) == []
t, kb = press('exm'); assert 'ничего проверить не удалось' in t and {'exm:go', 'exm:rec', 'exm:on'} <= set(buttons(kb)), t
# во время сбоя экзамен откладывается
B.state['inc'] = {'id': 1, 'kind': 'vpn', 'ts': NOW[0]}; assert B.exam_night() is False; B.state.pop('inc')
press('exm:on'); assert B.state['exam_on'] is False; press('exm:on')
assert 'exm' in buttons(press('diag')[1])
B.exam_script_ok = compile(B.EXAM_SCRIPT, 'exam', 'exec')
print('ok')
