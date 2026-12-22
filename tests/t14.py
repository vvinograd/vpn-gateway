from harness import *
import importlib.util
peers = B.wg_state()['peers']
if not any(v['kind'] != 'mikrotik' for v in peers.values()):
    press('wgadd:phone'); say('Тест лимита')
pub = next(k for k, v in peers.items() if v['kind'] != 'mikrotik'); p = peers[pub]
p['enabled'] = True; p['limit'] = 150; p.pop('stats', None); p.pop('last', None); p.pop('expires', None)
B.apply_rt.update(pending=False)

# 2. сбой опроса wg не удваивает трафик и не отключает клиента зря
B.peers_tick({pub: {'tx': 100, 'rx': 0}})
B.peers_tick({})                                  # опрос не удался
B.peers_tick({pub: {'tx': 110, 'rx': 0}})
used = sum(B.peer_usage(p)['month']); print('учтено', used)
assert used == 110 and p['enabled'], (used, p['enabled'])
# сброс счётчиков (перезапуск wg) по-прежнему учитывается
B.peers_tick({pub: {'tx': 20, 'rx': 0}}); assert sum(B.peer_usage(p)['month']) == 130

# 1. изменения не применились — повтор и сообщение, потом «применились»
n = len(sent)
orig = B.wg_write
B.wg_write = lambda: (_ for _ in ()).throw(RuntimeError('wg syncconf: boom'))
B.peers_tick({pub: {'tx': 200, 'rx': 0}})            # лимит 150 исчерпан → выключить, но применить не вышло
assert not p['enabled'] and B.apply_rt['pending']
assert not any('не применились' in x[1].get('text', '') for x in sent[n:]), 'сообщил после первой же осечки'
B.apply_rt.update({'try': 0, 'since': time.time() - 300})            # повтор через 5 минут — снова не вышло
B.peers_tick({pub: {'tx': 200, 'rx': 0}})
assert any('не применились' in x[1].get('text', '') for x in sent[n:]), [x[1].get('text','')[:80] for x in sent[n:]]
B.wg_write = orig
B.apply_rt['try'] = 0
B.peers_tick({pub: {'tx': 200, 'rx': 0}})
assert not B.apply_rt['pending']
assert any('применились (не получалось' in x[1].get('text', '') for x in sent[n:])

# 4. испорченный state.json: запасная копия остаётся исправной
good = json.dumps(B.state)
open(B.STATE_BAK, 'w').write(good)
open(B.STATE_FILE, 'w').write('{испорчено')
B.state_rt['bak'] = 0
B.load_state()
json.loads(open(B.STATE_BAK).read())               # не упало — .bak цел
json.loads(open(B.STATE_FILE).read())
B.state_rt['bak'] = 0
open(B.STATE_FILE, 'w').write('{испорчено')
B.save_state(); json.loads(open(B.STATE_BAK).read())

# 5. mihomo отклоняет конфиг и с VLESS, и без — VLESS не выключается
B.state['vless'] = {'on': True, 'port': 443, 'priv': 'x', 'pub': 'y', 'sid': 'ab', 'dest': 'ya.ru:443'}
FAKE['mihomo_t_ok'] = False
real_render = B.render_config
B.render_config = lambda txt, v: txt + ('\n' + B.VLESS_NAME if B.vless_on() else '')
try:
    B.apply_vpn_config(B.vpn())
except RuntimeError as e:
    print('ожидаемо:', str(e)[:60])
assert B.state['vless']['on'] is True, B.state['vless']
B.render_config = real_render; FAKE['mihomo_t_ok'] = True

# 3. консоль vpngw не возвращает WireGuard клиенту с wg_off
spec = importlib.util.spec_from_file_location('vpngw', os.path.join(HERE, '..', 'src', 'vpngw.py'))
V = importlib.util.module_from_spec(spec); spec.loader.exec_module(V)
wgc = os.path.join(SB, 'wg0-cli.conf'); open(wgc, 'w').write('[Interface]\nPrivateKey = X\n')
V.WGC = wgc; V.sh = lambda *a, **k: types.SimpleNamespace(returncode=1, stdout='', stderr='')
V.write_wg({'peers': {'A=': {'name': 'a', 'ip': '10.0.0.2', 'enabled': True},
                      'B=': {'name': 'b', 'ip': '10.0.0.3', 'enabled': True, 'wg_off': True}}})
txt = open(wgc).read(); assert 'A=' in txt and 'B=' not in txt, txt
print('ok')
