from harness import *
# 2.14/2.15: торренты мимо VPN или запрет — правила после исключений владельца, при ошибке откат
v = B.vpn(); applied = []
def rules():
    t = B.build_managed(v); return [x[4:] for x in t[t.index('\nrules:'):].split('\n') if x.startswith('  - ')]
v['applied'] = dict(B.snapshot(v), mode=v['mode'])
assert not B.vpn_dirty(v) and not any('REJECT' in x for x in rules()), 'по умолчанию ничего не меняется'
fail = [False]
def apply(x):
    if fail[0]: raise RuntimeError('mihomo отклонил конфиг')
    applied.append(B.tor_mode(x)); x['applied'] = dict(B.snapshot(x), mode=x['mode'])
B.apply_vpn_config = apply
B.time = types.SimpleNamespace(**{k: getattr(time, k) for k in dir(time) if not k.startswith('_')}); B.time.sleep = lambda s: None
assert 'tor' in buttons(press('swr')[1])
t, kb = press('tor'); assert {'tor:vpn', 'tor:direct', 'tor:block'} <= set(buttons(kb)) and '✅ <b>🔒' in t
fail[0] = True; t, _ = press('tor:direct'); assert 'Не удалось' in t and B.tor_mode(v) == 'vpn'; fail[0] = False
for mode, out in (('direct', 'DIRECT'), ('block', 'REJECT')):
    t, kb = press('tor:' + mode); assert applied[-1] == mode and not B.vpn_dirty(v), t
    for r in B.ROUTING:
        v['routing'] = r; v['rules_proxy'] = ['203.0.113.9/32']; x = rules()
        i = x.index(f'IP-CIDR,203.0.113.9/32,{B.SELECT_GROUP},no-resolve'); j = x.index('DOMAIN-SUFFIX,t-ru.org,' + out)
        bare = [k for k, y in enumerate(x) if y.startswith('AND,((NETWORK,') and 'DOMAIN-REGEX' in y and y.endswith(',' + out)]
        assert len(bare) == 2 and i < j < bare[0] < len(x) - 1 and x.index('IP-CIDR,192.168.0.0/16,DIRECT,no-resolve') < j, r
        assert mode == 'block' or not any(y.endswith('REJECT') for y in x)
        assert not any(y.startswith('DOMAIN,tracker.yandex') for y in x)
    v['routing'], v['rules_proxy'] = v['applied']['routing'], []
def allowed(ports, p): return any(int(a.split('-')[0]) <= p <= int(a.split('-')[-1]) for a in ports.split('/'))
assert all(allowed(B.TOR_TCP_OK, p) for p in (22, 80, 443, 993, 3389, 5222, 5938)) and not allowed(B.TOR_TCP_OK, 42008)
assert all(allowed(B.TOR_UDP_OK, p) for p in (53, 443, 3478, 19302, 8801, 51820)) and not allowed(B.TOR_UDP_OK, 6881)
for y in x:
    for ps in re.findall(r'DST-PORT,([\d/-]+)', y): assert len(ps.split('/')) <= 28, 'mihomo не примет'
# чужие неприменённые правки не применяем заодно
n = len(applied); v['rules_direct'] = ['203.0.113.9/32']
t, _ = press('tor:vpn'); assert 'неприменённые' in t and B.tor_mode(v) == 'block' and len(applied) == n
v['rules_direct'] = []; press('tor:vpn'); assert applied[-1] == 'vpn' and not any('REJECT' in y for y in rules())
press('tor:on'); assert B.tor_mode(v) == 'vpn'
# переход с 2.14, где был только запрет
v.pop('tor_mode'); v['applied'].pop('tor_mode', None); v['tor_block'] = v['applied']['tor_block'] = True
assert B.tor_mode(B.vpn()) == 'block' and not B.vpn_dirty(B.vpn()) and 'tor_block' not in v

# предложение после обновления: само, один раз, по стране шлюза
import time as T
v['tor_mode'] = 'vpn'; v['applied'] = dict(B.snapshot(v), mode=v['mode']); B.state.pop('tor_ask', None)
t0 = T.time() + 1000
def offer(at, cc):
    B.gw_country = lambda: cc
    n = len(sent); B.tor_offer_tick(at)
    return [p for m, p in sent[n:] if m == 'sendMessage']
B.tor_rt.update(start=t0, **{'try': 0}); assert not offer(t0 + 60, 'RU'), 'сразу после запуска не лезет'
o = offer(t0 + 130, 'RU'); assert len(o) == 1 and {'tor:direct', 'tor:block', 'tor:no'} <= set(buttons(o[0]['reply_markup']['inline_keyboard'])), o
assert not offer(t0 + 86400, 'RU'), 'повторяет'
o = offer(t0 + 15 * 86400, 'LV'); b = buttons(o[0]['reply_markup']['inline_keyboard']); assert 'tor:direct' not in b and 'tor:block' in b
press('tor:direct'); assert B.tor_mode(v) == 'direct' and not offer(t0 + 40 * 86400, 'RU'), 'уже включено'
press('tor:vpn'); press('tor:no'); assert not offer(t0 + 80 * 86400, 'RU')
print('ok')
