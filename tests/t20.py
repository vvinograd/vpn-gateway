from harness import *
# 2.13.1: самопроверка сервера понимает новый и старый Xray; неудачная версия не ставится каждую ночь заново
import subprocess
sc = open(os.path.join(HERE, '..', 'server', 'install-vless.sh'), encoding='utf-8').read()
fn = re.search(r'^selftest\(\) \{.*?^\}', sc, re.M | re.S).group(0)
for mode, want in (('new', 'address'), ('old', 'vnext')):     # поддельный Xray принимает только свой вид настроек
    d = tempfile.mkdtemp(dir=SB)
    x = os.path.join(d, 'xray')
    open(x, 'w').write(f"""#!/usr/bin/env python3
import json, sys, time
s = json.load(open(sys.argv[sys.argv.index('-c') + 1]))['outbounds'][0]['settings']
if {want!r} not in s: sys.exit(23)
if '-test' in sys.argv: sys.exit(0)
json.dump(s, open({d!r} + '/used', 'w')); time.sleep(30)
""")
    os.chmod(x, 0o755)
    r = subprocess.run(['bash', '-c', f"""busy() {{ return 1; }}; xray_bin() {{ echo {x}; }}; LOG={d}/log
UUID=u-1; PUB=p; SID=ab
curl() {{ for i in 1 2 3 4 5 6 7 8 9 10; do [ -s {d}/used ] && {{ echo -n 204; return; }}; sleep .3; done; echo -n 000; }}
{fn}
selftest 443 mask.test"""], capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, (mode, r.stderr)
    s = json.load(open(d + '/used'))
    u = s if mode == 'new' else s['vnext'][0]['users'][0]
    assert u['id'] == 'u-1' and u['flow'] == 'xtls-rprx-vision' and u['encryption'] == 'none', s

B.state['vps'] = {'v1': {'host': '198.51.100.7', 'port': 22, 'user': 'root', 'name': 'a', 'vless': {'ver': '26.11.9'}}}
B.vs_link = lambda vs: ''
def call(err):
    def f(vs, cmd, *a, **k): raise B.VsError(err)
    return f
for err, bad in (('не удалось скачать установщик', False), ('Xray 26.12.22 не прошёл самопроверку — возвращена прежняя', True)):
    B.vs_call = call(err)
    try: B.vs_xray_update('v1', 'v26.12.22'); assert 0
    except B.VsError: pass
    assert B.xray_bad('v26.12.22') is bad, err
assert B.xray_outdated({'tag': 'v26.12.22'}) == [] and B.xray_outdated({'tag': 'v26.12.30'})
print('ok')
