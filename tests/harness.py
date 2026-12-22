"""Стенд: vpnbot.py с путями в песочнице, поддельные tg/api/run. Импорт: from harness import B, press, sent"""
import atexit, importlib.util, json, os, re, shutil, sys, tempfile, time, types

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.environ.get('BOT_SRC') or os.path.join(HERE, '..', 'vpnbot.py')
SB = tempfile.mkdtemp(prefix='vpnbot-test-')          # у каждого прогона своя песочница
if not os.environ.get('KEEP_SB'):
    atexit.register(shutil.rmtree, SB, True)
for d in ('etc/mihomo', 'etc/wireguard', 'etc/vpngw', 'var/lib/vpnbot', 'var/lib/vpngw', 'etc/amnezia/amneziawg',
          'usr/local/bin', 'run', 'home/vpnlink/.ssh', 'etc/systemd/system'):
    os.makedirs(os.path.join(SB, d), exist_ok=True)
open(f'{SB}/etc/vpnbot.env', 'w').write('BOT_TOKEN=1:x\nADMIN_ID=100\nWG_NET=10.10.10\nWG_ENDPOINT=gw.example.ru:51820\n')
open(f'{SB}/etc/mihomo/config.yaml', 'w').write(
    'mixed-port: 7890\nexternal-controller: 127.0.0.1:9090\nsecret: s3cr3t\n'
    'tun:\n  enable: true\n  device: mihomo\n  stack: system\n\nproxies:\nrules:\n  - MATCH,DIRECT\n')
SERVER_PRIV = 'cHJpdmtleXByaXZrZXlwcml2a2V5cHJpdmtleXByaXY='
open(f'{SB}/etc/wireguard/wg0.conf', 'w').write(
    f'[Interface]\nAddress = 10.10.10.1/24\nListenPort = 51820\nPrivateKey = {SERVER_PRIV}\nMTU = 1420\n\n'
    '[Peer]\n# MikroTik офис\nPublicKey = MTPUB=\nAllowedIPs = 10.10.10.2/32\n')

code = open(SRC, encoding='utf-8').read()
code = re.sub(r"""(?<=['"])/(etc|var|run|root|home|usr/local)/""", lambda m: SB + '/' + m.group(1) + '/', code)
code = code.replace("if __name__ == '__main__':", "if False:")
path = os.path.join(SB, 'vpnbot_sb.py')
open(path, 'w', encoding='utf-8').write(code)

sys.argv = ['vpnbot.py']
spec = importlib.util.spec_from_file_location('vpnbot_sb', path)
B = importlib.util.module_from_spec(spec)
sys.modules['vpnbot_sb'] = B
spec.loader.exec_module(B)

# ---------- подделки ----------
sent = []          # (method, params)
calls = []         # команды run
MID = [1000]
FAKE = {'awg_installed': False, 'awg_up': False, 'ss443': '', 'conns': [], 'wg_dump': None, 'awg_dump': None,
        'mihomo_t_ok': True, 'ping_ok': True}


def fake_tg(method, _timeout=20, **p):
    sent.append((method, p))
    if method in ('sendMessage', 'sendPhoto', 'sendDocument'):
        MID[0] += 1
        return {'message_id': MID[0], 'chat': {'id': p.get('chat_id')}}
    return True


def fake_tg_file(method, chat, field, filename, content, caption=None, kb=None, ttl_kind='files'):
    sent.append((method, {'chat_id': chat, 'filename': filename, 'content': content, 'caption': caption}))
    MID[0] += 1
    return {'message_id': MID[0]}


class R:
    def __init__(self, rc=0, out='', err=''):
        self.returncode, self.stdout, self.stderr = rc, out, err


def wg_dump_default():
    return (f'{SERVER_PRIV}\tSRVPUB=\t51820\toff\n'
            f'MTPUB=\t(none)\t1.2.3.4:51830\t10.10.10.2/32\t{int(time.time()) - 30}\t5000\t9000\t25\n')


KEYN = [0]


def fake_run(cmd, timeout=30, inp=None):
    calls.append(cmd)
    c = cmd if isinstance(cmd, list) else [cmd]
    s = ' '.join(map(str, c))
    if c[0] in ('wg', 'awg'):
        if c[1:2] == ['genkey']:
            KEYN[0] += 1
            return R(0, f'PRIV{KEYN[0]:040d}=\n')
        if c[1:2] == ['genpsk']:
            return R(0, 'PSK' + 'A' * 40 + '=\n')
        if c[1:2] == ['pubkey']:
            return R(0, (inp or '').strip().replace('PRIV', 'PUB') + '\n')
        if c[1:2] == ['show'] and c[-1] == 'dump':
            if c[0] == 'awg':
                if not FAKE['awg_up']:
                    return R(1, '', 'Unable to access interface')
                return R(0, FAKE['awg_dump'] or f'AWGSRVPRIV=\tAWGSRVPUB=\t{c and 51821}\toff\n')
            return R(0, FAKE['wg_dump'] or wg_dump_default())
        if c[1:2] == ['show'] and c[-1] == 'allowed-ips':          # что «на самом деле» пущено на сервер
            if FAKE.get('allowed') is not None:
                return R(0, FAKE['allowed'].get(c[2], ''))
            ps = B.wg_state()['peers'].items()
            return R(0, ''.join(f'{k}\t{p["ip"]}/32\n' for k, p in ps if p['enabled'] and not p.get('wg_off'))
                     if c[0] == 'wg' else
                     ''.join(f'{p["awg"]["pub"]}\t{B.awg_ip(p)}/32\n' for k, p in ps if p.get('awg') and p['enabled']))
        if c[1:2] == ['show'] and c[-1] == 'public-key':
            return R(0, 'AWGSRVPUB=\n' if c[0] == 'awg' else 'SRVPUB=\n')
        return R(0)
    if c[0] == 'bash':
        return R(0)
    if c[0] == 'ip':
        if c[1:3] == ['link', 'show']:
            if c[3] == 'awg0':
                return R(0 if FAKE['awg_up'] else 1)
            return R(0)
        if c[1:3] == ['rule', 'show']:
            return R(0, '100: from all iif wg0 lookup 100\n101: from all iif wg0 prohibit\n'
                        + ('103: from all iif awg0 lookup 100\n104: from all iif awg0 prohibit\n' if FAKE['awg_up'] else ''))
        if c[1:3] == ['route', 'show']:
            return R(0, 'default dev mihomo scope link\n')
        return R(0)
    if c[0] == 'ss':
        return R(0, FAKE['ss443'])
    if c[0] == 'modinfo':
        return R(0 if FAKE['awg_installed'] else 1)
    if c[0] == 'ping':
        return R(0 if FAKE['ping_ok'] else 1, '3 packets transmitted, 3 received, 0% packet loss\nrtt min/avg/max/mdev = 1/2/3/0 ms'
                 if FAKE['ping_ok'] else '3 packets transmitted, 0 received, 100% packet loss')
    if 'mihomo' in s and '-t' in c:
        return R(0 if FAKE['mihomo_t_ok'] else 1, 'configuration file test is successful' if FAKE['mihomo_t_ok'] else 'bad')
    if c[0] == 'systemctl':
        return R(0, '')
    if c[0] == 'hostname':
        return R(0, '192.168.0.90\n')
    return R(0, '')


def fake_api(path, method='GET', body=None, timeout=8):
    calls.append(('api', path, method, body))
    if path.startswith('/connections'):
        return {'downloadTotal': 1000, 'uploadTotal': 500, 'connections': FAKE['conns']}
    if path.startswith('/proxies'):
        return {'proxies': {'PROXY': {'now': 'AUTO', 'all': ['AUTO']}, 'AUTO': {'now': 'NL', 'all': ['NL']},
                            'NL': {'name': 'NL', 'history': [{'delay': 50}]}}}
    if path.startswith('/version'):
        return {'version': 'v1.19.32'}
    return {}


B.tg = fake_tg
B.tg_file = fake_tg_file
B.run = fake_run
B.api = fake_api
B.lan_ip = lambda: '192.168.0.90'
B.public_ip = lambda: '203.0.113.5'
B.wg_qr = lambda conf: b'PNG'
B.send_mail = lambda *a, **k: sent.append(('mail', {'a': a, 'k': k}))
# сеть в тестах не трогаем: поиск соседей для маскировки VLESS и DNS
B.vless_scan = lambda: [{'dom': 'near.example.ru', 'dest': 'near.example.ru:443', 'ms': 12, 'same': True}]
B.dest_near = lambda dest: False
B.ip_operator = lambda ip, fetch=True: ''
B.load_state()


def press(data, uid=100):
    """Нажатие кнопки → (текст, kb) последнего экрана."""
    n = len(sent)
    cq = {'id': 'q', 'from': {'id': uid, 'first_name': 'Owner'}, 'data': data,
          'message': {'chat': {'id': uid}, 'message_id': 5}}
    B.handle_callback(cq)
    out = [x for x in sent[n:] if x[0] in ('editMessageText', 'sendMessage')]
    if not out:
        return None, None
    p = out[-1][1]
    kb = (p.get('reply_markup') or {}).get('inline_keyboard') or []
    return p.get('text'), kb


def say(text, uid=100):
    n = len(sent)
    B.handle_message({'from': {'id': uid, 'first_name': 'Owner'}, 'chat': {'id': uid, 'type': 'private'}, 'text': text, 'message_id': 7})
    out = [x for x in sent[n:] if x[0] in ('editMessageText', 'sendMessage')]
    return (out[-1][1].get('text'), (out[-1][1].get('reply_markup') or {}).get('inline_keyboard') or []) if out else (None, None)


def buttons(kb):
    return [b.get('callback_data') for row in kb or [] for b in row if b.get('callback_data')]
