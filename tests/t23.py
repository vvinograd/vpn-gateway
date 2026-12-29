from harness import *
# 2.15.2: обновление берёт свежую сумму с GitHub, а не ту, что запомнил при прошлой проверке
import hashlib
B.time = types.SimpleNamespace(**{k: getattr(time, k) for k in dir(time) if not k.startswith('_')}); slept = []
B.time.sleep = slept.append
B.UPDATE_DIR = tempfile.mkdtemp(dir=SB)
new, old = b'#!/bin/bash\necho new\n', b'#!/bin/bash\necho old\n'
sha = lambda x: hashlib.sha256(x).hexdigest()
files = []
def fetch(url, timeout=30, binary=False):
    if 'VERSION' in url: return '99.2 ' + sha(new)
    if 'CHANGELOG' in url: return ''
    return files.pop(0) if len(files) > 1 else files[0]
B.fetch = fetch
started = lambda i: [c for c in calls[i:] if isinstance(c, list) and c[0] == 'systemd-run']
B.state['upd'] = {'latest': '99.1', 'sha': sha(old)}                 # вчерашняя проверка, а на GitHub уже 99.2
files[:] = [new]; i = len(calls); B.start_self_update(100)
assert started(i) and B.state['upd_pending']['to'] == '99.2' and not slept
files[:] = [old, old, new]; i = len(calls); B.start_self_update(100); assert started(i) and slept == [20, 20], slept
files[:] = [old]; i = len(calls)                                       # так и не сошлось — не ставим
try: B.start_self_update(100); assert 0
except RuntimeError as e: assert 'разных версий' in str(e)
assert not started(i)
print('ok')
