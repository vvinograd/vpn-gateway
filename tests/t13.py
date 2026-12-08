from harness import *
# AmneziaWG включён в копии, а на новом сервере его нет (после переезда) — бот чинит сам с прежними ключами
B.state['awg'] = {'on': True, 'port': 51821, 'priv': 'AWGPRIV=', 'pub': 'AWGSRVPUB=', 'net': '10.11.11',
                  'params': B.awg_params()}
FAKE['awg_installed'] = False; FAKE['awg_up'] = False
B.shutil.which = (lambda real: (lambda n: None if n == 'awg' else real(n)))(B.shutil.which)
ic, st = B.awg_status(); print(ic, st)
assert ic == '🔴' and 'после переезда' in st
t, kb = press('prt'); assert 'prt:awg:fix' in buttons(kb), buttons(kb)
n = len(sent)
# установка «не удалась» (поддельный apt ничего не ставит) — честное сообщение, без падения
msg = B.awg_heal(force=True); print(msg)
assert 'не удалось' in msg and not B.proto_rt.get('job')
assert B.awg_heal() == ''                      # повтор не раньше чем через 6 часов
ic, st = B.awg_status(); print(st); assert 'следующая попытка' in st
# установка «удалась»
FAKE['awg_installed'] = True; FAKE['awg_up'] = True
B.shutil.which = lambda n: '/usr/bin/' + n
B.awg_heal_rt['ts'] = 0; FAKE['awg_up'] = False
orig = B.awg_setup_job
def ok_setup(port, report):
    report('⏳ Ставлю'); FAKE['awg_up'] = True
B.awg_setup_job = ok_setup
msg = B.awg_heal(force=True); print(msg); assert 'снова работает' in msg
assert B.awg_heal(force=True) == ''            # уже работает — чинить нечего
