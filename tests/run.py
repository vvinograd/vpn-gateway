#!/usr/bin/env python3
"""Автотесты бота: запуск — python3 tests/run.py (из build.sh — всегда). Каждый сценарий идёт в своей песочнице,
бот работает с поддельными Telegram, mihomo, wg и SSH. Провал — ненулевой код, Traceback в выводе или ERR у обхода экранов."""
import concurrent.futures, os, subprocess, sys, time

HERE = os.path.dirname(os.path.abspath(__file__))
BOT = os.path.join(HERE, '..', 'vpnbot.py')
TESTS = ['crawl.py'] + sorted((f for f in os.listdir(HERE) if f[0] == 't' and f[1:-3].isdigit() and f.endswith('.py')),
                              key=lambda f: int(f[1:-3]))


def one(name):
    t = time.time()
    try:
        r = subprocess.run([sys.executable, name], cwd=HERE, capture_output=True, text=True, timeout=300,
                           env=dict(os.environ, BOT_SRC=BOT, PYTHONDONTWRITEBYTECODE='1'))
        out, rc = r.stdout + r.stderr, r.returncode
    except subprocess.TimeoutExpired:
        out, rc = 'зависло дольше 5 минут', -1
    bad = rc != 0 or 'Traceback' in out or '\nERR ' in '\n' + out
    return name, bad, out, time.time() - t


def main():
    r = subprocess.run([sys.executable, os.path.join(HERE, 'undef.py'), BOT], capture_output=True, text=True)
    if r.stdout.strip() != '{}':
        print('Неизвестные имена в vpnbot.py:', r.stdout.strip(), r.stderr[-500:])
        return 1
    failed = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=min(8, os.cpu_count() or 2)) as ex:
        for name, bad, out, dt in ex.map(one, TESTS):
            print(f'  {"✗" if bad else "✓"} {name} ({dt:.0f} с)')
            if bad:
                failed.append((name, out))
    for name, out in failed:
        print(f'\n===== {name} =====\n{out[-3000:]}')
    print(f'Тесты: {len(TESTS) - len(failed)} из {len(TESTS)} прошли')
    return 1 if failed else 0


if __name__ == '__main__':
    sys.exit(main())
