#!/usr/bin/env bash
# Собирает install.sh: встраивает vpnbot.py, vpngw.py и server/install-vless.sh, проставляет версию и контрольную сумму.
# Порядок выпуска: поменяй номер в VERSION.in, допиши CHANGELOG.md, запусти ./build.sh, загрузи всё на GitHub.
set -euo pipefail
cd "$(dirname "$0")"
V=$(head -1 VERSION.in | tr -d '[:space:]')
[[ "$V" =~ ^[0-9]+(\.[0-9]+)+$ ]] || { echo "Неверная версия в VERSION.in: $V"; exit 1; }
sed -i -E "s/^BOT_VERSION = '[^']*'/BOT_VERSION = '$V'/" vpnbot.py
python3 -m py_compile vpnbot.py src/vpngw.py
# одно имя функции дважды — вторая молча подменяет первую (так в 2.9 сломалась проверка здоровья шлюза)
python3 - <<'PYCHECK'
import ast, collections, sys
for f in ('vpnbot.py', 'src/vpngw.py'):
    names = [n.name for n in ast.parse(open(f, encoding='utf-8').read()).body
             if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))]
    dup = [k for k, v in collections.Counter(names).items() if v > 1]
    if dup:
        sys.exit(f'{f}: функция объявлена дважды: {", ".join(dup)}')
    # то же для глобальных переменных: второе «x = …» на верхнем уровне молча затирает первое
    tree = ast.parse(open(f, encoding='utf-8').read())
    gv = [t.id for n in tree.body if isinstance(n, ast.Assign) for t in n.targets if isinstance(t, ast.Name)]
    gv += [n.target.id for n in tree.body if isinstance(n, ast.AnnAssign) and isinstance(n.target, ast.Name)]
    gdup = [k for k, v in collections.Counter(gv).items() if v > 1]
    if gdup:
        sys.exit(f'{f}: глобальная переменная задана дважды: {", ".join(gdup)}')
PYCHECK
bash -n server/install-vless.sh
# автотесты бота (≈1 мин); SKIP_TESTS=1 ./build.sh — пропустить, но выпуск без них не собирать
if [ -z "${SKIP_TESTS:-}" ]; then
    echo "Автотесты…"
    python3 tests/run.py || { echo "Тесты не прошли — install.sh не собран"; exit 1; }
fi
b64() { gzip -9c "$1" | base64 -w0; }
{
  sed -n '1,/^#@PAYLOADS@$/p' src/install.sh | sed '$d' | sed "s/^GW_VERSION=\"__VERSION__\"/GW_VERSION=\"$V\"/"
  echo "P_VPNBOT='$(b64 vpnbot.py)'"
  echo "P_VPNGW='$(b64 src/vpngw.py)'"
  echo "P_VLESS='$(b64 server/install-vless.sh)'"
  sed -n '/^#@PAYLOADS@$/,$p' src/install.sh | sed '1d'
} > install.sh
chmod +x install.sh
bash -n install.sh
grep -q "^GW_VERSION=\"$V\"" install.sh || { echo "Версия не подставилась"; exit 1; }
echo "$V $(sha256sum install.sh | cut -d' ' -f1)" > VERSION
echo "Собрано: install.sh v$V ($(du -h install.sh | cut -f1)), VERSION обновлён"
