#!/usr/bin/env python3
# Telegram-бот для VPN-шлюза: mihomo + WireGuard + MikroTik.
# Только стандартная библиотека Python, внешних зависимостей нет.
BOT_VERSION = '2.15.2'   # подставляется build.sh из файла VERSION
import base64
import calendar
import collections
import hashlib
import hmac
import html
import http.cookies
import http.server
import ipaddress
import platform
import random
import sys
import json
import os
import re
import shlex
import secrets
import shutil
import signal
import smtplib
import socket
import ssl
import subprocess
import tempfile
import threading
import time
import traceback
import uuid
import urllib.error
import urllib.parse
import urllib.request
import zlib
from datetime import date, datetime, timedelta, timezone
from email.message import EmailMessage
from email.utils import formataddr, formatdate, make_msgid

# ---------------- настройки ----------------
ENV_FILE = '/etc/vpnbot.env'
STATE_FILE = '/var/lib/vpnbot/state.json'
MIHOMO_CFG = '/etc/mihomo/config.yaml'
MIHOMO_TEST_CFG = '/etc/mihomo/config.test.yaml'
MIHOMO_BAK_CFG = '/etc/mihomo/config.yaml.bak-bot'
NOTIFY_ENV = '/etc/vpnnotify.env'
VERSION_FILE = '/etc/vpngw/version'
UPDATE_DIR = '/var/lib/vpngw/update'
UPDATE_RESULT = '/var/lib/vpngw/update-result'
ALIVE_FILE = '/var/lib/vpnbot/alive'
GEO_DIR = '/etc/mihomo'
GEO_MARK = '/etc/mihomo/.geo-source'
GEO_SRC = 'runetfreedom'
GEO_URL = 'https://github.com/runetfreedom/russia-v2ray-rules-dat/releases/latest/download/'
RU_DNS = ['77.88.8.8', '77.88.8.1']
GB = 1 << 30
SUB_REMIND = (1, 2, 3)            # за сколько дней напоминать об окончании подписки
SRV_DEFAULTS = {'disk': 90, 'ram': 90, 'cpu': 90}
# сервисы, которые можно отправить через выбранную подписку (категории баз runetfreedom/v2fly)
SERVICES = {
    'google': ('Google: поиск, аккаунт, Gemini, Gmail', ['GEOSITE,google', 'GEOSITE,google-gemini',
                                                         'GEOSITE,google-deepmind']),
    'youtube': ('YouTube', ['GEOSITE,youtube']),
    'openai': ('ChatGPT', ['GEOSITE,openai']),
    'ai': ('Другие зарубежные ИИ (Claude, Copilot…)', ['GEOSITE,category-ai-!cn']),
    'telegram': ('Telegram', ['GEOSITE,telegram', 'GEOIP,telegram,no-resolve']),
    'meta': ('Instagram, Facebook, WhatsApp', ['GEOSITE,meta', 'GEOSITE,facebook', 'GEOIP,facebook,no-resolve']),
    'netflix': ('Netflix', ['GEOSITE,netflix', 'GEOIP,netflix,no-resolve']),
    'spotify': ('Spotify', ['GEOSITE,spotify']),
}
# Режим «Только выбранные сервисы» (как маршруты на MikroTik): через VPN — только отмеченное, остальное напрямую.
# Домены сервисов шлюз видит сам (DNS клиентов идёт через него), а для приложений, которые ходят прямо на IP
# (Telegram, Meta, X, Netflix), добавлены их подсети.
LIST_CATALOG = {
    'youtube': ('YouTube', ['GEOSITE,youtube'], True),
    'telegram': ('Telegram', ['GEOSITE,telegram', 'GEOIP,telegram,no-resolve'], True),
    'whatsapp': ('WhatsApp', ['GEOSITE,whatsapp'], True),
    'meta': ('Instagram, Facebook, Threads', ['GEOSITE,instagram', 'GEOSITE,facebook', 'GEOSITE,meta',
                                              'GEOIP,facebook,no-resolve'], True),
    'twitter': ('X (Twitter)', ['GEOSITE,twitter', 'GEOSITE,x', 'GEOIP,twitter,no-resolve'], True),
    'discord': ('Discord', ['GEOSITE,discord'], True),
    'ai': ('ChatGPT, Claude, Grok, Perplexity и другие ИИ', ['GEOSITE,openai', 'GEOSITE,anthropic', 'GEOSITE,xai',
                                                            'GEOSITE,perplexity', 'GEOSITE,category-ai-!cn'], True),
    'gemini': ('Gemini и Google AI Studio', ['GEOSITE,google-gemini', 'GEOSITE,google-deepmind'], True),
    'dev': ('Cursor, GitHub, Docker, JetBrains', ['GEOSITE,cursor', 'GEOSITE,github', 'GEOSITE,docker',
                                                  'GEOSITE,jetbrains'], True),
    'work': ('Notion, Figma, Canva, Slack, Zoom', ['GEOSITE,notion', 'GEOSITE,figma', 'GEOSITE,canva',
                                                   'GEOSITE,slack', 'GEOSITE,zoom'], True),
    'linkedin': ('LinkedIn', ['GEOSITE,linkedin'], True),
    'media': ('Reddit, Medium, Pinterest, Quora, Patreon, SoundCloud, Tumblr',
              ['GEOSITE,reddit', 'GEOSITE,medium', 'GEOSITE,pinterest', 'GEOSITE,quora', 'GEOSITE,patreon',
               'GEOSITE,soundcloud', 'GEOSITE,tumblr'], True),
    'tiktok': ('TikTok', ['GEOSITE,tiktok'], True),
    'signal': ('Signal, Viber', ['GEOSITE,signal', 'GEOSITE,viber'], True),
    'netflix': ('Netflix', ['GEOSITE,netflix', 'GEOIP,netflix,no-resolve'], True),
    'spotify': ('Spotify', ['GEOSITE,spotify'], True),
    'twitch': ('Twitch', ['GEOSITE,twitch'], False),
    'google': ('Google целиком (поиск, Gmail, Диск)', ['GEOSITE,google', 'GEOIP,google,no-resolve'], False),
    'microsoft': ('Microsoft (Copilot, OneDrive, обновления — много трафика)', ['GEOSITE,microsoft'], False),
    'hw': ('Драйверы Intel и NVIDIA', ['GEOSITE,intel', 'GEOSITE,nvidia'], False),
    'blocked': ('Всё остальное заблокированное в РФ (список РКН)', ['GEOSITE,ru-blocked',
                                                                   'GEOIP,ru-blocked,no-resolve'], False),
}
LIST_DEFAULT = [k for k, x in LIST_CATALOG.items() if x[2]]


def via_rule(x, target):
    """'GEOIP,telegram,no-resolve' → 'GEOIP,telegram,PROXY,no-resolve'"""
    a = x.split(',')
    return f'{a[0]},{a[1]},{target}' + (',no-resolve' if x.endswith('no-resolve') else '')


API = 'http://127.0.0.1:9090'
PROXY_URL = 'http://127.0.0.1:7890'
PROVIDER = 'sub'
SELECT_GROUP = 'PROXY'
AUTO_GROUP = 'AUTO'
WG_IF = 'wg0'
WG_CONF = f'/etc/wireguard/{WG_IF}.conf'
LAN2_CONF = '/etc/vpngw/lan2.conf'   # второй сетевой порт («шлюз в разрыв»), настраивает vpngw-setup
PEERS_PAGE = 12
WATCH_EVERY = 30          # как часто проверять состояние, сек
TRAFFIC_EVERY = 60        # как часто учитывать трафик, сек
WG_STALE = 210            # туннель считается упавшим, если рукопожатия не было дольше, сек
SPEED_URL = 'https://fsn1-speed.hetzner.com/1GB.bin'
SPEED_BYTES = 25_000_000
HIDE_RE = re.compile(r'поддерживается|Превышено', re.I)
MODES = {
    'fast': '⚡ Самый быстрый',
    'stable': '🛡 Стабильный',
    'priority': '📋 По приоритету',
    'custom': '🎛 Свои настройки',
}
MODE_HELP = {
    'fast': 'Всегда самый быстрый сервер. Переключается часто, из-за этого могут рваться звонки и загрузки.',
    'stable': 'Держится за текущий сервер и меняет его, только если он упал или другой заметно быстрее. Рекомендуется.',
    'priority': 'Работает через первый живой сервер из вашего списка. Упал — берёт следующий, вернулся — возвращается к нему.',
    'custom': 'Ваши значения интервала проверки и порога переключения.',
}
PRESETS = {'fast': (120, 50), 'stable': (300, 300)}
INTERVALS = [30, 60, 120, 300, 600, 1800]
TOLERANCES = [30, 50, 100, 200, 300, 500, 1000]
CFG_FORMAT = 6            # 4: замеры пинга и скорости всегда через выбранный сервер; 5: MAX и проверки IP — напрямую;
#                           6: вход PROBE для диагностики сбоев (проверка «доступен ли сервер из-за границы»)
# Российские приложения (MAX и т.п.) узнают внешний IP через несколько сервисов и сравнивают ответы.
# Если часть проверок уходит через VPN, адреса расходятся, и приложение жалуется на VPN.
# Поэтому сами приложения и эти сервисы всегда идут напрямую, в любом режиме маршрутизации.
RU_APPS_DIRECT = ['DOMAIN-SUFFIX,max.ru', 'DOMAIN-SUFFIX,oneme.ru', 'DOMAIN-SUFFIX,okcdn.ru',
                  'DOMAIN-SUFFIX,gosuslugi.ru', 'DOMAIN-SUFFIX,trace-flow.ru',
                  'DOMAIN-SUFFIX,ifconfig.me', 'DOMAIN,api.ipify.org', 'DOMAIN,checkip.amazonaws.com',
                  'DOMAIN,ipv4-internet.yandex.net', 'DOMAIN,ipv6-internet.yandex.net', 'DOMAIN,ip.mail.ru',
                  'IP-CIDR,155.212.204.0/24']
# свой адрес выхода бот узнаёт через сервис, которого нет в списке выше
EXIT_IP_URLS = ('https://ipv4.icanhazip.com', 'https://ipinfo.io/ip')
WG_IOS = 'https://apps.apple.com/app/wireguard/id1441195209'
WG_ANDROID = 'https://play.google.com/store/apps/details?id=com.wireguard.android'
AMNEZIA_NOTE = 'Если у вас уже стоит AmneziaWG, можно сканировать QR-код ею — WireGuard ставить не нужно.'
NOTIFY_KINDS = [
    ('switch', '🔁 Смена сервера'),
    ('dead', '🔴 Недоступность VPN'),
    ('tunnel', '🔌 Связь с MikroTik и пирами'),
    ('billing', '📅 Подписка, сроки и лимиты клиентов'),
    ('server', '🖥 Состояние сервера (диск, память, процессор)'),
    ('actions', '👤 Действия админов, запуск, обновления'),
    ('backup', '💾 Резервные копии'),
    ('zapret', '🚀 zapret: сервисы напрямую и их переход на VPN'),
    ('os', '🐧 Обновления Ubuntu и Xray, ночная перезагрузка'),
    ('svc', '🩺 Монитор сервисов через VPN'),
    ('block', '🚧 Похоже на блокировку: клиенты пропали, адрес недоступен из России'),
]
UI_FILE = '/var/lib/vpnbot/ui.json'      # чистый чат: живое меню, отправленные сообщения, таймеры удаления
CLEAN_DEFAULTS = {'files': 3600, 'backup': 86400, 'notif': 86400}
CLEAN_TTLS = [(600, '10 мин'), (3600, '1 час'), (86400, '24 часа'), (0, 'не удалять')]
TG_DEL_MAX = 47 * 3600                   # Telegram даёт удалять сообщения только в первые 48 часов


def log(*a):
    print(time.strftime('%d.%m %H:%M:%S'), *a, flush=True)


def load_env():
    env = {}
    if not os.path.exists(ENV_FILE):
        return env
    with open(ENV_FILE, encoding='utf-8') as f:
        for line in f:
            line = line.strip()
            if line and not line.startswith('#') and '=' in line:
                k, v = line.split('=', 1)
                env[k.strip()] = v.strip()
    return env


CLI_MODE = len(sys.argv) > 1 and sys.argv[1].startswith('--')
ENV = load_env()
if not CLI_MODE and not ENV.get('BOT_TOKEN'):
    sys.exit(f'Нет BOT_TOKEN в {ENV_FILE}')
TOKEN = ENV.get('BOT_TOKEN', '')
OWNER = int(ENV.get('ADMIN_ID') or 0)
UPDATE_REPO = ENV.get('UPDATE_REPO', 'vvinograd/vpn-gateway')
UPDATE_BRANCH = ENV.get('UPDATE_BRANCH', 'main')
WG_NET = ENV.get('WG_NET', '10.10.10')            # первые три октета подсети туннеля
WG_ENDPOINT_DEFAULT = ENV.get('WG_ENDPOINT', '')  # адрес для подключения клиентов
SHOW_MIKROTIK = ENV.get('MIKROTIK', '1') != '0'
GW_NAME = ENV.get('GW_NAME', 'VPN-шлюз')
try:
    with open(MIHOMO_CFG, encoding='utf-8') as _f:
        SECRET = re.search(r'^secret:\s*(\S+)', _f.read(), re.M).group(1)
except Exception:
    if not CLI_MODE:
        raise
    SECRET = ''

h = html.escape
proxy_opener = urllib.request.build_opener(
    urllib.request.ProxyHandler({'http': PROXY_URL, 'https': PROXY_URL}))
direct_opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

# ---------------- состояние ----------------
lock = threading.RLock()
# Конфиг mihomo меняют несколько потоков (маршрутизация, клиенты VLESS, режим TUN): по одному, иначе общий
# проверочный файл и сам конфиг перезаписывают друг друга. Порядок блокировок всегда: mihomo_lock → lock.
mihomo_lock = threading.RLock()


def with_mihomo_lock(fn):
    def wrapped(*a, **k):
        with mihomo_lock:
            return fn(*a, **k)
    wrapped.__name__, wrapped.__doc__ = fn.__name__, fn.__doc__
    return wrapped
state = {'admins': {}, 'events': [], 'traffic': {}, 'pending': {}, 'rejected': {}, 'last_raw': None,
         'vpn': None, 'email': None, 'wg': None}
awaiting = {}
last_manual = [0.0]       # когда админ последний раз менял сервер вручную
prio_streak = {}
speed_lock = threading.Lock()


def default_notify():
    return {k: True for k, _ in NOTIFY_KINDS}


STATE_BAK = STATE_FILE + '.bak'           # последняя удачная копия, не старше часа
state_rt = {'bak': 0.0, 'broken': None}


def save_state():
    with lock:
        os.makedirs(os.path.dirname(STATE_FILE), exist_ok=True)
        tmp = STATE_FILE + '.tmp'
        with open(tmp, 'w', encoding='utf-8') as f:
            json.dump(state, f, ensure_ascii=False)
        os.chmod(tmp, 0o600)
        if time.time() - state_rt['bak'] > 3600 and os.path.exists(STATE_FILE):
            try:                                      # раз в час: прежний файл — в запасную копию (если он цел)
                read_state_file(STATE_FILE)
                shutil.copy2(STATE_FILE, STATE_BAK)
                os.chmod(STATE_BAK, 0o600)
                state_rt['bak'] = time.time()
            except (OSError, ValueError) as e:
                log('запасная копия состояния:', e)
        os.replace(tmp, STATE_FILE)


def read_state_file(path):
    with open(path, encoding='utf-8') as f:
        d = json.load(f)
    if not isinstance(d, dict):
        raise ValueError('не словарь')
    return d


def load_state():
    """Испорченный файл состояния не затирается настройками по умолчанию: он откладывается в сторону, берётся
    запасная копия (не старше часа), а если и её нет — бот не запускается (клиенты, админы, подписки целы)."""
    try:
        state.update(read_state_file(STATE_FILE))
    except FileNotFoundError:
        pass
    except Exception as e:
        bad = f'{STATE_FILE}.broken-{time.strftime("%Y%m%d-%H%M%S")}'
        try:
            shutil.copy2(STATE_FILE, bad)
        except OSError:
            bad = STATE_FILE
        log(f'ошибка чтения состояния: {e}; файл сохранён как {bad}')
        try:
            state.update(read_state_file(STATE_BAK))
            state_rt['broken'] = {'err': str(e)[:200], 'file': bad,
                                  'bak_ts': os.path.getmtime(STATE_BAK)}
            state_rt['bak'] = time.time()     # исправную запасную копию не затирать испорченным файлом
            log('состояние взято из запасной копии', STATE_BAK)
        except Exception as e2:
            sys.exit(f'Файл состояния {STATE_FILE} повреждён ({e}), запасной копии нет ({e2}). Бот не запускается, '
                     f'чтобы не затереть данные. Копия испорченного файла: {bad}. Восстановите его или резервную '
                     'копию (sudo vpngw-setup → Восстановить из резервной копии).')
    state.setdefault('rejected', {})
    adm = state['admins']
    if OWNER and str(OWNER) not in adm:
        adm[str(OWNER)] = {'name': str(OWNER), 'notify': default_notify()}
    for a in adm.values():
        a.setdefault('notify', default_notify())
        for k, _ in NOTIFY_KINDS:
            a['notify'].setdefault(k, True)
    for p in ((state.get('wg') or {}).get('peers') or {}).values():   # 2.10: признак «по числу операторов» ошибался
        p.pop('ops24', None)
        if str((p.get('shared') or {}).get('why', '')).startswith('за сутки подключался'):
            p.pop('shared', None)
    save_state()


def is_admin(uid):
    return str(uid) in state['admins']


def is_owner(uid):
    return uid == OWNER


def admin_name(uid):
    a = state['admins'].get(str(uid))
    return a['name'] if a else str(uid)


def user_label(u):
    name = ' '.join(x for x in (u.get('first_name'), u.get('last_name')) if x) or str(u.get('id'))
    if u.get('username'):
        name += f' (@{u["username"]})'
    return name


def touch_admin(u):
    a = state['admins'].get(str(u['id']))
    if a is not None:
        name = user_label(u)
        if a.get('name') != name:
            with lock:
                a['name'] = name
                save_state()


def add_event(text):
    with lock:
        state['events'].append([time.time(), text])
        state['events'] = state['events'][-100:]
        save_state()


# ---------------- Telegram ----------------
def tg(method, _timeout=20, **params):
    if params.get('chat_id') == CLI_CHAT or params.get('callback_query_id') == 'cli':
        return cli_tg(method, params)     # консоль на сервере: экран — в терминал
    if CLI_NO_TG:
        return None                       # консоль без бота: Telegram может быть недоступен — не ждём
    if getattr(CTX, 'cli_bg', False) and method in TG_RETRY:
        threading.Thread(target=tg, args=(method, _timeout), kwargs=params, daemon=True).start()
        return None                       # уведомления из консоли — в фоне, чтобы консоль не ждала Telegram
    if LINK_MODE:                         # ведомый шлюз: в Telegram ходит главный бот
        if method in ('getUpdates', 'setMyCommands', 'getMe'):
            return None
        return link_call({'t': 'call', 'm': method, 'p': params}, _timeout + 15)
    data = json.dumps(params).encode()
    url = f'https://api.telegram.org/bot{TOKEN}/{method}'
    last = None
    # Отправку сообщений повторяем: пока mihomo перезапускается (применение настроек, обновление),
    # Telegram недоступен несколько секунд, а напрямую из России может не открываться совсем.
    # Связи уже нет (недавняя неудача) — без повторов: сообщение встанет в очередь, а циклы бота не будут
    # минутами ждать Telegram (иначе сторож зависания счёл бы их зависшими).
    retry = method in TG_RETRY and time.time() - tg_rt.get('net_err', 0) > 120
    for pause in ((3, 7, 15) if retry else ()) + (None,):
        # сначала через VPN, если mihomo лежит — напрямую
        for opener in (proxy_opener, direct_opener):
            req = urllib.request.Request(url, data=data, headers={'Content-Type': 'application/json'})
            try:
                with opener.open(req, timeout=_timeout) as r:
                    return json.load(r).get('result')
            except urllib.error.HTTPError as e:
                body = e.read().decode(errors='ignore')
                tg_rt['http_err'] = (method, e.code, body[:300])
                if not re.search(r'message is not modified|message to (delete|edit) not found|'
                                 r"message can't be (deleted|edited)|WIDGET_NOT_ALLOWED", body):
                    log('Telegram', method, e.code, body[:200])
                if e.code == 429:             # Telegram просит притормозить — фоновые обновления экранов ждут
                    m = re.search(r'"retry_after"\s*:\s*(\d+)', body)
                    tg_rt['flood_until'] = time.time() + (int(m.group(1)) if m else 30) + 5
                if method == 'getUpdates':
                    tg_rt['err'] = f'HTTP {e.code} {body[:120]}'
                return None
            except Exception as e:
                last = e
        if pause:
            time.sleep(pause)
    log('Telegram недоступен:', method, last)
    tg_rt['net_err'] = time.time()        # сеть или Telegram недоступны — уведомления встанут в очередь
    if method == 'getUpdates':
        tg_rt['err'] = str(last)[:160]
    return None


TG_RETRY = {'sendMessage', 'sendDocument', 'sendPhoto'}
TG_DOWN_MAIL = 600                  # столько Telegram молчит — письмо на почту админам
tg_rt = {'down': None, 'mailed': False, 'err': ''}


def tg_down_text(since):
    lines = [f'Бот «{GW_NAME}» не может связаться с Telegram с {time.strftime("%H:%M", time.localtime(since))} '
             f'({fmt_dur(time.time() - since)}). Ошибка: {tg_rt.get("err") or "нет ответа"}.', '']
    try:
        now = api(f'/proxies/{SELECT_GROUP}', timeout=4)['now']
        if now == AUTO_GROUP:
            now = 'автовыбор → ' + api(f'/proxies/{AUTO_GROUP}', timeout=4)['now']
        lines.append(f'mihomo работает, сервер: {now}.')
    except Exception:
        lines.append('mihomo не отвечает — VPN, скорее всего, не работает.')
    lines += ['', 'Управление без Telegram — по SSH на сервер шлюза:',
              '  sudo vpngw            — меню бота прямо в консоли',
              '  sudo vpngw tg test    — проверить связь с Telegram (через VPN и напрямую)',
              '  sudo vpngw diag       — самодиагностика',
              '  sudo vpngw direct on  — аварийно: клиенты WireGuard напрямую, без VPN',
              '', 'Когда связь вернётся, бот напишет в Telegram.']
    return '\n'.join(lines)


def tg_watch(ok):
    """Вызывается после каждого getUpdates: долго нет связи с Telegram — письмо, связь вернулась — отбой."""
    now = time.time()
    if not ok:
        tg_rt['down'] = tg_rt['down'] or now
        if not tg_rt['mailed'] and now - tg_rt['down'] >= TG_DOWN_MAIL:
            tg_rt['mailed'] = True
            add_event('Telegram недоступен больше 10 минут')
            e = email_cfg()
            if e['enabled'] and e['to'] and e['smtp'].get('host'):
                body = tg_down_text(tg_rt['down'])
                threading.Thread(target=mail_safe, args=(f'{GW_NAME}: нет связи с Telegram', body),
                                 daemon=True).start()
        return
    if state.get('outbox'):
        threading.Thread(target=outbox_flush, daemon=True).start()
    if tg_rt['down']:
        since, mailed = tg_rt['down'], tg_rt['mailed']
        tg_rt.update(down=None, mailed=False, err='')
        if now - since >= TG_DOWN_MAIL:
            dur = fmt_dur(now - since)
            add_event(f'Связь с Telegram восстановлена (не было {dur})')
            notify('dead', f'🟢 <b>Связь с Telegram восстановлена</b>\nНе было {dur}, '
                           f'с {time.strftime("%H:%M", time.localtime(since))}.' +
                   ('\nВо время сбоя отправлено письмо на почту.' if mailed else ''), auto=not mailed)


def mail_safe(subject, body):
    try:
        send_mail(subject, body + f'\n\nВремя: {time.strftime("%d.%m.%Y %H:%M:%S")}')
    except Exception as ex:
        log('ошибка почты:', ex)
        e = email_cfg()
        with lock:
            e['last_error'] = f'{time.strftime("%d.%m %H:%M")} {ex}'
            save_state()


def tg_file(method, chat, field, filename, content, caption=None, kb=None, ttl_kind='files'):
    if chat == CLI_CHAT:
        return cli_file(filename, content, caption, kb)
    if CLI_NO_TG:
        return None
    if LINK_MODE:
        res = link_call({'t': 'file', 'm': method, 'chat': chat, 'field': field, 'filename': filename,
                         'b64': base64.b64encode(content).decode(), 'caption': caption, 'kb': kb}, 150)
        if res and ttl_kind:
            track(chat, res['message_id'], clean_ttl(chat, ttl_kind))
        return res
    boundary = uuid.uuid4().hex
    parts = []

    def add(name, value):
        parts.append(f'--{boundary}\r\nContent-Disposition: form-data; name="{name}"\r\n\r\n{value}\r\n'.encode())
    add('chat_id', chat)
    if caption:
        add('caption', caption)
        add('parse_mode', 'HTML')
    if kb:
        add('reply_markup', json.dumps({'inline_keyboard': kb}))
    parts.append(f'--{boundary}\r\nContent-Disposition: form-data; name="{field}"; filename="{filename}"\r\n'
                 f'Content-Type: application/octet-stream\r\n\r\n'.encode() + content + b'\r\n')
    parts.append(f'--{boundary}--\r\n'.encode())
    data = b''.join(parts)
    url = f'https://api.telegram.org/bot{TOKEN}/{method}'
    for pause in (5, 15, None):
        for opener in (proxy_opener, direct_opener):
            req = urllib.request.Request(url, data=data, headers={
                'Content-Type': f'multipart/form-data; boundary={boundary}'})
            try:
                with opener.open(req, timeout=120) as r:
                    res = json.load(r).get('result')
                if res and ttl_kind:
                    track(chat, res['message_id'], clean_ttl(chat, ttl_kind))
                return res
            except urllib.error.HTTPError as e:
                log('Telegram', method, e.code, e.read().decode(errors='ignore')[:200])
                return None
            except Exception as e:
                log('Telegram недоступен:', method, e)
        if pause:
            time.sleep(pause)
    return None


def btn(text, data):
    return {'text': text, 'callback_data': data}


# ---------------- чистый чат ----------------
# В чате всегда одно «живое» меню. Ответы на ввод и новые экраны заменяют его (старое удаляется),
# сообщения админа удаляются после обработки, файлы и уведомления — по таймеру.
CTX = threading.local()          # чат, для которого сейчас обрабатывается нажатие или сообщение
ui = {'menu': {}, 'msgs': {}, 'del': [], 'wid': {}, 'issue': 0}   # wid: сообщения-виджеты
ui_lock = threading.Lock()


def ui_load():
    try:
        with open(UI_FILE, encoding='utf-8') as f:
            d = json.load(f)
        for k in ui:
            if isinstance(d.get(k), type(ui[k])):
                ui[k] = d[k]
    except FileNotFoundError:
        pass
    except Exception as e:
        log('ошибка чтения ui.json:', e)


def ui_save():
    with ui_lock:
        try:
            os.makedirs(os.path.dirname(UI_FILE), exist_ok=True)
            tmp = UI_FILE + '.tmp'
            with open(tmp, 'w', encoding='utf-8') as f:
                json.dump(ui, f)
            os.replace(tmp, UI_FILE)
        except Exception as e:
            log('ui.json:', e)


def clean_cfg(uid):
    a = state['admins'].get(str(uid))
    if a is None:
        return dict(CLEAN_DEFAULTS)
    c = a.setdefault('clean', {})
    for k, v in CLEAN_DEFAULTS.items():
        c.setdefault(k, v)
    return c


def clean_ttl(chat, kind):
    if kind in ('keep', None):
        return None
    try:
        return clean_cfg(chat).get(kind) or None
    except Exception:
        return None


def track(chat, mid, ttl=None):
    """Запомнить сообщение бота (для «Очистить чат») и, если нужно, когда его удалить."""
    if chat == CLI_CHAT:
        return
    now = time.time()
    with ui_lock:
        msgs = ui['msgs'].setdefault(str(chat), {})
        msgs[str(mid)] = now
        for k in [k for k, t in msgs.items() if now - t > 48 * 3600]:
            msgs.pop(k, None)
        if ttl:
            ui['del'].append([now + min(ttl, TG_DEL_MAX), chat, mid])
    ui_save()


def tg_del(chat, mid):
    """Удалить сообщение; если Telegram не даёт (старше 48 часов) — хотя бы убрать кнопки."""
    with ui_lock:
        ui['msgs'].get(str(chat), {}).pop(str(mid), None)
    if tg('deleteMessage', chat_id=chat, message_id=mid):
        return True
    tg('editMessageReplyMarkup', chat_id=chat, message_id=mid, reply_markup={'inline_keyboard': []})
    return False


def del_tick():
    now = time.time()
    with ui_lock:
        due = [d for d in ui['del'] if d[0] <= now]
        ui['del'] = [d for d in ui['del'] if d[0] > now]
    for _, chat, mid in due:
        if ui['menu'].get(str(chat)) != mid:
            tg_del(chat, mid)
    if due:
        ui_save()


def set_menu(chat, mid):
    """Сделать сообщение живым меню чата; прежнее меню удаляется."""
    with ui_lock:
        old = ui['menu'].get(str(chat))
        ui['menu'][str(chat)] = mid
        ui['del'] = [d for d in ui['del'] if not (d[1] == chat and d[2] == mid)]
    if old and old != mid:
        tg_del(chat, old)
    ui_save()


def raw_send(chat, text, kb=None, ttl_kind=None):
    doc = getattr(text, 'doc', None)
    if doc and chat != CLI_CHAT:
        st = admin_style(chat)
        if st in WIDGET_TPL:
            r = send_widget(chat, doc, kb, tpl=st)
            if r:
                track(chat, r['message_id'], clean_ttl(chat, ttl_kind))
                return r
    p = {'chat_id': chat, 'text': fit_text(text), 'parse_mode': 'HTML', 'disable_web_page_preview': True}
    if kb:
        p['reply_markup'] = {'inline_keyboard': kb}
    r = tg('sendMessage', **p)
    if r:
        track(chat, r['message_id'], clean_ttl(chat, ttl_kind))
    return r


def send(chat, text, kb=None):
    # В ответ на действие админа в его чате — это новый экран: он заменяет живое меню.
    if getattr(CTX, 'chat', None) != chat:
        return raw_send(chat, text, kb)
    if kb is None and '/cancel' in text:
        kb = [[btn('✖️ Отмена', 'menu')]]
    r = raw_send(chat, text, kb)
    if r:
        set_menu(chat, r['message_id'])
    return r


def edit(chat, mid, text, kb=None):
    return put_screen(chat, mid, text, kb)[0]


IMPORTANT = ('dead', 'tunnel', 'server', 'billing')


QUIET_KEEP = 60


def quiet_on():
    return state.get('quiet', True)


def quiet_log(text):
    """Бот справился сам — не беспокоим, но записываем: 🔔 Уведомления → «🤫 Что починил сам»."""
    with lock:
        q_ = state.setdefault('quiet_log', [])
        q_.append([time.time(), plain(text).strip()[:400]])
        del q_[:-QUIET_KEEP]
        save_state()


def notify(kind, text, exclude=None, keep=None, auto=False):
    """keep=True — важное: висит, пока не нажмут «✔️ Понятно». Иначе удаляется по таймеру админа.
    auto=True — бот уже справился сам, от человека ничего не нужно: в тихом режиме только запись в журнал."""
    if auto and quiet_on():
        quiet_log(text)
        return 0
    if keep is None:
        keep = kind in IMPORTANT and not text.startswith('🟢')
    text = keep_doc(gw_prefix(text), text)
    with lock:
        targets = [int(uid) for uid, a in state['admins'].items()
                   if a['notify'].get(kind, True) and int(uid) != exclude
                   and (LINK_MODE or 'm' in gw_allowed(int(uid)))]
    sent = 0
    for uid in targets:
        if raw_send(uid, text, [[btn('✔️ Понятно', 'ok'), btn('🏠 Меню', 'nmenu')]],
                    ttl_kind='keep' if keep else 'notif'):
            sent += 1
        else:
            outbox_add(uid, kind, text)
    mail_async(kind, text)
    return sent


def clean_chat(chat):
    """Удалить всё, что можно, кроме живого меню: известные сообщения бота и последние 500 по номерам."""
    live = ui['menu'].get(str(chat))
    with ui_lock:
        known = [int(m) for m in ui['msgs'].get(str(chat), {}) if int(m) != live]
    n = 0
    for i in range(0, len(known), 100):
        part = known[i:i + 100]
        if tg('deleteMessages', chat_id=chat, message_ids=part):
            n += len(part)
        else:
            n += sum(1 for m in part if tg('deleteMessage', chat_id=chat, message_id=m))
    if live:
        rest = [m for m in range(max(live - 500, 1), live) if m not in known]
        for i in range(0, len(rest), 100):
            tg('deleteMessages', chat_id=chat, message_ids=rest[i:i + 100])
    with ui_lock:
        ui['msgs'][str(chat)] = {str(live): time.time()} if live else {}
        ui['del'] = [d for d in ui['del'] if d[1] != chat]
    ui_save()
    return n


# ---------------- почта ----------------
def read_env_file(path):
    env = {}
    with open(path, encoding='utf-8') as f:
        for line in f:
            line = line.strip()
            if line and not line.startswith('#') and '=' in line:
                k, v = line.split('=', 1)
                env[k.strip()] = v.strip()
    return env


def email_cfg():
    e = state.get('email')
    if e is None:
        e = {'enabled': False, 'to': [], 'smtp': {}, 'last_error': '',
             'kinds': {k: k != 'actions' for k, _ in NOTIFY_KINDS}}
        try:
            env = read_env_file(NOTIFY_ENV)
            e['smtp'] = {'host': env['SMTP_HOST'], 'port': int(env.get('SMTP_PORT', '465')),
                         'user': env['SMTP_USER'], 'pass': env['SMTP_PASS']}
            e['to'] = [x.strip() for x in env.get('MAIL_TO', '').split(',') if x.strip()]
            e['enabled'] = bool(e['to'])
        except Exception:
            pass
        with lock:
            state['email'] = e
            save_state()
    e['kinds'].setdefault('billing', True)
    return e


def plain(text):
    return html.unescape(re.sub(r'<[^>]+>', '', text))


TG_TEXT_MAX = 4000                # лимит Telegram — 4096 символов видимого текста (считает в UTF-16)
FIT_TAGS = ('pre', 'code', 'blockquote', 'b', 'i', 'u', 's', 'a')


def tg_len(text):
    return len(plain(text).encode('utf-16-le')) // 2


def fit_text(text, limit=TG_TEXT_MAX):
    """Сообщение длиннее лимита Telegram отклоняет целиком (MESSAGE_TOO_LONG) — экран или карточка сбоя
    перестают обновляться. Обрезаем по строкам с конца (строку «Обновлено …» сохраняем) и закрываем теги."""
    if not isinstance(text, str) or tg_len(text) <= limit:
        return text
    lines = text.split('\n')
    tail = lines[-1:] if lines and 'Обновлено' in lines[-1] else []
    if tail:
        lines = lines[:-1]
    note = '<i>…не поместилось, сокращено</i>'
    while len(lines) > 1 and tg_len('\n'.join(lines + [note] + tail)) > limit:
        lines.pop()
    out = '\n'.join(lines)
    if tg_len(out) > limit:               # одна огромная строка — режем без разметки
        out = h(plain(out)[:limit - 100])
    for t in FIT_TAGS:
        opened = len(re.findall(rf'<{t}[\s>]', out))
        out += f'</{t}>' * max(0, opened - out.count(f'</{t}>'))
    out = out + '\n' + note + ('\n' + '\n'.join(tail) if tail else '')
    d = getattr(text, 'doc', None)
    return styled(out, d) if d else out


# Многие хостеры (Timeweb Cloud, Selectel, Vultr…) закрывают исходящие почтовые порты 465/587. Тогда письма
# уходят через VPN-сервер: SOCKS-вход mihomo для диагностики (он всегда ведёт в VPN, мимо правил «напрямую»).
mail_rt = {'via': None, 'ts': 0}


def recv_exact(sk, n):
    buf = b''
    while len(buf) < n:
        chunk = sk.recv(n - len(buf))
        if not chunk:
            raise OSError('соединение закрыто')
        buf += chunk
    return buf


def vpn_sock(host, port, timeout):
    """TCP-соединение с host:port через VPN-сервер (SOCKS5-вход mihomo, без авторизации)."""
    sk = socket.create_connection(('127.0.0.1', PROBE_PORT), timeout=timeout)
    try:
        sk.sendall(b'\x05\x01\x00')
        if recv_exact(sk, 2) != b'\x05\x00':
            raise OSError('SOCKS: вход отказал')
        hb = host.encode('idna')
        sk.sendall(b'\x05\x01\x00\x03' + bytes([len(hb)]) + hb + int(port).to_bytes(2, 'big'))
        r = recv_exact(sk, 4)
        if r[1] != 0:
            raise OSError(f'SOCKS: сервер не соединился (код {r[1]})')
        n = 4 if r[3] == 1 else 16 if r[3] == 4 else recv_exact(sk, 1)[0]
        recv_exact(sk, n + 2)
        return sk
    except Exception:
        sk.close()
        raise


class SMTPviaVPN(smtplib.SMTP):
    def _get_socket(self, host, port, timeout):
        return vpn_sock(host, port, timeout)


class SMTPSSLviaVPN(smtplib.SMTP_SSL):
    def _get_socket(self, host, port, timeout):
        return self.context.wrap_socket(vpn_sock(host, port, timeout), server_hostname=self._host)


def smtp_open(cfg, via):
    ctx = ssl.create_default_context()
    port = int(cfg.get('port', 465))
    vpn = via == 'vpn'
    if port == 465:
        s = (SMTPSSLviaVPN if vpn else smtplib.SMTP_SSL)(cfg['host'], port, context=ctx, timeout=20 if vpn else 12)
    else:
        s = (SMTPviaVPN if vpn else smtplib.SMTP)(cfg['host'], port, timeout=20 if vpn else 12)
        s.starttls(context=ctx)
    return s


def smtp_connect(cfg):
    """Сначала напрямую; если хостер не пускает к почтовому серверу — через VPN. Удачный путь запоминается на
    сутки, чтобы не ждать таймаут каждый раз. Ошибку логина/пароля не обходим — она одинакова на любом пути."""
    order = ['vpn', 'direct'] if mail_rt['via'] == 'vpn' and time.time() - mail_rt['ts'] < 86400 else ['direct', 'vpn']
    if not probe_on(vpn()):
        order = ['direct']
    errs = []
    for via in order:
        try:
            s = smtp_open(cfg, via)
        except (OSError, smtplib.SMTPException) as ex:
            errs.append(f'{"через VPN" if via == "vpn" else "напрямую"}: {ex or type(ex).__name__}')
            continue
        try:
            s.login(cfg['user'], cfg['pass'])
        except Exception:
            try:
                s.close()
            except Exception:
                pass
            raise
        if mail_rt['via'] != via:
            log('почта:', 'через VPN (хостер не пускает к почтовому серверу напрямую)' if via == 'vpn' else 'напрямую')
        mail_rt.update(via=via, ts=time.time())
        return s
    raise RuntimeError('; '.join(errs) or 'нет соединения с почтовым сервером')


def send_mail(subject, body, to=None, html_body=None, attachments=(), inline=()):
    """attachments/inline: [(имя или cid, bytes, maintype, subtype)]."""
    e = email_cfg()
    cfg = e['smtp']
    to = to or e['to']
    if not cfg.get('host') or not to:
        raise RuntimeError('почта не настроена: нет отправителя или получателей')
    msg = EmailMessage()
    msg['Subject'] = subject
    msg['From'] = formataddr((e.get('from_name') or GW_NAME, cfg['user']))
    msg['To'] = ', '.join(to)
    msg['Date'] = formatdate(localtime=True)
    msg['Message-ID'] = make_msgid()
    msg.set_content(body)
    if html_body:
        msg.add_alternative(html_body, subtype='html')
        part = msg.get_payload()[-1]
        for cid, data, maintype, subtype in inline:
            part.add_related(data, maintype=maintype, subtype=subtype, cid=f'<{cid}>')
    for fname, data, maintype, subtype in attachments:
        msg.add_attachment(data, maintype=maintype, subtype=subtype, filename=fname)
    with smtp_connect(cfg) as s:
        s.send_message(msg)


def mail_async(kind, text):
    e = email_cfg()
    if not (e['enabled'] and e['kinds'].get(kind) and e['to'] and e['smtp'].get('host')):
        return
    body = plain(text).strip()
    subject = f'{GW_NAME}: ' + body.split('\n')[0].strip()
    body += f'\n\nВремя: {time.strftime("%d.%m.%Y %H:%M:%S")}'

    def worker():
        try:
            send_mail(subject, body)
        except Exception as ex:
            log('ошибка почты:', ex)
            with lock:
                e['last_error'] = f'{time.strftime("%d.%m %H:%M")} {ex}'
                save_state()
    threading.Thread(target=worker, daemon=True).start()


# ---------------- mihomo и система ----------------
def api(path, method='GET', body=None, timeout=8):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(API + path, data=data, method=method, headers={
        'Authorization': 'Bearer ' + SECRET, 'Content-Type': 'application/json'})
    with direct_opener.open(req, timeout=timeout) as r:
        raw = r.read()
    return json.loads(raw) if raw.strip() else None


def tag(name):
    return format(zlib.crc32(name.encode()), '08x')


def q(s):
    return urllib.parse.quote(s, safe='')


# ---------------- подписки (одна или несколько) ----------------
SUB_UAS = ['FlClashX/0.8.80', 'clash-verge/v2.2.3', 'mihomo/1.19.12']
SRV_PROV = {}            # имя сервера → id подписки
PROV_DIR = '/etc/mihomo/providers'


def parse_providers(txt):
    """Читает блок proxy-providers из существующего конфига (для перехода со старых версий)."""
    out, cur, in_block, in_hdr = [], None, False, False
    for line in txt.split('\n'):
        if re.match(r'^[A-Za-z]', line):
            in_block = line.startswith('proxy-providers:')
            continue
        if not in_block:
            continue
        m = re.match(r'^  ([\w-]+):\s*$', line)
        if m:
            cur = {'id': m.group(1), 'name': 'Основная' if not out else m.group(1), 'type': 'http',
                   'url': '', 'ua': SUB_UAS[0], 'prefix': ''}
            out.append(cur)
            in_hdr = False
            continue
        if cur is None:
            continue
        m = re.match(r'^    ([\w-]+):\s*(.*)$', line)
        if m:
            k, val = m.group(1), m.group(2).strip().strip('"\'')
            in_hdr = k == 'header'
            if k in ('type', 'url'):
                cur[k] = val
            continue
        m = re.match(r'^      User-Agent:\s*\[(.*)\]', line)
        if m and in_hdr:
            cur['ua'] = m.group(1).strip().strip('"\'')
        m = re.match(r'^      additional-prefix:\s*(.*)$', line)
        if m:
            cur['prefix'] = m.group(1).strip().strip('"\'')
    return out


def subs():
    sl = state.get('subs')
    if sl is None:
        try:
            sl = parse_providers(open(MIHOMO_CFG, encoding='utf-8').read())
        except Exception:
            sl = []
        if not sl:
            sl = [{'id': PROVIDER, 'name': 'Основная', 'type': 'file', 'url': '', 'ua': SUB_UAS[0], 'prefix': ''}]
        with lock:
            state['subs'] = sl
            save_state()
    return sl


def sub_by_id(pid):
    return next((x for x in subs() if x['id'] == pid), None)


def device_headers():
    hwid, model = hwid_info()
    try:
        osv = re.search(r'^VERSION_ID="?([^"\n]*)', open('/etc/os-release').read(), re.M).group(1)
    except Exception:
        osv = ''
    return {'x-hwid': hwid, 'x-device-os': 'Linux', 'x-ver-os': osv,
            'x-device-model': model}


def build_providers():
    q = lambda x: json.dumps(x, ensure_ascii=False)
    out = ['proxy-providers:']
    for sb in subs():
        out.append(f'  {sb["id"]}:')
        if sb.get('type') == 'file':
            out += ['    type: file', f'    path: ./providers/{sb["id"]}.yaml']
        else:
            out += ['    type: http', f'    url: {q(sb["url"])}', f'    path: ./providers/{sb["id"]}.yaml',
                    '    interval: 43200', '    header:', f'      User-Agent: [{q(sb.get("ua") or SUB_UAS[0])}]']
            out += [f'      {k}: [{q(val)}]' for k, val in device_headers().items()]
        if sb.get('prefix'):
            out += ['    override:', f'      additional-prefix: {q(sb["prefix"])}']
    return '\n'.join(out) + '\n\n'


def provider(pid=None):
    return api(f'/providers/proxies/{pid or subs()[0]["id"]}')


def by_test_url(p):
    """Состояние сервера по проверке автовыбора. Верхние alive/history mihomo пишет после любой проверки
    (в том числе наших проверок Telegram и YouTube), а по адресу автовыбора — только его собственные."""
    e = (p.get('extra') or {}).get(TEST_URL)
    if isinstance(e, dict):
        p['alive'] = e.get('alive', p.get('alive', True))
        if e.get('history'):
            p['history'] = e['history']
    return p


def servers():
    res = []
    for sb in subs():
        try:
            for p in provider(sb['id']).get('proxies') or []:
                by_test_url(p)
                if not HIDE_RE.search(p['name']):
                    p['_prov'] = sb['id']
                    SRV_PROV[p['name']] = sb['id']
                    res.append(p)
        except Exception as e:
            log('provider', sb['id'], e)
    return res


def delay_of(p):
    hist = p.get('history') or []
    return hist[-1].get('delay', 0) if hist else 0


def fmt_delay(p):
    if not p.get('history'):
        return 'не проверялся'
    d = delay_of(p)
    return f'{d} мс' if d else 'нет ответа'


def server_info(name):
    if name not in SRV_PROV:
        try:
            servers()
        except Exception:
            pass
    try:
        return by_test_url(api(f'/providers/proxies/{SRV_PROV.get(name, subs()[0]["id"])}/{q(name)}') or {})
    except Exception:
        return {}


def mode_and_current():
    sel = api(f'/proxies/{SELECT_GROUP}')['now']
    if sel == AUTO_GROUP:
        return 'auto', api(f'/proxies/{AUTO_GROUP}')['now']
    v = state.get('vpn') or {}
    if v.get('mode') == 'priority' and not v.get('manual'):
        return 'priority', sel
    return 'manual', sel


TEST_URL = 'https://www.gstatic.com/generate_204'


def probe(name, tries=3):
    """Живой замер сервера через mihomo: задержка в мс или 0, если не отвечает ни с одной попытки."""
    if name not in SRV_PROV:
        try:
            servers()
        except Exception:
            pass
    prov = SRV_PROV.get(name)
    path = (f'/providers/proxies/{prov}/{q(name)}/healthcheck' if prov else f'/proxies/{q(name)}/delay')
    for i in range(tries):
        try:
            d = (api(f'{path}?url={q(TEST_URL)}&timeout=5000', timeout=8) or {}).get('delay')
            if d:
                return d
        except Exception:
            pass
        if i < tries - 1:
            time.sleep(3)
    return 0


# ---------------- zapret: заблокированное напрямую, без VPN ----------------
# Для выбранных сервисов (YouTube и др.) шлюз пробует обходить блокировку провайдера прямо у себя (zapret / nfqws),
# без VPN-сервера: полная скорость и разгрузка VPN. Устроено так:
#   • mihomo отправляет такие сервисы в группу ZT-<сервис> = [ZAPRET, VPN]. ZAPRET — прямое соединение с меткой
#     ZT_MARK; nftables отдаёт первые пакеты помеченных соединений в nfqws, который маскирует их от DPI.
#   • Способ маскировки (стратегия) подбирается сам: шлюз перебирает известные стратегии, проверяя сервис
#     тестовыми запросами от отдельного пользователя ZT_USER (его пакеты идут в отдельную очередь).
#   • Раз в 5 минут каждый сервис проверяется; перестал открываться — сразу переключается на VPN (без перезапуска
#     mihomo: просто выбор в группе), в фоне ищется новая стратегия; нашлась — сервис возвращается на zapret.
#     Не нашлась — остаётся на VPN, следующая попытка через 6–24 часа.
#   • QUIC (UDP 443) для сервисов на zapret отключается — приложения сами переходят на обычный HTTPS.
ZT_MARK = 0x5a00
ZT_QNUM, ZT_TEST_QNUM = 200, 201
ZT_DIR = '/var/lib/vpngw/zapret'
ZT_BIN = '/usr/local/lib/vpngw/nfqws'
ZT_ENV = '/etc/vpngw/zapret.env'
ZT_NFT = '/etc/vpngw/zapret.nft'
ZT_UNIT = 'vpngw-zapret'
ZT_UNIT_FILE = f'/etc/systemd/system/{ZT_UNIT}.service'
ZT_USER = 'vpngw-zt'
ZT_REPO = 'https://github.com/bol-van/zapret'
ZT_CHECK_EVERY = 300
ZT_RETRY = [6 * 3600, 12 * 3600, 24 * 3600]
# сервис: (название, домены (с поддоменами), проверки: (адрес, минимальная скорость байт/с или 0))
ZT_SERVICES = {
    'youtube': ('YouTube', ['youtube.com', 'googlevideo.com', 'ytimg.com', 'ggpht.com', 'youtu.be',
                            'youtube-nocookie.com', 'youtubei.googleapis.com', 'yt.be'],
                [('https://www.youtube.com/', 100_000), ('https://i.ytimg.com/vi/aqz-KE-bpKQ/hqdefault.jpg', 0),
                 ('https://redirector.googlevideo.com/report_mapping', 0)]),
    'discord': ('Discord (чат и картинки)', ['discord.com', 'discord.gg', 'discordapp.com', 'discordapp.net',
                                             'discord.media', 'discordcdn.com'],
                [('https://discord.com/', 0), ('https://cdn.discordapp.com/', 0)]),
    'linkedin': ('LinkedIn', ['linkedin.com', 'licdn.com'], [('https://www.linkedin.com/', 0)]),
    'trackers': ('Торрент-трекеры (rutracker, nnm-club, rutor)', ['rutracker.org', 'rutracker.cc', 'rutracker.net',
                                                                  'nnmclub.to', 'nnm-club.me', 'rutor.info',
                                                                  'rutor.is'],
                 [('https://rutracker.org/forum/index.php', 0)]),
    'x': ('X (Twitter)', ['x.com', 'twitter.com', 'twimg.com', 't.co'], [('https://x.com/', 0),
                                                                        ('https://abs.twimg.com/favicon.ico', 0)]),
    'meta': ('Instagram и Facebook', ['instagram.com', 'cdninstagram.com', 'facebook.com', 'fbcdn.net',
                                      'fbsbx.com'],
             [('https://www.instagram.com/', 0), ('https://www.facebook.com/', 0)]),
}
ZT_SVC_MAP = {'youtube': 'youtube', 'meta': 'meta'}     # какая «подписка для сервиса» служит запасным путём
# стратегии от мягких к жёстким (синтаксис nfqws из zapret, как в blockcheck)
ZT_STRATS = [
    '--dpi-desync=multidisorder --dpi-desync-split-pos=midsld',
    '--dpi-desync=multisplit --dpi-desync-split-pos=1',
    '--dpi-desync=multisplit --dpi-desync-split-pos=midsld',
    '--dpi-desync=multidisorder --dpi-desync-split-pos=1,midsld',
    '--dpi-desync=multidisorder --dpi-desync-split-pos=sniext+1',
    '--dpi-desync=multisplit --dpi-desync-split-pos=1,sniext+1,host+1,midsld-2,midsld,midsld+2,endhost-1',
    '--dpi-desync=fake,multidisorder --dpi-desync-split-pos=midsld --dpi-desync-fooling=badseq',
    '--dpi-desync=fake,multisplit --dpi-desync-split-pos=midsld --dpi-desync-fooling=badseq',
    '--dpi-desync=fakedsplit --dpi-desync-split-pos=midsld --dpi-desync-fooling=badseq',
    '--dpi-desync=fake --dpi-desync-fooling=badseq',
    '--dpi-desync=fake --dpi-desync-fooling=md5sig',
    '--dpi-desync=fake,multidisorder --dpi-desync-split-pos=1,midsld --dpi-desync-repeats=6 '
    '--dpi-desync-fooling=badseq,md5sig',
    '--dpi-desync=fake --dpi-desync-ttl=4',
    '--dpi-desync=fake,multisplit --dpi-desync-split-pos=1 --dpi-desync-ttl=5',
]
ZT_ICON = {'zapret': '🚀', 'direct': '🟢', 'vpn': '🔒', 'search': '🔎', 'new': '🔎', 'off': '⏸'}
zt_lock = threading.Lock()            # одна проверка за раз (одна тестовая очередь)
zt_q = []                             # очередь подбора стратегий
zt_rt = {'worker': False, 'last_check': 0, 'busy': '', 'installing': False, 'msg': ''}


def zt():
    z = state.setdefault('zt', {})
    z.setdefault('on', False)
    s = z.setdefault('svc', {})
    for k in ZT_SERVICES:
        s.setdefault(k, {'en': True, 'st': 'new', 'strat': None, 'next': 0, 'bad': 0, 'n': 0})
    return z


def zt_installed():
    return os.path.exists(ZT_BIN)


def zt_keys():
    """Сервисы, для которых в конфиге mihomo нужны правила zapret."""
    z = state.get('zt') or {}
    if not z.get('on'):
        return []
    return [k for k in ZT_SERVICES if (z.get('svc') or {}).get(k, {}).get('en', True)]


def zt_fallback(k, v=None):
    v = v or state.get('vpn') or {}
    pid = (v.get('svc') or {}).get(ZT_SVC_MAP.get(k, ''))
    return f'VIA-{pid}' if pid and sub_by_id(pid) else SELECT_GROUP


def zt_render(v):
    """(proxies, groups, rules) для конфига mihomo."""
    keys = zt_keys()
    if not keys:
        return [], [], []
    proxies = ['proxies:', f'  - {{name: ZAPRET, type: direct, routing-mark: {ZT_MARK}, udp: true}}']
    groups, rules = [], []
    for k in keys:
        fb = zt_fallback(k, v)
        groups += [f'  - name: ZT-{k}', '    type: select', f'    proxies: [ZAPRET, {fb}]',
                   f'  - name: ZTQ-{k}', '    type: select', f'    proxies: [REJECT, {fb}]']
        for d in ZT_SERVICES[k][1]:
            rules.append(f'AND,((NETWORK,UDP),(DOMAIN-SUFFIX,{d})),ZTQ-{k}')
        rules += [f'DOMAIN-SUFFIX,{d},ZT-{k}' for d in ZT_SERVICES[k][1]]
    return proxies, groups, rules


def zt_want(k):
    st = zt()['svc'][k]['st']
    return st in ('zapret', 'direct')


def zt_select():
    """Выставить выбор в группах ZT-*/ZTQ-* по текущим состояниям (без перезапуска mihomo)."""
    for k in zt_keys():
        on = zt_want(k)
        fb = zt_fallback(k)
        for grp, want in ((f'ZT-{k}', 'ZAPRET' if on else fb), (f'ZTQ-{k}', 'REJECT' if on else fb)):
            try:
                if (api(f'/proxies/{q(grp)}') or {}).get('now') != want:
                    api(f'/proxies/{q(grp)}', 'PUT', {'name': want})
            except Exception:
                pass


# --- установка ---
ZT_NFT_TEXT = f'''table inet vpngw_zapret
flush table inet vpngw_zapret
table inet vpngw_zapret {{
    chain out {{
        type filter hook output priority mangle; policy accept;
        meta mark & 0x40000000 != 0 return
        tcp dport {{ 80, 443 }} meta mark {ZT_MARK:#x} ct original packets 1-6 queue num {ZT_QNUM} bypass
        tcp dport {{ 80, 443 }} meta skuid "{ZT_USER}" ct original packets 1-6 queue num {ZT_TEST_QNUM} bypass
    }}
}}
'''
ZT_UNIT_TEXT = f'''[Unit]
Description=vpn-gateway: zapret (nfqws) для выбранных сервисов
After=network-online.target
Wants=network-online.target

[Service]
EnvironmentFile={ZT_ENV}
ExecStartPre=/usr/sbin/nft -f {ZT_NFT}
ExecStart={ZT_BIN} $ZT_ARGS
Restart=always
RestartSec=3

[Install]
WantedBy=multi-user.target
'''


def zt_install(say=None):
    say = say or (lambda t: None)
    zt_rt['installing'] = True
    try:
        say('📦 Ставлю пакеты для сборки (1–2 минуты)…')
        r = run(['apt-get', '-o', 'DPkg::Lock::Timeout=600', 'install', '-y', '-qq', 'git', 'make', 'gcc',
                 'libnetfilter-queue-dev', 'libmnl-dev', 'libcap-dev', 'zlib1g-dev', 'nftables', 'curl'], 900)
        if r.returncode != 0:
            raise RuntimeError('apt: ' + (r.stderr or r.stdout)[-300:])
        say('⬇️ Скачиваю zapret с GitHub…')
        src = f'{ZT_DIR}/src'
        shutil.rmtree(src, ignore_errors=True)
        os.makedirs(ZT_DIR, exist_ok=True)
        r = run(['git', 'clone', '--depth', '1', ZT_REPO, src], 300)
        if r.returncode != 0:
            shutil.rmtree(src, ignore_errors=True)
            r = run(['git', '-c', f'http.proxy={PROXY_URL}', 'clone', '--depth', '1', ZT_REPO, src], 300)
        if r.returncode != 0:
            raise RuntimeError('git: ' + r.stderr[-300:])
        say('🔨 Собираю nfqws…')
        r = run(['make', '-C', f'{src}/nfq'], 600)
        if r.returncode != 0 or not os.path.exists(f'{src}/nfq/nfqws'):
            raise RuntimeError('сборка: ' + (r.stderr or r.stdout)[-300:])
        os.makedirs(os.path.dirname(ZT_BIN), exist_ok=True)
        shutil.copy2(f'{src}/nfq/nfqws', ZT_BIN + '.new')
        os.chmod(ZT_BIN + '.new', 0o755)
        os.replace(ZT_BIN + '.new', ZT_BIN)
        ver = run(['git', '-C', src, 'log', '-1', '--format=%h %cs'], 10).stdout.strip()
        with lock:
            zt()['ver'] = ver
            save_state()
        zt_prepare()
        return ver
    finally:
        zt_rt['installing'] = False


def zt_prepare():
    """Пользователь для проверок, правила nftables и служба (без запуска)."""
    if run(['id', ZT_USER], 5).returncode != 0:
        run(['useradd', '-r', '-M', '-s', '/usr/sbin/nologin', ZT_USER], 30)
    run(['sysctl', '-w', 'net.netfilter.nf_conntrack_tcp_be_liberal=1'], 10)
    os.makedirs(os.path.dirname(ZT_NFT), exist_ok=True)
    with open(ZT_NFT, 'w') as f:
        f.write(ZT_NFT_TEXT)
    if not os.path.exists(ZT_ENV):
        with open(ZT_ENV, 'w') as f:
            f.write(f'ZT_ARGS=--qnum={ZT_QNUM}\n')
    with open(ZT_UNIT_FILE, 'w') as f:
        f.write(ZT_UNIT_TEXT)
    run(['systemctl', 'daemon-reload'], 30)
    r = run(['nft', '-f', ZT_NFT], 20)
    if r.returncode != 0:
        raise RuntimeError('nftables: ' + r.stderr[-300:])
    run(['sysctl', '-w', 'net.netfilter.nf_conntrack_tcp_be_liberal=1'], 10)


def zt_args():
    """Аргументы рабочего nfqws: профиль на каждую стратегию со списком доменов её сервисов."""
    by = {}
    for k in zt_keys():
        s = zt()['svc'][k]
        if s['st'] == 'zapret' and s.get('strat'):
            by.setdefault(s['strat'], []).extend(ZT_SERVICES[k][1])
    if not by:
        return None
    os.makedirs(ZT_DIR, exist_ok=True)
    parts = [f'--qnum={ZT_QNUM}']
    for i, (strat, doms) in enumerate(sorted(by.items())):
        path = f'{ZT_DIR}/hosts{i}.txt'
        with open(path, 'w') as f:
            f.write('\n'.join(sorted(set(doms))) + '\n')
        if i:
            parts.append('--new')
        parts += ['--filter-tcp=80,443', f'--hostlist={path}', strat]
    return ' '.join(parts)


def zt_apply_nfqws():
    args = zt_args()
    if not args:
        run(['systemctl', 'disable', '--now', ZT_UNIT], 30)
        return
    new = f'ZT_ARGS={args}\n'
    try:
        old = open(ZT_ENV).read()
    except Exception:
        old = ''
    if old != new:
        with open(ZT_ENV, 'w') as f:
            f.write(new)
        run(['systemctl', 'enable', ZT_UNIT], 30)
        run(['systemctl', 'restart', ZT_UNIT], 30)
    elif run(['systemctl', 'is-active', '--quiet', ZT_UNIT], 10).returncode != 0:
        run(['systemctl', 'enable', '--now', ZT_UNIT], 30)


# --- проверки ---
def zt_curl(url, speed=0):
    r = run(['runuser', '-u', ZT_USER, '--', 'curl', '-sS', '-o', '/dev/null', '--connect-timeout', '4',
             '--max-time', '10', '-w', '%{speed_download}', url], 20)
    if r.returncode != 0:
        return False
    try:
        return not speed or float(r.stdout.strip() or 0) >= speed
    except ValueError:
        return False


def zt_try(strat, tests, tries=1):
    """Открываются ли адреса со стратегией strat ('' — без обхода)? None — стратегия не запустилась."""
    with zt_lock:
        proc = None
        if strat:
            proc = subprocess.Popen([ZT_BIN, f'--qnum={ZT_TEST_QNUM}'] + shlex.split(strat),
                                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            time.sleep(0.7)
            if proc.poll() is not None:
                return None           # nfqws не принял параметры
        try:
            for url, speed in tests:
                if not any(zt_curl(url, speed) for _ in range(tries)):
                    return False
            return True
        finally:
            if proc:
                proc.terminate()
                try:
                    proc.wait(5)
                except Exception:
                    proc.kill()


def zt_search(k):
    """Подобрать стратегию для сервиса: '' — обход не нужен, строка — стратегия, None — ничего не помогло."""
    tests = ZT_SERVICES[k][2]
    known = [s['strat'] for kk, s in zt()['svc'].items() if kk != k and s.get('strat')]
    cur = zt()['svc'][k].get('strat')
    order = []
    for s in ([''] + ([cur] if cur else []) + known + ZT_STRATS):
        if s not in order:
            order.append(s)
    for s in order:
        zt_rt['busy'] = f'{ZT_SERVICES[k][0]}: {s or "без обхода"}'
        if zt_try(s, tests):
            return s
    return None


def zt_kick(keys):
    for k in keys:
        if k not in zt_q:
            zt_q.append(k)
    if not zt_rt['worker']:
        zt_rt['worker'] = True
        threading.Thread(target=zt_worker, daemon=True).start()


def zt_worker():
    results = []
    try:
        while zt_q:
            k = zt_q.pop(0)
            z = zt()
            s = z['svc'][k]
            if not z.get('on') or not s.get('en', True):
                continue
            prev = s['st']
            with lock:
                s['st'] = 'search'
                save_state()
            zt_select()
            try:
                found = zt_search(k)
            except Exception as e:
                log('zapret: подбор', k, e)
                found = None
            with lock:
                if found is None:
                    s['st'] = 'vpn'
                    s['n'] = min(s.get('n', 0) + 1, len(ZT_RETRY))
                    s['next'] = time.time() + ZT_RETRY[s['n'] - 1]
                else:
                    s['st'] = 'zapret' if found else 'direct'
                    s['strat'] = found
                    s['n'] = 0
                    s['bad'] = 0
                save_state()
            zt_apply_nfqws()
            zt_select()
            results.append((k, prev, s['st'], s.get('strat')))
            title = ZT_SERVICES[k][0]
            add_event(f'zapret: {title} — ' + {'zapret': f'напрямую через zapret ({found})', 'direct':
                                               'напрямую, обход не нужен', 'vpn': 'через VPN, обход не найден'}[s['st']])
    finally:
        zt_rt['worker'] = False
        zt_rt['busy'] = ''
    results = [x for x in results if not (x[1] == 'vpn' and x[2] == 'vpn')]   # повторная неудача — молча
    if results:
        zt_report(results)


def zt_report(results):
    lines = []
    for k, prev, st, strat in results:
        title = ZT_SERVICES[k][0]
        if st == 'zapret':
            lines.append(f'🚀 {h(title)} — напрямую через zapret' + (' (снова)' if prev in ('vpn', 'search') else ''))
        elif st == 'direct':
            lines.append(f'🟢 {h(title)} — напрямую, обход не нужен')
        else:
            nxt = zt()['svc'][k].get('next')
            lines.append(f'🔒 {h(title)} — через VPN, обход не найден'
                         + (f' (новая попытка {time.strftime("%d.%m %H:%M", time.localtime(nxt))})' if nxt else ''))
    notify('zapret', '🚀 <b>zapret: результат подбора</b>\n\n' + '\n'.join(lines), auto=True)


def zt_tick():
    z = state.get('zt') or {}
    if not z.get('on') or not zt_installed() or zt_rt['installing']:
        return
    zt_select()
    now = time.time()
    if now - zt_rt['last_check'] < ZT_CHECK_EVERY or zt_rt['worker']:
        return
    zt_rt['last_check'] = now
    if any(zt()['svc'][k]['st'] == 'zapret' for k in zt_keys()):
        zt_apply_nfqws()                  # служба упала или параметры не совпадают — поднять
    todo = []
    for k in zt_keys():
        s = zt()['svc'][k]
        if s['st'] in ('new', 'search'):
            todo.append(k)
        elif s['st'] == 'vpn' and now >= s.get('next', 0):
            todo.append(k)
        elif s['st'] in ('zapret', 'direct'):
            ok = zt_try(s.get('strat') or '', ZT_SERVICES[k][2][:1], tries=2)
            if ok:
                if s.get('bad'):
                    with lock:
                        s['bad'] = 0
                        save_state()
                continue
            with lock:
                s['bad'] = s.get('bad', 0) + 1
                save_state()
            if s['bad'] >= 2:
                with lock:
                    s['st'] = 'search'
                    save_state()
                zt_select()           # сразу на VPN
                title = ZT_SERVICES[k][0]
                add_event(f'zapret: {title} перестал открываться напрямую — временно через VPN, ищу новый способ')
                notify('zapret', f'🔁 <b>{h(title)}: zapret перестал справляться</b>\n\nВременно идёт через VPN — '
                                 'пользователи этого не заметят. Подбираю новый способ обхода, это несколько минут.', auto=True)
                todo.append(k)
    if todo:
        zt_kick(todo)


def zt_startup():
    """После запуска бота: доустановить, если включено (например, после переезда из копии), и привести в порядок."""
    z = state.get('zt') or {}
    if not z.get('on'):
        return
    time.sleep(30)
    try:
        if not zt_installed():
            zt_install()
        zt_prepare()
        zt_apply_nfqws()
        zt_select()
    except Exception as e:
        log('zapret: запуск', e)


# --- экран ---
def zt_status_line():
    z = state.get('zt') or {}
    if not z.get('on'):
        return ''
    parts = [f'{ZT_ICON.get(zt()["svc"][k]["st"], "▫️")} {ZT_SERVICES[k][0].split(" (")[0]}' for k in zt_keys()]
    return '🚀 zapret: ' + ', '.join(parts)


def scr_zt(uid, note=''):
    z = zt()
    lines = ['🚀 <b>zapret: заблокированное напрямую</b>', '',
             'Шлюз сам обходит блокировку провайдера для выбранных сервисов — без VPN-сервера: полная скорость '
             'и разгрузка VPN. Способ обхода подбирается сам и проверяется каждые 5 минут; перестал работать — '
             'сервис сразу уходит на VPN, а шлюз ищет новый способ.', '']
    if not z['on']:
        lines.append('Сейчас: ⛔ выключен' + (f' (zapret установлен: {h(z.get("ver", ""))})' if zt_installed() else ''))
    else:
        lines.append(f'Сейчас: ✅ включён · zapret {h(z.get("ver", "?"))}')
        if zt_rt['busy']:
            lines.append(f'🔎 Проверяю: {h(zt_rt["busy"])}')
        lines.append('')
        for k, (title, _, _) in ZT_SERVICES.items():
            s = z['svc'][k]
            if not s.get('en', True):
                lines.append(f'⏸ {h(title)} — не используется')
                continue
            st = s['st']
            txt = {'zapret': 'напрямую через zapret', 'direct': 'напрямую, обход не нужен',
                   'vpn': 'через VPN — обход не найден', 'search': 'подбираю способ…', 'new': 'ещё не проверен'}[st]
            if st == 'vpn' and s.get('next'):
                txt += f', новая попытка {time.strftime("%d.%m %H:%M", time.localtime(s["next"]))}'
            lines.append(f'{ZT_ICON[st]} {h(title)} — {txt}')
            if st == 'zapret' and s.get('strat'):
                lines.append(f'      <code>{h(s["strat"])}</code>')
        lines += ['', 'zapret помогает, когда сайт блокируют по имени. Где блокируют по IP или сервис сам не пускает '
                      'из России, шлюз оставит сервис на VPN — ничего выбирать не нужно.']
    if zt_rt['installing']:
        lines += ['', '⏳ Идёт установка…']
    if note:
        lines += ['', note]
    kb = []
    if not z['on']:
        kb.append([btn('✅ Включить zapret', 'zt:on')])
    else:
        for k, (title, _, _) in ZT_SERVICES.items():
            en = z['svc'][k].get('en', True)
            kb.append([btn((('✅ ' if en else '▫️ ') + title)[:40], f'zt:s:{k}')])
        kb.append([btn('🔁 Подобрать заново', 'zt:re'), btn('🔄 Обновить', 'zt')])
        kb.append([btn('⛔ Выключить zapret', 'zt:off')])
    kb.append([btn('⬅️ Маршрутизация', 'swr')])
    return '\n'.join(lines), kb


def zt_direct_ok():
    """Свой трафик шлюза должен уходить в интернет напрямую. Если роутер заворачивает его обратно в туннель
    (маршруты на MikroTik), прямой выход совпадёт с выходом VPN — тогда zapret включать нельзя: будет петля."""
    try:
        with direct_opener.open(urllib.request.Request('https://www.cloudflare.com/cdn-cgi/trace',
                                                       headers={'User-Agent': 'curl/8.5'}), timeout=10) as r:
            m = re.search(r'^ip=(\S+)', r.read(4096).decode(), re.M)
        direct = m.group(1) if m else ''
    except Exception:
        return True                   # не удалось проверить — не мешаем
    return not direct or direct != exit_ip()


ZT_LOOP_HINT = ('Свой трафик шлюза уходит в интернет через VPN, а не напрямую — так бывает, когда роутер (MikroTik) '
                'заворачивает зарубежные адреса обратно в туннель к шлюзу. С zapret это была бы петля.\n\n'
                'Нужно правило на MikroTik: трафик самого шлюза — напрямую в интернет. Пример (подставьте адрес шлюза '
                'и шлюз провайдера):\n<code>/routing table add name=gw-direct fib\n'
                '/ip route add dst-address=0.0.0.0/0 gateway=ШЛЮЗ_ПРОВАЙДЕРА routing-table=gw-direct check-gateway=ping\n'
                '/routing rule add src-address=АДРЕС_ШЛЮЗА/32 dst-address=192.168.0.0/16 action=lookup table=main\n'
                '/routing rule add src-address=АДРЕС_ШЛЮЗА/32 action=lookup-only-in-table table=gw-direct</code>')


def zt_enable(uid, chat, mid):
    def say(t):
        edit(chat, mid, f'🚀 <b>Включаю zapret</b>\n\n{t}')
    try:
        say('🔎 Проверяю, что шлюз выходит в интернет напрямую…')
        if not zt_direct_ok():
            t, kb = scr_zt(uid, '⚠️ ' + ZT_LOOP_HINT)
            edit(chat, mid, t, kb)
            return
        if not zt_installed():
            ver = zt_install(say)
        else:
            zt_prepare()
            ver = zt().get('ver', '')
        say('⚙️ Добавляю правила в mihomo — VPN прервётся на 5–10 секунд…')
        v = vpn()
        with lock:
            z = zt()
            z['on'] = True
            for s in z['svc'].values():
                if s['st'] not in ('zapret', 'direct'):
                    s['st'] = 'new'
                s['bad'] = 0
            save_state()
        apply_vpn_config(v)
        time.sleep(5)
        zt_select()
        add_event(f'{admin_name(uid)} включил zapret ({ver})')
        zt_rt['last_check'] = time.time()
        zt_kick(zt_keys())
        t, kb = scr_zt(uid, '✅ zapret включён. Подбираю способы обхода для каждого сервиса — это несколько минут, '
                            'результат пришлю отдельным сообщением.')
    except Exception as e:
        log('zapret: включение', traceback.format_exc())
        with lock:
            zt()['on'] = False
            save_state()
        t, kb = scr_zt(uid, f'🔴 Не удалось включить: <code>{h(str(e))[:400]}</code>')
    edit(chat, mid, t, kb)


def handle_zt(uid, data, chat, mid):
    act = data.split(':')
    z = zt()
    if len(act) == 1:
        return scr_zt(uid)
    a = act[1]
    if a == 'on':
        if zt_rt['installing']:
            return scr_zt(uid, '⏳ Установка уже идёт.')
        edit(chat, mid, '🚀 <b>Включаю zapret</b>\n\n⏳ Начинаю…')
        threading.Thread(target=zt_enable, args=(uid, chat, mid), daemon=True).start()
        return None
    if a == 'off':
        edit(chat, mid, '⏳ Выключаю zapret, VPN прервётся на 5–10 секунд…')
        with lock:
            z['on'] = False
            save_state()
        zt_q.clear()
        try:
            apply_vpn_config(vpn())
        except Exception as e:
            return scr_zt(uid, f'🔴 Не удалось применить: <code>{h(str(e))[:300]}</code>')
        run(['systemctl', 'disable', '--now', ZT_UNIT], 30)
        add_event(f'{admin_name(uid)} выключил zapret')
        return scr_zt(uid, '⛔ zapret выключен: все сервисы снова идут как раньше.')
    if a == 're':
        with lock:
            for k in zt_keys():
                z['svc'][k]['next'] = 0
                if z['svc'][k]['st'] == 'vpn':
                    z['svc'][k]['st'] = 'new'
            save_state()
        zt_kick(zt_keys())
        return scr_zt(uid, '🔁 Подбираю заново — результат пришлю отдельным сообщением.')
    if a == 's' and len(act) > 2 and act[2] in ZT_SERVICES:
        k = act[2]
        edit(chat, mid, '⏳ Применяю, VPN прервётся на 5–10 секунд…')
        with lock:
            s = z['svc'][k]
            s['en'] = not s.get('en', True)
            if s['en']:
                s['st'] = 'new'
            save_state()
        try:
            apply_vpn_config(vpn())
        except Exception as e:
            return scr_zt(uid, f'🔴 Не удалось применить: <code>{h(str(e))[:300]}</code>')
        zt_apply_nfqws()
        time.sleep(3)
        zt_select()
        if z['svc'][k]['en']:
            zt_kick([k])
        return scr_zt(uid)
    return scr_zt(uid)


# ---------------- самодиагностика и самовосстановление ----------------
# Отдельный поток раз в 20 секунд:
#   • очередь новых соединений mihomo (вход из туннеля): держится выше 64 и не убывает ~1 минуту — mihomo завис,
#     перезапускаем; если за сутки это уже 3-й раз, переводим TUN на gvisor (другой механизм приёма соединений);
#   • раз в минуту — устойчивость текущего сервера: 3 короткие проверки через него, окно 15 последних; потерь
#     от трети и больше — сервер «плохой»;
#   • раз в 5 минут — Telegram и YouTube через текущий сервер;
#   • «плохой» сервер (потери или не пускает в сервисы) — ищем рабочий и закрепляем его; плохой помним
#     30 минут, при повторах дольше (до 6 часов), чтобы не прыгать туда-обратно;
#   • закреплённый сервер снимаем, когда автовыбор предлагает сервер, который сейчас не числится плохим
#     и проходит все проверки (не раньше чем через 10 минут после закрепления);
#   • ручной выбор держится заданное время (по умолчанию 2 часа) и только пока сервер исправен.
SVC_CHECKS = [('Telegram', 'https://api.telegram.org/'), ('YouTube', 'https://www.youtube.com/generate_204')]
# Проверки идут не по адресу автовыбора (gstatic): mihomo хранит результат отдельно для каждого адреса, и наши
# частые проверки не помечают сервер «мёртвым» для автовыбора — иначе одна случайная неудача дёргала бы переключение.
STAB_URL = 'https://www.google.com/generate_204'
HEALTH_TICK = 20
STAB_EVERY = 60
SVC_EVERY = 300
STAB_WINDOW = 15
STAB_MIN = 6                      # меньше проверок — рано судить
STAB_LOSS = 0.34                  # доля неудачных проверок, при которой сервер «плохой»
SVC_BAD_TTL = 1800
SVC_BAD_MAX = 6 * 3600
PIN_MIN_AGE = 600
MANUAL_TTLS = [3600, 7200, 28800, 86400, 0]
MANUAL_TTL_DEFAULT = 7200
TUNQ_STUCK = 64                   # у работающего mihomo очередь почти всегда 0
TUNQ_TICKS = 2                    # столько проверок подряд (по 20 с) очередь держится и не убывает — завис
QUEUE_SYSCTL = '/etc/sysctl.d/98-vpngw-queue.conf'
QUEUE_SIZE = 65535
svc_bad = {}                      # сервер → {'svc': [...], 'why': текст, 'ts': время, 'n': сколько раз}
svc_state = {'busy': False, 'alert_none': 0, 'last_stab': 0, 'last_svc': 0, 'svc_res': {}, 'svc_ts': 0}
stab_win = {}                     # сервер → список последних результатов (True/False)
tunq = {'bad': 0, 'last_restart': 0, 'restarts': [], 'prev': 0, 'last': None}


def svc_probe(name, url, tries=2):
    if name not in SRV_PROV:
        try:
            servers()
        except Exception:
            pass
    prov = SRV_PROV.get(name)
    path = (f'/providers/proxies/{prov}/{q(name)}/healthcheck' if prov else f'/proxies/{q(name)}/delay')
    for i in range(tries):
        try:
            if (api(f'{path}?url={q(url)}&timeout=6000', timeout=10) or {}).get('delay'):
                return True
        except Exception:
            pass
        if i < tries - 1:
            time.sleep(3)
    return False


def svc_fails(name, tries=2):
    return [svc for svc, url in SVC_CHECKS if not svc_probe(name, url, tries)]


def all_ok(name, tries=1):
    return svc_probe(name, STAB_URL, tries) and not svc_fails(name, tries)


def svc_is_bad(name):
    b = svc_bad.get(name)
    return bool(b and time.time() - b['ts'] < min(SVC_BAD_TTL * 2 ** (b.get('n', 1) - 1), SVC_BAD_MAX))


def mark_bad(name, why, svc=None):
    old = svc_bad.get(name)
    n = (old['n'] + 1) if old and time.time() - old['ts'] < SVC_BAD_MAX else 1
    svc_bad[name] = {'svc': svc or [], 'why': why, 'ts': time.time(), 'n': n}


def stab_loss(name):
    w = stab_win.get(name) or []
    return (sum(1 for x in w if not x) / len(w)) if w else 0.0


# ---------------- оценка устойчивости серверов ----------------
# Копим замеры автовыбора за сутки: сколько проверок сервер провалил и сколько раз «падал». По ним бот сам решает,
# кто важнее (VLESS, AnyTLS или другой сервер), когда можно вернуться на упавший и не пора ли предложить AnyTLS.
SRVQ_MIN = 15                      # меньше замеров — рано судить
SRVQ_HOURS = 24
FLAP_WIN, FLAP_MAX = 2 * 3600, 8   # столько автоматических переключений за 2 часа — серверы нестабильны
srvq_rt = {'saved': 0}


def srvq_tick(lst=None, now=None):
    now = now or time.time()
    lst = servers() if lst is None else lst
    qd = state.setdefault('srvq', {})
    alive = any(delay_of(p) for p in lst)       # молчат все сразу — это интернет шлюза, серверы ни при чём
    with lock:                                 # state в это время может сохранять другой поток
        hour = int(now // 3600)
        for p in lst:
            r = qd.setdefault(p['name'], {'last': '', 'h': {}, 'falls': [], 'ok': True, 'bad_ts': 0})
            r['seen'] = now
            for x in p.get('history') or []:
                t = str(x.get('time') or '')
                if not t or t <= r['last']:
                    continue
                r['last'] = t
                if not alive:
                    continue
                d = int(x.get('delay') or 0)
                b = r['h'].setdefault(str(hour), [0, 0, 0])
                b[0] += 1
                b[2] += d
                if not d:
                    b[1] += 1
                    r['bad_ts'] = now
                    if r['ok']:
                        r['falls'].append(now)
                r['ok'] = bool(d)
            r['h'] = {k: b for k, b in r['h'].items() if hour - int(k) < SRVQ_HOURS}
            r['falls'] = [t for t in r['falls'] if now - t < 86400][-50:]
        for n in [n for n, r in qd.items() if now - r.get('seen', 0) > 86400]:
            qd.pop(n)


def srv_stat(name):
    """{'n': проверок за сутки, 'fail': провалов, 'loss': доля, 'ms': средняя задержка, 'falls': падений}"""
    r = (state.get('srvq') or {}).get(name) or {}
    n = sum(b[0] for b in (r.get('h') or {}).values())
    f = sum(b[1] for b in (r.get('h') or {}).values())
    ms = sum(b[2] for b in (r.get('h') or {}).values())
    return {'n': n, 'fail': f, 'loss': f / n if n else 0.0, 'ms': ms / (n - f) if n > f else 0,
            'falls': len(r.get('falls') or []), 'bad_ts': r.get('bad_ts', 0)}


def srv_tier(name):
    """0 — устойчивый (или ещё мало данных), 1 — бывают провалы, 2 — ненадёжный."""
    q_ = srv_stat(name)
    if q_['n'] < SRVQ_MIN or q_['loss'] < 0.03:
        return 0
    return 1 if q_['loss'] < 0.10 else 2


def srv_ready(name, now=None):
    """Можно ли возвращаться на сервер: после 1-го падения за сутки — 10 минут без провалов, после 2-го — 20,
    потом 40… до 3 часов. Так сервер, который то работает, то нет, не дёргает всех туда-обратно."""
    q_ = srv_stat(name)
    if not q_['falls']:
        return True
    return (now or time.time()) - q_['bad_ts'] >= min(600 * 2 ** (q_['falls'] - 1), 3 * 3600)


def srv_quality(name):
    q_ = srv_stat(name)
    if q_['n'] < SRVQ_MIN:
        return 'данных пока мало'
    return f'{"🟢🟡🔴"[srv_tier(name)]} {100 * (1 - q_["loss"]):.0f}% проверок, {q_["ms"]:.0f} мс'


def flap_hit(now=None):
    """Каждое переключение по отдельности — молча, но если их слишком много, один раз в сутки пишем сводку."""
    now = now or time.time()
    with lock:
        f = [t for t in state.get('flaps') or [] if now - t < FLAP_WIN] + [now]
        state['flaps'] = f
        save_state()
    box_later('sw', 'сервер сменился сам')
    if len(f) < FLAP_MAX or now - state.get('flap_told', 0) < 86400:
        return
    with lock:
        state['flap_told'] = now
        save_state()
    try:
        names = sorted((p['name'] for p in servers()), key=lambda n: (srv_tier(n), -srv_stat(n)['n']))[:8]
    except Exception:
        names = []
    add_event(f'Серверы нестабильны: {len(f)} переключений за 2 часа')
    notify('switch', f'⚠️ <b>Серверы нестабильны: {len(f)} переключений за 2 часа</b>\n\nЯ переключаюсь сам, но '
                     'клиенты могут замечать обрывы. За сутки:\n'
                     + '\n'.join(f'• {h(n)}: {srv_quality(n)}' for n in names)
                     + '\n\nЕсли надёжных серверов нет, нужен ещё один сервер или другой протокол. '
                       'Следующая такая сводка — не раньше чем через сутки.', keep=True)


AT_OFFER_EVERY = 14 * 86400


def at_offer_tick(now=None):
    """Свой сервер с VLESS часто не отвечает, а AnyTLS на нём нет — предложить поставить."""
    now = now or time.time()
    for vid, x in list(vps_all().items()):
        if not x.get('vless') or x.get('anytls') or x.get('at_no') or now - x.get('at_ask', 0) < AT_OFFER_EVERY \
                or not sub_by_id(x.get('sub') or ''):
            continue
        names = [p['name'] for p in servers() if p.get('_prov') == x['sub'] and proxy_proto(p) == 'VLESS']
        bad = [(n, srv_stat(n)) for n in names]
        bad = [(n, q_) for n, q_ in bad if q_['n'] >= 30 and q_['loss'] >= 0.05 and q_['falls'] >= 3]
        if not bad:
            continue
        n, q_ = max(bad, key=lambda y: y[1]['loss'])
        with lock:
            x['at_ask'] = now
            save_state()
        text = (f'🛟 <b>{h(n)}: VLESS работает с перебоями</b>\n\nЗа сутки не прошло {q_["fail"]} из {q_["n"]} проверок, '
                f'падений: {q_["falls"]}. На этом сервере можно поставить рядом второй протокол, AnyTLS: если режут '
                'именно VLESS, он будет работать ровнее. Если дело в самом сервере, не поможет.\n\nСтавится 1–2 минуты, '
                'VLESS не трогаю. Дальше сам сравню их и буду держать впереди тот, что устойчивее.')
        text = gw_prefix(text)
        if raw_send(OWNER, text, [[btn('🛟 Поставить AnyTLS', f'vs:at:{vid}')],
                                  [btn('🙅 Не предлагать', f'vs:atno:{vid}'), btn('✔️ Позже', 'ok')]], ttl_kind='keep'):
            add_event(f'{n}: VLESS с перебоями — предложил AnyTLS')
        return


def svc_candidates(v, cur, n=8):
    """Кого пробовать вместо cur. Не просто самые быстрые: если сбой у целого протокола или поставщика,
    шесть быстрейших могут оказаться все с той же бедой. Поэтому сначала — лучший сервер каждого ДРУГОГО
    протокола, затем лучший каждой другой подписки, затем остальные по скорости."""
    allp = servers()
    lst = [p for p in allp if p['name'] != cur and p.get('alive', True) and delay_of(p)
           and p['name'] not in v['excluded'] and not svc_is_bad(p['name'])]
    lst.sort(key=lambda p: (srv_tier(p['name']), delay_of(p)))
    me = next((p for p in allp if p['name'] == cur), {})
    my_proto, my_prov = proxy_proto(me), me.get('_prov')
    out, seen_proto, seen_prov = [], {my_proto}, {my_prov}
    for p in lst:
        if proxy_proto(p) not in seen_proto:
            seen_proto.add(proxy_proto(p))
            out.append(p['name'])
    for p in lst:
        if p.get('_prov') not in seen_prov and p['name'] not in out:
            seen_prov.add(p.get('_prov'))
            out.append(p['name'])
    out += [p['name'] for p in lst if p['name'] not in out]
    return out[:n]


PROTO_MIN = 2              # протокол считаем, если у него столько серверов
pfail_rt = {}              # протокол → {'down': since, 'told': bool}


def proto_stats(lst=None):
    """{протокол: [живых, всего]} по всем серверам шлюза."""
    st = {}
    for p in (lst if lst is not None else servers()):
        k = proxy_proto(p)
        a = st.setdefault(k, [0, 0])
        a[1] += 1
        if p.get('alive', True) and p.get('history') and delay_of(p):
            a[0] += 1
    return st


def proto_line(st=None):
    st = proto_stats() if st is None else st
    if len(st) < 2 and not any(k != 'VLESS' for k in st):
        return ''
    return 'Протоколы: ' + ' · '.join(f'{"🟢" if a[0] else "🔴"} {k} {a[0]}/{a[1]}' for k, a in sorted(st.items()))


def proto_tick(now=None):
    """Массовый отказ целого протокола (а не одного сервера): у протокола с ≥ PROTO_MIN серверами живы ≤ 20%,
    а у другого протокола серверы есть. Пишем один раз, потом — когда вернулся."""
    now = now or time.time()
    st = proto_stats()
    others_ok = {k: a for k, a in st.items() if a[0]}
    for k, (alive, total) in st.items():
        r = pfail_rt.setdefault(k, {'down': 0, 'told': False})
        if total < PROTO_MIN:
            continue
        if alive <= total * 0.2:
            r['down'] = r['down'] or now
            alt = {o: a for o, a in others_ok.items() if o != k}
            if not r['told'] and now - r['down'] >= 180:          # 3 минуты подряд — не случайный провал
                r['told'] = True
                if alt:
                    txt = (f'⚠️ <b>Массовый отказ {h(k)}</b>: доступны {alive} из {total} серверов.\n\n'
                           + '\n'.join(f'✅ {h(o)}: доступны {a[0]} из {a[1]}' for o, a in alt.items())
                           + '\n\nШлюз работает через них (автовыбор переключается сам). Похоже, фильтруют сам '
                             f'протокол {h(k)} или международный канал — это предположение, а не факт.')
                else:
                    txt = (f'🔴 <b>Массовый отказ {h(k)}</b>: доступны {alive} из {total} серверов, других протоколов нет.\n\n'
                           'Поставьте запасной протокол: 🛰 Свои серверы → сервер → 🛟 Запасной протокол AnyTLS.')
                add_event(f'Массовый отказ {k}: {alive}/{total}')
                r['loud'] = not alt
                notify('dead', txt, auto=bool(alt))
        elif alive >= total * 0.5:
            if r['told']:
                add_event(f'{k} снова работает: {alive}/{total}')
                notify('dead', f'✅ <b>{h(k)} снова работает</b>: доступны {alive} из {total} серверов '
                               f'(отказ длился {fmt_dur(now - r["down"])}).', auto=not r.get('loud'))
            r.update(down=0, told=False)


def svc_preferred(v):
    """Какой сервер выбрал бы автовыбор (или приоритет), если бы мы ничего не закрепляли."""
    if v['mode'] == 'priority':
        lst = servers()
        ok = {p['name'] for p in lst if p.get('alive', True) and p.get('history') and delay_of(p)}
        live = [n for n in prio_rank(v, lst) if n in ok]
        return next((n for n in live if not svc_is_bad(n) and srv_ready(n)), None)
    try:
        return api(f'/proxies/{AUTO_GROUP}')['now']
    except Exception:
        return None


def back_to_auto(v, why):
    with lock:
        v['manual'] = False
        v.pop('svc_pin', None)
        v.pop('pin_since', None)
        v.pop('manual_since', None)
        save_state()
    last_manual[0] = time.time()
    if v['mode'] == 'priority':
        prio_tick(force=True)
    else:
        api(f'/proxies/{SELECT_GROUP}', 'PUT', {'name': AUTO_GROUP})
    add_event(why)


svc_unpin = back_to_auto


def manual_ttl(v):
    t = v.get('manual_ttl', MANUAL_TTL_DEFAULT)
    return t if t in MANUAL_TTLS else MANUAL_TTL_DEFAULT


def fmt_ttl(t):
    return 'пока не сменю' if not t else (f'{t // 3600} ч' if t >= 3600 else f'{t // 60} мин')


def degrade(v, mode, cur, why, svc=None):
    """Текущий сервер плохой: ищем рабочий и закрепляем его."""
    mark_bad(cur, why, svc)
    target = next((n for n in svc_candidates(v, cur) if all_ok(n)), None)
    if not target:
        svc_bad.pop(cur, None)        # другие не лучше — значит, дело не в этом сервере
        t = time.time()
        first = svc_state.get('none_first', 0)
        if quiet_on() and t - first > 1800:
            svc_state['none_first'] = t      # одна неудачная проверка — ещё не беда: пишем, если повторится
            svc_state['last_svc'] = t - SVC_EVERY + 60
            quiet_log(f'Сервер {cur} {why}, другие проверенные не лучше — перепроверяю')
            return None
        if time.time() - svc_state['alert_none'] > 3600:
            svc_state['alert_none'] = time.time()
            add_event(f'Сервер {cur} {why}, и другого рабочего сервера нет')
            notify('dead', f'⚠️ <b>Сервер {h(cur)} {h(why)}</b>\n\nДругие серверы из проверенных тоже не помогли. '
                           'Возможно, сбой у самого сервиса, у поставщика VPN или в интернете шлюза.')
        return None
    was_manual = mode == 'manual' and not v.get('svc_pin')
    last_manual[0] = time.time()      # чтобы наблюдатель не прислал второе «сервер сменился»
    api(f'/proxies/{SELECT_GROUP}', 'PUT', {'name': target})
    with lock:
        v['manual'] = True
        v['svc_pin'] = target
        v['pin_since'] = time.time()
        v.pop('manual_since', None)
        save_state()
    stab_win.pop(target, None)
    add_event(f'Сервер {cur} {why} — переключился на {target}')
    if inc():
        inc_ev(f'{cur} {why} — переключился на {target}')
        return target
    notify('switch', f'⚠️ <b>Сервер {h(cur)} {h(why)}</b>\n\nПереключился на <b>{h(target)}</b> — через него всё '
                     'работает.' + (' Ручной выбор снят, потому что сервер перестал нормально работать.'
                                     if was_manual else '')
                     + ' Когда автовыбор снова найдёт рабочий сервер, вернусь на него сам.', auto=True)
    flap_hit()
    return target


def pin_tick(v, mode, cur):
    """Снять закрепление, когда автовыбор снова предлагает исправный сервер."""
    pin = v.get('svc_pin')
    if not pin:
        return
    if pin != cur or mode != 'manual':
        with lock:                    # закрепление сняли вручную или шлюз сам вернул автовыбор
            v.pop('svc_pin', None)
            v.pop('pin_since', None)
            save_state()
        return
    if time.time() - v.get('pin_since', 0) < PIN_MIN_AGE:
        return
    pref = svc_preferred(v)
    if not pref or svc_is_bad(pref):
        return
    if pref != cur and not srv_ready(pref):
        return                        # недавно падал — пусть сначала поработает без провалов
    if pref == cur or all_ok(pref, 2):
        back_to_auto(v, f'Автовыбор снова предлагает исправный сервер {pref} — закрепление снято')
        if pref != cur:
            notify('switch', f'🟢 <b>Вернулся автовыбор</b>\n\nСервер <b>{h(pref)}</b> снова проходит все проверки.',
                   auto=True)


def manual_tick(v, mode, cur):
    """Ручной выбор держится не дольше заданного времени."""
    if mode != 'manual' or v.get('svc_pin'):
        return
    ttl = manual_ttl(v)
    if not v.get('manual_since'):
        with lock:
            v['manual_since'] = time.time()
            save_state()
        return
    if ttl and time.time() - v['manual_since'] > ttl:
        back_to_auto(v, f'Ручной выбор {cur} действовал {fmt_ttl(ttl)} — вернулся автовыбор')
        time.sleep(2)
        try:
            _, now = mode_and_current()
        except Exception:
            now = '?'
        notify('switch', f'🔁 <b>Ручной выбор истёк</b>\n\n{h(cur)} был выбран вручную {fmt_ttl(ttl)} назад. '
                         f'Вернулся автовыбор: <b>{h(now)}</b>.\nСрок ручного выбора меняется в '
                         '⚙️ Настройки → 🔀 Переключение VPN.')


def stab_tick(v, cur):
    res = [svc_probe(cur, STAB_URL, 1) for _ in range(3)]
    w = (stab_win.get(cur) or []) + res
    stab_win[cur] = w[-STAB_WINDOW:]
    for name in list(stab_win):
        if name != cur:
            stab_win.pop(name)
    loss = stab_loss(cur)
    if len(stab_win[cur]) >= STAB_MIN and loss >= STAB_LOSS:
        stab_win.pop(cur, None)
        return f'теряет {round(loss * 100)}% соединений'
    return None


def health_tick():
    v = state.get('vpn')
    if not v or svc_state['busy']:
        return
    try:
        api('/version')
    except Exception:
        return                        # mihomo не отвечает — этим занимается наблюдатель
    svc_state['busy'] = True
    try:
        mode, cur = mode_and_current()
        now = time.time()
        if now - svc_state['last_stab'] >= STAB_EVERY:
            svc_state['last_stab'] = now
            pin_tick(v, mode, cur)
            manual_tick(v, mode, cur)
            mode, cur = mode_and_current()
            if v.get('svc_check', True):
                why = stab_tick(v, cur)
                if why:
                    degrade(v, mode, cur, why)
                    return
        if v.get('svc_check', True) and now - svc_state['last_svc'] >= SVC_EVERY:
            svc_state['last_svc'] = now
            fails = svc_fails(cur)
            svc_state['svc_res'] = {s: s not in fails for s, _ in SVC_CHECKS}
            svc_state['svc_ts'] = now
            if fails:
                degrade(v, mode, cur, 'не пускает в ' + ', '.join(fails), fails)
            else:
                svc_bad.pop(cur, None)
                svc_state['none_first'] = 0
        if mode == 'auto' and srv_tier(cur) == 2 and now - svc_state.get('rank_ts', 0) > 3600:
            # «быстрый» автовыбор смотрит только на задержку: если его выбор за сутки ненадёжен, а рядом есть
            # устойчивый сервер (например AnyTLS вместо VLESS) — держимся устойчивого
            svc_state['rank_ts'] = now
            if v.get('auto_rank', True) and any(srv_tier(p['name']) == 0 and srv_stat(p['name'])['n'] >= SRVQ_MIN
                                                and delay_of(p) and p['name'] not in v['excluded'] for p in servers()):
                degrade(v, mode, cur, f'не проходит {round(srv_stat(cur)["loss"] * 100)}% проверок за сутки')
    finally:
        svc_state['busy'] = False


def svc_tick():
    """Совместимость: полная проверка сразу (используется в тестах и вручную)."""
    svc_state['last_stab'] = svc_state['last_svc'] = 0
    health_tick()


def health_loop():
    started = time.time()
    while True:
        time.sleep(HEALTH_TICK)
        try:
            tunq_tick()
        except Exception:
            log('tunq_tick:', traceback.format_exc())
        try:
            zt_tick()
        except Exception:
            log('zt_tick:', traceback.format_exc())
        if time.time() - started < 120:
            continue
        try:
            health_tick()
        except Exception:
            log('health_tick:', traceback.format_exc())


# --- очередь mihomo ---
def tun_queue():
    """(занято, лимит) самой забитой очереди mihomo не на 127.0.0.1, или None."""
    try:
        out = run(['ss', '-ltnpH'], 10).stdout
    except Exception:
        return None
    worst = None
    for line in out.splitlines():
        if '"mihomo"' not in line:
            continue
        f = line.split()
        if len(f) < 4 or f[3].startswith(('127.', '[::1]')):
            continue
        try:
            qn, lim = int(f[1]), int(f[2])
        except ValueError:
            continue
        if lim and (worst is None or qn / lim > worst[0] / worst[1]):
            worst = (qn, lim)
    return worst


def tunq_tick():
    w = tun_queue()
    tunq['last'] = w
    if not w:
        tunq['bad'] = 0
        return
    qn, lim = w
    prev, tunq['prev'] = tunq['prev'], qn
    if qn < TUNQ_STUCK or qn < prev:
        tunq['bad'] = 0
        return
    tunq['bad'] += 1
    if tunq['bad'] < TUNQ_TICKS or time.time() - tunq['last_restart'] < 300:
        return
    tunq['bad'] = 0
    tunq['prev'] = 0
    tunq['last_restart'] = time.time()
    tunq['restarts'] = [t for t in tunq['restarts'] if time.time() - t < 86400] + [time.time()]
    n = len(tunq['restarts'])
    v = state.get('vpn') or {}
    stack = tun_stack()
    to_gvisor = n >= 2 and stack == 'system' and v.get('tun_auto', True)
    log(f'очередь новых соединений mihomo не разбирается ({qn}/{lim}) — ' + ('перевожу TUN на gvisor' if to_gvisor
                                                                             else 'перезапуск'))
    if to_gvisor:
        try:
            set_tun_stack('gvisor')
            ok, err = True, ''
        except Exception as e:
            ok, err = False, str(e)
            r = run(['systemctl', 'restart', 'mihomo'], 60)
            ok = r.returncode == 0
    else:
        r = run(['systemctl', 'restart', 'mihomo'], 60)
        ok, err = r.returncode == 0, r.stderr
    add_event(f'mihomo перестал принимать соединения ({qn}/{lim}) — '
              + ('TUN переведён на gvisor' if to_gvisor and not err else 'перезапущен' if ok else 'перезапуск не удался'))
    text = ('⚠️ <b>mihomo перестал принимать новые соединения</b>\n\n'
            f'В очереди висело {qn} новых соединений: открытые соединения работали, новые — нет. ')
    if to_gvisor and not err:
        text += (f'За сутки это уже {n}-й раз, поэтому я перевёл приём соединений (TUN) с system на <b>gvisor</b> — '
                 'это другой механизм, который не зависает так же. VPN снова работает. Вернуть можно в '
                 '🔧 Управление → 🩺 Самодиагностика.')
    elif ok:
        text += 'mihomo перезапущен, VPN снова работает.' + (
            f'\n\nЗа сутки это уже {n}-й раз — похоже на ошибку в текущей версии mihomo ({h(mihomo_version())}).'
            if n >= 3 else '')
    else:
        text += f'Перезапустить не удалось: <code>{h((err or "")[-200:])}</code>'
    notify('dead', text, auto=ok and not (to_gvisor and err) and n <= 3)


def mihomo_version():
    try:
        m = re.search(r'v[\d.]+', run(['mihomo', '-v'], 10).stdout)
        return m.group(0) if m else '?'
    except Exception:
        return '?'


TUN_STACKS = {'system': 'system — быстрый, через ядро Linux',
              'gvisor': 'gvisor — свой сетевой стек mihomo, чуть больше нагрузка на процессор, но не зависает '
                        'так, как system',
              'mixed': 'mixed — TCP через ядро, UDP через gvisor'}


def tun_stack():
    try:
        txt = open(MIHOMO_CFG, encoding='utf-8').read()
    except Exception:
        return '?'
    m = re.search(r'^tun:\n((?:[ \t]+.*\n|\n)*)', txt, re.M)
    s = re.search(r'^\s+stack:\s*(\w+)', m.group(1), re.M) if m else None
    return s.group(1) if s else 'gvisor'


@with_mihomo_lock
def set_tun_stack(stack):
    if stack not in TUN_STACKS:
        raise ValueError('неизвестный режим')
    txt = open(MIHOMO_CFG, encoding='utf-8').read()
    m = re.search(r'^tun:\n((?:[ \t]+.*\n|\n)*)', txt, re.M)
    if not m:
        raise RuntimeError('в конфиге mihomo нет раздела tun')
    block = m.group(1)
    if re.search(r'^\s+stack:', block, re.M):
        nb = re.sub(r'^(\s+stack:\s*)\w+', r'\g<1>' + stack, block, count=1, flags=re.M)
    else:
        nb = f'  stack: {stack}\n' + block
    new = txt[:m.start(1)] + nb + txt[m.end(1):]
    with open(MIHOMO_TEST_CFG, 'w', encoding='utf-8') as f:
        f.write(new)
    os.chmod(MIHOMO_TEST_CFG, 0o600)
    binary = shutil.which('mihomo') or '/usr/bin/mihomo'
    r = run([binary, '-d', GEO_DIR, '-f', MIHOMO_TEST_CFG, '-t'], 180)
    if r.returncode != 0:
        os.remove(MIHOMO_TEST_CFG)
        raise RuntimeError('mihomo отклонил конфиг: ' + (r.stdout + r.stderr)[-300:])
    shutil.copy2(MIHOMO_CFG, MIHOMO_BAK_CFG)
    os.replace(MIHOMO_TEST_CFG, MIHOMO_CFG)
    r = run(['systemctl', 'restart', 'mihomo'], 60)
    if r.returncode != 0:
        raise RuntimeError('mihomo не перезапустился: ' + r.stderr[-300:])
    with lock:
        if state.get('vpn') is not None:
            state['vpn']['tun_stack'] = stack
            save_state()


def ensure_queue_size():
    """Увеличить очередь новых соединений (net.core.somaxconn): mihomo берёт её размер при запуске."""
    try:
        cur = int(open('/proc/sys/net/core/somaxconn').read().strip())
    except Exception:
        return False
    if cur >= QUEUE_SIZE:
        return False
    try:
        with open(QUEUE_SYSCTL, 'w') as f:
            f.write(f'# vpn-gateway: большая очередь новых соединений для mihomo\n'
                    f'net.core.somaxconn={QUEUE_SIZE}\nnet.ipv4.tcp_max_syn_backlog={QUEUE_SIZE}\n')
        run(['sysctl', '-p', QUEUE_SYSCTL], 10)
        return True
    except Exception as e:
        log('очередь соединений:', e)
        return False


def queue_upgrade():
    """После обновления бота: увеличить очередь и один раз перезапустить mihomo, чтобы он её подхватил."""
    ensure_queue_size()
    try:
        if int(open('/proc/sys/net/core/somaxconn').read().strip()) < QUEUE_SIZE:
            return                    # увеличить не удалось — перезапуск ничего не даст
    except Exception:
        return
    w = tun_queue()
    if not w or w[1] >= QUEUE_SIZE:
        return
    time.sleep(150)                   # после сообщений о запуске и перестройки конфига (fmt_autoapply)
    w = tun_queue()
    if w and w[1] < QUEUE_SIZE:
        run(['systemctl', 'restart', 'mihomo'], 60)
        add_event(f'Очередь новых соединений mihomo увеличена с {w[1]} до {QUEUE_SIZE}')


# --- экран самодиагностики ---
def scr_diag(uid, note=''):
    v = vpn()
    lines = ['🩺 <b>Самодиагностика</b>', '']
    try:
        mode, cur = mode_and_current()
        lines.append(f'Сервер: <b>{h(cur)}</b> ({MODE_RU[mode]})')
        w = stab_win.get(cur) or []
        lines.append(f'Устойчивость: ' + (f'{len(w) - sum(1 for x in w if not x)} из {len(w)} проверок прошли'
                                          if w else 'ещё не проверялась'))
        if svc_state['svc_ts']:
            lines.append('Сервисы ({}): '.format(fmt_ago(svc_state['svc_ts'])) + ', '.join(
                f'{"✅" if ok else "❌"} {s}' for s, ok in svc_state['svc_res'].items()))
        if v.get('svc_pin'):
            lines.append(f'📌 Закреплён {h(v["svc_pin"])} (прежний сервер работал плохо)')
        elif mode == 'manual':
            ttl = manual_ttl(v)
            left = (ttl - (time.time() - v.get('manual_since', time.time()))) if ttl else 0
            lines.append('✋ Выбран вручную' + (f', автовыбор вернётся через {fmt_dur(max(left, 0))}' if ttl else ''))
    except Exception:
        lines.append('🔴 mihomo не отвечает')
    bad = [(n, b) for n, b in svc_bad.items() if svc_is_bad(n)]
    if bad:
        lines += ['', '<b>Плохие серверы</b> (временно не выбираются):']
        lines += [f'⚠️ {h(n)} — {h(b["why"])}, {fmt_ago(b["ts"])}' for n, b in bad]
    w = tun_queue()
    lines += ['', f'mihomo {h(mihomo_version())}, приём соединений (TUN): <b>{h(tun_stack())}</b>']
    if w:
        lines.append(f'Очередь новых соединений: {w[0]} из {w[1]} ' + ('🟢' if w[0] < TUNQ_STUCK else '⚠️'))
    n = len([t for t in tunq['restarts'] if time.time() - t < 86400])
    lines.append(f'Зависаний mihomo за сутки: {n}' + (f', последнее {fmt_ago(tunq["last_restart"])}' if n else ''))
    lines.append(f'Автопереход на gvisor при частых зависаниях: {"✅" if v.get("tun_auto", True) else "⛔"}')
    f2b = f2b_line()
    if f2b:
        lines.append(f2b)
    try:
        pl = proto_line()
        if pl:
            lines.append(pl)
    except Exception:
        pass
    g = state.get('upd_guard')
    if g and g.get('to') == BOT_VERSION:
        lines.append(f'🛡 Страховка обновления {h(g.get("from") or "?")} → {h(BOT_VERSION)}: ещё '
                     f'{max(int((GUARD_WINDOW - (time.time() - g["ts"])) // 60), 0)} мин, при ухудшении — откат')
    for ver, rb in (state.get('upd_bad') or {}).items():
        if time.time() - rb.get('ts', 0) < 7 * 86400:
            lines.append(f'↩️ Версия {h(ver)} откатана {fmt_ago(rb.get("ts"))}: {h(rb.get("why", ""))}')
    if mptcp_on():
        lines.append('⚠️ MPTCP включён (CVE-2026-98432) — выключится при перезапуске бота')
    if zt_status_line():
        lines += ['', zt_status_line()]
    if note:
        lines += ['', note]
    kb = [[btn('🧪 Проверить все серверы', 'diag:test')],
          [btn(f'⚙️ Режим TUN: {tun_stack()}', 'diag:stack'),
           btn(('✅' if v.get('tun_auto', True) else '⛔') + ' Автопереход', 'diag:auto')]]
    if bad:
        kb.append([btn('🧹 Забыть плохие серверы', 'diag:forget')])
    kb.append([btn('🩺 Что случалось', 'inc'), btn('🧪 Проверить всё', 'inc:now')])
    kb.append([btn('📸 Чёрный ящик', 'box'), btn('📈 За 7 дней', 'wk7')])
    if is_owner(uid):
        kb.append([btn('📤 Собрать диагностику', 'box:exp')])
    kb.append([btn('🎓 Самоэкзамен: проверить как клиент', 'exm')])
    kb.append([btn('📡 Монитор сервисов и шторм', 'svm'), btn('🚧 Сторож блокировок', 'blk')])
    kb.append([btn('🔄 Обновить', 'diag'), btn('⬅️ Управление', 'manage')])
    return '\n'.join(lines), kb


def full_test():
    import concurrent.futures as cf
    lst = [p['name'] for p in servers()][:25]

    def one(name):
        t0 = time.time()
        g = svc_probe(name, STAB_URL, 1)
        ms = int((time.time() - t0) * 1000)
        return name, g, {s: svc_probe(name, u, 1) for s, u in SVC_CHECKS}, ms
    with cf.ThreadPoolExecutor(8) as ex:
        res = list(ex.map(one, lst))
    return res


def handle_diag(uid, data, chat, mid):
    v = vpn()
    act = data.split(':', 1)[1] if ':' in data else ''
    if act == 'test':
        edit(chat, mid, '🧪 Проверяю все серверы: Google, Telegram, YouTube… до 30 секунд.')
        res = full_test()
        lines = ['🧪 <b>Проверка серверов</b>', '', 'G — Google, T — Telegram, Y — YouTube', '']
        for name, g, s, ms in sorted(res, key=lambda x: (not (x[1] and all(x[2].values())), x[3])):
            okall = g and all(s.values())
            lines.append(f'{"🟢" if okall else "🔴" if not g else "🟡"} {h(name)} — '
                         f'G{"✅" if g else "❌"} ' + ' '.join(f'{k[0]}{"✅" if x else "❌"}' for k, x in s.items())
                         + (f' · {ms} мс' if g else ''))
        good = sum(1 for _, g, s, _ in res if g and all(s.values()))
        lines += ['', f'Полностью рабочих: {good} из {len(res)}.']
        return '\n'.join(lines), [[btn('🔁 Ещё раз', 'diag:test'), btn('⬅️ Самодиагностика', 'diag')]]
    if act == 'stack':
        cur = tun_stack()
        lines = ['⚙️ <b>Приём соединений из туннеля (TUN)</b>', '']
        lines += [f'{"✅" if k == cur else "▫️"} {h(t)}' for k, t in TUN_STACKS.items()]
        lines += ['', 'При смене VPN прервётся на 5–10 секунд.']
        kb = [[btn(('✅ ' if k == cur else '') + k, f'diag:set:{k}')] for k in TUN_STACKS]
        kb.append([btn('⬅️ Самодиагностика', 'diag')])
        return '\n'.join(lines), kb
    if act.startswith('set:'):
        st = act[4:]
        if st == tun_stack():
            return scr_diag(uid)
        edit(chat, mid, f'⏳ Перевожу TUN на {h(st)}, VPN прервётся на 5–10 секунд…')
        try:
            set_tun_stack(st)
            add_event(f'{admin_name(uid)} перевёл TUN mihomo на {st}')
            return scr_diag(uid, f'✅ TUN теперь {h(st)}')
        except Exception as e:
            return scr_diag(uid, f'🔴 Не удалось: <code>{h(str(e))[:300]}</code>')
    if act == 'auto':
        with lock:
            v['tun_auto'] = not v.get('tun_auto', True)
            save_state()
        return scr_diag(uid)
    if act == 'forget':
        svc_bad.clear()
        return scr_diag(uid, '🧹 Список плохих серверов очищен')
    return scr_diag(uid)


def fallback_to_auto(dead):
    """Выбранный вручную сервер не отвечает — возвращаемся на автовыбор (и остаёмся на нём)."""
    v = vpn()
    with lock:
        v['manual'] = False
        for k in ('svc_pin', 'pin_since', 'manual_since'):
            v.pop(k, None)
        save_state()
    last_manual[0] = time.time()
    if v['mode'] == 'priority':
        prio_tick(force=True)
    else:
        api(f'/proxies/{SELECT_GROUP}', 'PUT', {'name': AUTO_GROUP})
    time.sleep(2)
    try:
        _, now = mode_and_current()
    except Exception:
        now = '?'
    how = 'по приоритету' if v['mode'] == 'priority' else 'автовыбор'
    add_event(f'Сервер {dead} не отвечает — включён {how} ({now})')
    if inc():
        inc_ev(f'выбранный вручную {dead} не отвечает — включён {how}: {now}')
        return
    notify('switch', f'⚠️ <b>Выбранный сервер не отвечает</b>\n\n{h(dead)} → <b>{h(now)}</b>\n'
                     f'Включён {how}. Вернуть сервер можно в «🌍 Серверы».', auto=True)
    flap_hit()


MODE_RU = {'auto': 'авто', 'priority': 'по приоритету', 'manual': 'вручную'}


def snapshot(v):
    return {'interval': v['interval'], 'tolerance': v['tolerance'], 'excluded': sorted(v['excluded']),
            'routing': v.get('routing', 'all'), 'rules_direct': list(v.get('rules_direct', [])),
            'rules_proxy': list(v.get('rules_proxy', [])), 'svc': dict(sorted((v.get('svc') or {}).items())),
            'list_svc': sorted(v.get('list_svc', LIST_DEFAULT)), 'zt': zt_keys(), 'fmt': CFG_FORMAT,
            **({'tor_mode': tor_mode(v)} if tor_mode(v) != 'vpn' else {})}


ROUTING = {
    'smart': ('🧠 Умная', 'Заблокированное в РФ и зарубежные ИИ-сервисы — через VPN. Российские сайты '
                         '(.ru, .рф, .su, сервисы РФ, российские IP, сайты «только для России») — напрямую. '
                         'Всё остальное — через VPN. Рекомендуется.'),
    'list': ('📋 Только выбранные сервисы', 'Как маршруты на MikroTik: через VPN идут только сервисы из вашего '
                                         'списка (YouTube, Telegram, Instagram, ИИ и др.) и исключения «через VPN». '
                                         'Всё остальное, включая все российские сайты и приложения, — напрямую.'),
    'blocked': ('🎯 Только заблокированное', 'Через VPN идут только заблокированные в РФ ресурсы и зарубежные '
                                            'ИИ-сервисы, всё остальное — напрямую. Экономит трафик VPN, но '
                                            'сайты, которые сами не пускают из России, придётся добавлять в исключения.'),
    'all': ('🌐 Всё через VPN', 'Весь трафик идёт через VPN-сервер (кроме ваших исключений «напрямую»). '
                              'MAX и сервисы, по которым приложения проверяют IP, в любом режиме идут напрямую.'),
}


def detect_routing(txt):
    if re.search(r'^\s*-\s*MATCH,DIRECT', txt, re.M):
        return 'blocked' if re.search(r'^\s*-\s*GEOSITE,category-ai-ru,DIRECT', txt, re.M) else 'list'
    if re.search(r'^\s*-\s*GEOIP,RU,DIRECT', txt, re.M):
        return 'smart'
    return 'all'


def vpn_dirty(v):
    a = {k: x for k, x in (v.get('applied') or {}).items() if k != 'mode'}
    return snapshot(v) != a


def detect_mode(v):
    if v['mode'] == 'priority':
        return 'priority'
    for k, (iv, tol) in PRESETS.items():
        if (v['interval'], v['tolerance']) == (iv, tol):
            return k
    return 'custom'


def vpn():
    v = state.get('vpn')
    if v:
        return vpn_migrate(v)
    txt = open(MIHOMO_CFG, encoding='utf-8').read()
    sec = txt[txt.find('proxy-groups:'):]
    iv = re.search(r'^\s+interval:\s*(\d+)', sec, re.M)
    tol = re.search(r'^\s+tolerance:\s*(\d+)', sec, re.M)
    v = {'mode': 'custom', 'interval': int(iv.group(1)) if iv else 120,
         'tolerance': int(tol.group(1)) if tol else 50,
         'excluded': [p['name'] for p in servers() if re.search('Россия|Мобильный', p['name'])],
         'priority': [], 'manual': False, 'rules_direct': [], 'rules_proxy': []}
    v['routing'] = detect_routing(txt)
    v['mode'] = detect_mode(v)
    v['applied'] = dict(snapshot(v), fmt=1)
    with lock:
        state['vpn'] = v
        save_state()
    return v


def vpn_migrate(v):
    if 'tor_block' in v:                          # 2.14 умел только запрет
        with lock:
            for x in (v, v.get('applied') or {}):
                if x.pop('tor_block', None):
                    x['tor_mode'] = 'block'
            save_state()
    if 'svc' not in v:
        with lock:
            v['svc'] = {}
            if v.get('applied') is not None:
                v['applied'].setdefault('svc', {})
            save_state()
    if v.get('applied') is not None and 'zt' not in v['applied']:
        with lock:
            v['applied']['zt'] = zt_keys()
            save_state()
    if 'list_svc' not in v:
        with lock:
            v['list_svc'] = list(LIST_DEFAULT)
            if v.get('applied') is not None:
                v['applied'].setdefault('list_svc', sorted(LIST_DEFAULT))
            save_state()
    if 'routing' not in v or 'rules_direct' not in v:
        try:
            r = detect_routing(open(MIHOMO_CFG, encoding='utf-8').read())
        except Exception:
            r = 'all'
        with lock:
            v.setdefault('routing', r)
            v.setdefault('rules_direct', [])
            v.setdefault('rules_proxy', [])
            a = v.get('applied')
            if a is not None:
                a.setdefault('routing', v['routing'])
                a.setdefault('rules_direct', [])
                a.setdefault('rules_proxy', [])
            save_state()
    return v


def rx_escape(name):
    return re.sub(r'([\\^$.|?*+()\[\]{}])', r'\\\1', name)


def norm_target(text):
    """Домен или IP/подсеть из того, что ввёл пользователь. None — если не распознано."""
    t = text.strip().lower()
    t = re.sub(r'^[a-z]+://', '', t).split('/')[0] if not re.match(r'^\d+\.\d+\.\d+\.\d+/\d+$', t) else t
    t = t.split('?')[0].rstrip('.')
    for pre in ('*.', 'www.'):
        if t.startswith(pre):
            t = t[len(pre):]
    m = re.match(r'^(\d{1,3}(?:\.\d{1,3}){3})(?:/(\d{1,2}))?$', t)
    if m:
        if all(int(x) <= 255 for x in m.group(1).split('.')) and int(m.group(2) or 32) <= 32:
            return f'{m.group(1)}/{m.group(2) or 32}'
        return None
    t = t.split(':')[0]
    try:
        t = t.encode('idna').decode()
    except Exception:
        return None
    return t if re.match(r'^(?:[a-z0-9-]{1,63}\.)+[a-z0-9-]{2,63}$', t) else None


def target_rule(t, out):
    return f'IP-CIDR,{t},{out},no-resolve' if re.match(r'^\d', t) else f'DOMAIN-SUFFIX,{t},{out}'


# ---------------- торренты: мимо VPN или запрет ----------------
# Содержимое торрентов часто зашифровано, поэтому ищем не «слова» в пакетах, а сам способ работы: торрент-клиент
# соединяется с сотнями голых IP (без имени сайта) на случайных портах. Такое отправляем напрямую
# (выходит с адреса самого шлюза, а не зарубежного сервера) или не пускаем совсем. Сайты и приложения ходят по имени или на известные порты (списки ниже). Трекеры узнаём по именам.
# «✏️ Исключения» проверяются раньше: свой сервер на необычном порту добавляют туда.
# Имена трекеров: v2fly/domain-list-community, category-public-tracker (MIT).
TOR_SUFFIX = (
    '004430.xyz 0123456789nonexistent.com 213891.xyz adgk.net all4nothin.net anirena.com arabp2p.net augrains.com '
    'bit-hdtv.com bitseduce.com biztorrents.com blackcats-games.net btracker.top buny.uk chouchou.club '
    'demonii.com demonii.si dgj055.icu dler.com dler.org ehtracker.org explodie.org freerainbowtables.com '
    'funfile.org gbitt.info genesis-sp.org itrus.su itzmx.com lain.moscow learnbits.me leet-tracker.moe '
    'legittorrents.info mvgroup.org mywaifu.best nnm-club.cc nnm-club.info nyaatracker.com ohys.net ololosh.space '
    'opentracker.xyz opentrackr.org peckservers.com peerfect.org pow7.com projectk.org searchtor.to '
    'seeders-paradise.org shnflac.net shubt.net siambt.com sktorrent.eu t-ru.org theplace.bz therarbg.to '
    'thetradersden.org torrent.eu.org torrentonline.cc torrentsmd.me torrentsnipe.info tracker.bz tracker.eu.org '
    'tracker.nyaa.net tracker.okade.pro tracker810.xyz tracktor.in tribalmixes.com tvnihon.com '
    'worldboxingvideoarchive.com xwt-classics.net zer0day.ch zhuqiy.com zone-torrent.net ').split()
TOR_HOSTS = (
    '0d.kebhana.mx 1337.abcvg.info 60-fps.org 6ahddutb1ucc3cp.ru admin.52ywp.com alltorrents.net '
    'bittorrent-tracker.e-n-c-r-y-p-t.net bittorrent.kali.org bluebird-hd.org bt.beatrice-raws.org '
    'bt.edwardk.info bt.poletracker.org bt.svao-ix.ru bt.zlofenix.org bt1.archive.org bt1.xxxxbt.cc '
    'bt2.archive.org bt2.edwardk.info bttracker.debian.org chihaya.toss.li data-bg.net dht.bt251.com '
    'dht.ftorrent.com dht.libtorrent.org dht.transmissionbt.com dht.wifi.pps.univ-paris-diderot.fr evan.im '
    'exodus.desync.com glotorrents.pw h4.trakx.nibba.trade home.yxgz.club irrenhaus.dyndns.dk isk.richardsw.club '
    'kolankoalastree.newtrackon.co.nz mail.segso.net martin-gebhardt.eu ns575949.ip-51-222-82.net '
    'open.free-tracker.ga open.ftorrent.com open.stealth.si open.touki.ru open.tracker.cl open.trackerlist.xyz '
    'opentracker.cc prx.concen.org retracker.211.ru retracker.akado-ural.ru retracker.baikal-telecom.net '
    'retracker.gorcomnet.ru retracker.hotplug.ru retracker.hq.ertelecom.ru retracker.ip.ncnet.ru '
    'retracker.joxnet.ru retracker.lanta-net.ru retracker.lanta.me retracker.local retracker.mgts.by '
    'retracker.nts.su retracker.seven-sky.net retracker.sevstar.net retracker.spark-rostov.ru '
    'retracker.telecom.by retracker.x2k.ru retracker01-msk-virt.corbina.net router.bittorrent.com '
    'router.bt.ouinet.work router.utorrent.com seedpeer.net share.hkg-fansub.info su-data.com t.btcland.xyz '
    't.overflow.biz t1.hloli.org tc.animereactor.ru tehconnection.eu tk.mabo.ltd torrent.arjlover.net '
    'torrent.fedoraproject.org torrent.hificode.in torrent.mp3quran.net torrent.opiums.eu '
    'torrent.tracker.durukanbal.com torrent.ubuntu.com torrentclub.space torrentclub.tech torrents.artixlinux.org '
    'tr.abir.ga tr.doogh.club tr.highstar.shop tr.nyacat.pw tr.qfruiti.in tr.torland.ga tr3.ysagin.top '
    'tr4ck3r.duckdns.org track3r.site tracker.23794.top tracker.6ahddutb1ucc3cp.ru tracker.7471.top '
    'tracker.aburaya.live tracker.ali213.net tracker.alt.cx tracker.anibt.net tracker.anonwebz.xyz '
    'tracker.auctor.tv tracker.bittor.pw tracker.blazing.de tracker.breizh.pm tracker.bt-hash.com '
    'tracker.btzoo.eu tracker.bunk.im tracker.chaoz.li tracker.cn.nyaa.net tracker.corpscorp.online '
    'tracker.dhitechnical.com tracker.dix.tf tracker.dmcomic.org tracker.doko.moe tracker.ducks.party '
    'tracker.dump.cl tracker.edkj.club tracker.evergarden.uk tracker.fansub.id tracker.fatkhoala.org '
    'tracker.filemail.com tracker.foreverpirates.co tracker.gcrreen.xyz tracker.gcvchp.com '
    'tracker.gigatorrents.ws tracker.gmi.gd tracker.halfchub.club tracker.hdarea.club tracker.hismz.cn '
    'tracker.ilibr.org tracker.internetwarriors.net tracker.ipfsscan.io tracker.ipv6tracker.org tracker.iro.moe '
    'tracker.ixuexi.click tracker.kali.org tracker.keepfrds.com tracker.kitaujisub.site tracker.linkomanija.org '
    'tracker.lintk.me tracker.minglong.org tracker.monikadesign.uk tracker.moviesdb.top tracker.moxing.party '
    'tracker.nekomi.cn tracker.novaopcj.eu.org tracker.nucozer-tracker.ml tracker.nyaa.vc tracker.opentracker.se '
    'tracker.opentrackr.com tracker.openwebtorrent.com tracker.openzim.org tracker.orsvarn.com '
    'tracker.picotorrent.one tracker.piggo.me tracker.playground.ru tracker.pmman.tech tracker.privateseedbox.xyz '
    'tracker.pussytorrents.org tracker.qingwapt.org tracker.qu.ax tracker.renfei.net tracker.sbsub.com '
    'tracker.segso.net tracker.shittyurl.org tracker.sigterm.xyz tracker.skynetcloud.site tracker.startwork.cv '
    'tracker.su-data.com tracker.t-rb.org tracker.tallpenguin.org tracker.theoks.net tracker.thinelephant.org '
    'tracker.torrentbytes.net tracker.torrentleech.org tracker.torrents.observer tracker.trancetraffic.com '
    'tracker.transfur.org tracker.tryhackx.org tracker.tvgc.win tracker.vanitycore.co tracker.waaa.moe '
    'tracker.webtorrent.dev tracker.wildkat.net tracker.x4w.co tracker.xdvdz.com tracker.xiaoduola.xyz '
    'tracker.xn--djrq4gl4hvoi.top tracker.yume-hatsuyuki.moe tracker.zond.org tracker.zum.bi '
    'ttk2.nbaonlineservice.com udp-tracker.shittyurl.org xtremewrestlingtorrents.net ').split()
TOR_PORTS = '6881-6999/1337/2710/51413'          # обычные порты торрентов — действует и для имён
TOR_TCP_OK = ('20-22/25/43/53/80/110/119/143/389/443/465/500/554/587/636/853/873/989-995/1194/1433/1521/1701/1723/'
              '1883/1935/2052-2053/2082-2083/2086-2087/2095-2096/2222/3000/3128/3306/3389/3478-3481/4244/5000-5001/'
              '5060-5061/5222-5228/5242-5243/5432/5900-5901/5938/6568/7070/8000-8010/8080-8090/8291/8443-8444/'
              '8728-8729/8880-8888/9000/9443/10443/21114-21119/27015-27050/50318/59234')
TOR_UDP_OK = ('53/80/123/443/500/1194/1701/3074/3389/3478-3500/4244/4379-4380/4500/5004/5060-5061/5242-5243/7985-7987/'
              '8801-8810/9000/9785/10000/16384-16472/19294-19344/21116-21119/26500-26501/27000-27100/34784/45395/'
              '50318/51820-51830/59234')
TOR_TG = ('91.108.4.0/22', '91.108.8.0/21', '91.108.16.0/21', '91.108.56.0/22', '149.154.160.0/20', '91.105.192.0/23',
          '185.76.151.0/24', '95.161.64.0/20')  # звонки Telegram идут на его адреса по случайным портам


TOR_MODES = {'vpn': ('🔒 Как весь трафик', 'как весь трафик', 'торренты не выделяются и могут уйти через зарубежный сервер'),
             'direct': ('🇷🇺 Напрямую, мимо VPN', 'напрямую', 'выходят с адреса самого шлюза, зарубежный сервер не при чём'),
             'block': ('🚫 Заблокировать', 'заблокированы', 'не работают ни через VPN, ни напрямую')}


def tor_mode(v):
    return v.get('tor_mode') if v.get('tor_mode') in TOR_MODES else 'vpn'


def tor_rules(v):
    mode = tor_mode(v)
    if mode == 'vpn':
        return []
    out = 'DIRECT' if mode == 'direct' else 'REJECT'

    def bare(net, ports):
        ps = ports.split('/')                    # mihomo принимает не больше 28 диапазонов в одном условии
        no = ''.join(f',(NOT,((DST-PORT,{"/".join(ps[i:i + 25])})))' for i in range(0, len(ps), 25))
        no += ''.join(f',(NOT,((IP-CIDR,{x},no-resolve)))' for x in TOR_TG) if net == 'UDP' else ''
        return f'AND,((NETWORK,{net}),(NOT,((DOMAIN-REGEX,.))){no}),{out}'
    return ([f'DOMAIN-SUFFIX,{d},{out}' for d in TOR_SUFFIX] + [f'DOMAIN,{d},{out}' for d in TOR_HOSTS]
            + [f'DST-PORT,{TOR_PORTS},{out}', bare('TCP', TOR_TCP_OK), bare('UDP', TOR_UDP_OK)])


def scr_tor(uid, note=''):
    cur = tor_mode(vpn())
    lines = ['🧲 <b>Торренты</b>', '', 'Куда отправлять торренты клиентов:', '']
    lines += [f'{"✅" if k == cur else "▫️"} <b>{t}</b> — {d}' for k, (t, _, d) in TOR_MODES.items()]
    lines += ['', 'Бот узнаёт торренты по трекерам, обычным портам и соединениям с голыми IP на случайных портах. '
              'Кто качал, не записывает.', '']
    if cur == 'block':
        lines.append('⚠️ Может задеть часть онлайн-игр и подключения к своим серверам по IP на необычном порту. Такой IP '
                     'добавьте в «✏️ Исключения» — он пройдёт.')
    else:
        lines.append('⚠️ «Напрямую» — жалобы на торренты придут на адрес этого шлюза. Вместе с ними мимо VPN пойдут часть '
                     'игр, звонков и своих серверов по IP на необычном порту. Нужен через VPN — добавьте IP в «✏️ Исключения».')
    if note:
        lines += ['', note]
    return '\n'.join(lines), [[btn(('✅ ' if k == cur else '') + t, f'tor:{k}')] for k, (t, _, _d) in TOR_MODES.items()] + [
        [btn('✏️ Исключения', 'swe'), btn('⬅️ Маршрутизация', 'swr')]]


TOR_ASK_EVERY = 14 * 86400
tor_rt = {'start': time.time(), 'try': 0}


def gw_country():
    """Страна, с адреса которой шлюз выходит «напрямую» ('RU', 'LV'…), или '' — узнать не вышло."""
    try:
        req = urllib.request.Request('https://www.cloudflare.com/cdn-cgi/trace', headers={'User-Agent': 'curl/8.5'})
        m = re.search(r'^loc=([A-Z]{2})$', direct_opener.open(req, timeout=8).read(4000).decode(), re.M)
        return m.group(1) if m else ''
    except Exception:
        return ''


def tor_offer_tick(now=None):
    """Торренты идут как весь трафик — через две минуты после запуска предложить владельцу увести их одной кнопкой."""
    now = now or time.time()
    if now - tor_rt['start'] < 120 or now - tor_rt['try'] < 600 or state.get('tor_no') or inc() \
            or now - state.get('tor_ask', 0) < TOR_ASK_EVERY:
        return
    tor_rt['try'] = now
    v = vpn()
    if tor_mode(v) != 'vpn' or vpn_dirty(v):
        return
    cc = gw_country()
    text = ('🧲 <b>Торренты клиентов сейчас могут идти через зарубежный сервер</b>\n\nТам за них приходят жалобы '
            'правообладателей, и хостер может отключить сервер. ')
    kb = [[btn('🚫 Заблокировать торренты', 'tor:block')]]
    if cc and cc != 'RU':
        text += 'Этот шлюз сам стоит за границей, поэтому помогает только запрет.'
    else:
        text += ('Могу пустить их напрямую: они пойдут с адреса самого шлюза, и жалобы, если будут, придут на него. '
                 'Если это интернет компании, лучше заблокировать.')
        kb.insert(0, [btn('🇷🇺 Пустить напрямую, мимо VPN', 'tor:direct')])
    text += '\n\nПо нажатию сделаю всё сам, VPN прервётся на 5–10 секунд.'
    kb.append([btn('🙅 Не предлагать', 'tor:no'), btn('✔️ Позже', 'ok')])
    if raw_send(OWNER, gw_prefix(text), kb, ttl_kind='keep'):
        with lock:
            state['tor_ask'] = now
            save_state()


def handle_tor(uid, data, chat, mid):
    v, want = vpn(), data[4:]
    if want == 'no':
        with lock:
            state['tor_no'] = True
            save_state()
        return scr_tor(uid, 'Больше не предлагаю. Поменять можно здесь.')
    was = tor_mode(v)
    if want not in TOR_MODES or want == was:
        return scr_tor(uid)
    if vpn_dirty(v):
        return scr_tor(uid, '⚠️ В маршрутизации есть неприменённые изменения. Сначала примените или отмените их там.')
    edit(chat, mid, '⏳ Применяю, VPN прервётся на 5–10 секунд…')
    with lock:
        v['tor_mode'] = want
        save_state()
    try:
        apply_vpn_config(v)
    except Exception as ex:
        with lock:
            v['tor_mode'] = was
            save_state()
        return scr_tor(uid, f'🔴 Не удалось применить, оставил как было: <code>{h(str(ex))[:300]}</code>')
    time.sleep(5)
    if v['mode'] == 'priority' and not v['manual']:
        try:
            prio_tick(force=True)
        except Exception as ex:
            log('торренты, порядок серверов:', ex)
    what = f'торренты теперь: {TOR_MODES[want][1]}'
    add_event(f'{admin_name(uid)}: {what}')
    notify('actions', f'👤 {h(admin_name(uid))}: {what}', exclude=uid)
    return scr_tor(uid, '✅ Готово.')


def build_managed(v):
    """Блоки конфига mihomo, которыми управляет бот: базы geo, DNS, группы, правила."""
    r = v.get('routing', 'all')
    svc = {k: x for k, x in (v.get('svc') or {}).items() if k in SERVICES and sub_by_id(x)}
    out = []
    if r != 'all' or svc:
        out += ['geodata-mode: true', 'geodata-loader: memconservative', 'geo-auto-update: true',
                'geo-update-interval: 24', 'geox-url:',
                f'  geoip: {GEO_URL}geoip.dat', f'  geosite: {GEO_URL}geosite.dat', '']
    out += ['dns:', '  enable: true', '  enhanced-mode: redir-host', '  respect-rules: true',
            '  proxy-server-nameserver:', '    - 1.1.1.1', '    - 8.8.8.8',
            '  nameserver:', '    - https://1.1.1.1/dns-query', '    - https://8.8.8.8/dns-query']
    if r != 'all':
        ru = '[' + ', '.join(RU_DNS) + ']'
        out += ['  nameserver-policy:', f"    '+.ru': {ru}", f"    '+.xn--p1ai': {ru}", f"    '+.su': {ru}",
                f"    'geosite:category-ru': {ru}", f"    'geosite:ru-available-only-inside': {ru}"]
    out.append('')
    # Сниффер: имя сайта берётся из самого соединения (TLS/QUIC/HTTP), даже если клиент спросил адрес не у шлюза.
    # override-destination — mihomo сам находит адрес по имени: российские сайты получают российский IP.
    out += ['sniffer:', '  enable: true', '  force-dns-mapping: true', '  parse-pure-ip: true',
            '  override-destination: true', '  sniff:', '    HTTP: { ports: [80, 8080] }',
            '    TLS: { ports: [443, 8443] }', '    QUIC: { ports: [443] }',
            "  skip-domain: ['Mijia Cloud', '+.push.apple.com']", '']
    pat = 'поддерживается|Превышено'
    if v['excluded']:
        pat += '|^(?:' + '|'.join(rx_escape(n) for n in v['excluded']) + ')$'
    use = '[' + ', '.join(x['id'] for x in subs()) + ']'
    zt_proxies, zt_groups, zt_rules = zt_render(v)
    if zt_proxies:
        out += zt_proxies + ['']
    out.append(build_providers().rstrip('\n'))
    out.append('')
    out += ['proxy-groups:', f'  - name: {AUTO_GROUP}', '    type: url-test', f'    use: {use}',
            "    exclude-filter: '" + pat.replace("'", "''") + "'",
            '    url: https://www.gstatic.com/generate_204', f'    interval: {v["interval"]}',
            f'    tolerance: {v["tolerance"]}', '    lazy: false',
            f'  - name: {SELECT_GROUP}', '    type: select', f'    proxies: [{AUTO_GROUP}]', f'    use: {use}']
    for pid in sorted(set(svc.values())):
        # серверы одной подписки (самый быстрый), а если они все упали — общий выбор
        out += [f'  - name: SUB-{pid}', '    type: url-test', f'    use: [{pid}]',
                "    exclude-filter: 'поддерживается|Превышено'", '    url: https://www.gstatic.com/generate_204',
                f'    interval: {v["interval"]}', f'    tolerance: {v["tolerance"]}', '    lazy: false',
                f'  - name: VIA-{pid}', '    type: fallback', f'    proxies: [SUB-{pid}, {SELECT_GROUP}]',
                '    url: https://www.gstatic.com/generate_204', '    interval: 120', '    lazy: false']
    if probe_on(v):
        # для диагностики: «доступен ли сервер из-за границы» — соединение через другой сервер (см. reach_abroad)
        out += [f'  - name: {PROBE_GROUP}', '    type: select', f'    use: {use}']
    out += zt_groups
    out += ['', 'rules:']
    rules = ['IP-CIDR,10.0.0.0/8,DIRECT,no-resolve', 'IP-CIDR,172.16.0.0/12,DIRECT,no-resolve',
             'IP-CIDR,192.168.0.0/16,DIRECT,no-resolve', 'IP-CIDR,100.64.0.0/10,DIRECT,no-resolve',
             # замеры пинга и скорости в боте всегда идут через выбранный сервер
             f'DOMAIN,{PING_HOST},{SELECT_GROUP}', f'DOMAIN,{urllib.parse.urlsplit(SPEED_URL).hostname},{SELECT_GROUP}']
    rules += [f'DOMAIN,{urllib.parse.urlsplit(u).hostname},{SELECT_GROUP}' for u in EXIT_IP_URLS]
    rules += [target_rule(t, SELECT_GROUP) for t in v.get('rules_proxy', [])]
    rules += [target_rule(t, 'DIRECT') for t in v.get('rules_direct', [])]
    rules += [x + ',DIRECT' + (',no-resolve' if x.startswith('IP-') else '') for x in RU_APPS_DIRECT]
    rules += tor_rules(v)                         # после исключений владельца, до всего остального
    rules += zt_rules
    for key, pid in svc.items():
        rules += [f'{x.split(",")[0]},{x.split(",")[1]},VIA-{pid}' + (',no-resolve' if x.endswith('no-resolve') else '')
                  for x in SERVICES[key][1]]
    if r == 'list':
        for key in LIST_CATALOG:
            if key in v.get('list_svc', LIST_DEFAULT):
                rules += [via_rule(x, SELECT_GROUP) for x in LIST_CATALOG[key][1]]
        rules.append('MATCH,DIRECT')
        out += [f'  - {x}' for x in rules]
        return '\n'.join(out + probe_listener(v)) + '\n'
    if r != 'all':
        rules += [f'GEOSITE,ru-blocked,{SELECT_GROUP}', f'GEOIP,ru-blocked,{SELECT_GROUP},no-resolve',
                  'GEOSITE,category-ai-ru,DIRECT', f'GEOSITE,category-ai-!cn,{SELECT_GROUP}']
    if r == 'smart':
        rules += ['GEOSITE,ru-available-only-inside,DIRECT', 'DOMAIN-SUFFIX,ru,DIRECT',
                  'DOMAIN-SUFFIX,xn--p1ai,DIRECT', 'DOMAIN-SUFFIX,su,DIRECT',
                  'GEOSITE,category-ru,DIRECT', 'GEOIP,RU,DIRECT', f'MATCH,{SELECT_GROUP}']
    elif r == 'blocked':
        rules.append('MATCH,DIRECT')
    else:
        rules.append(f'MATCH,{SELECT_GROUP}')
    out += [f'  - {x}' for x in rules]
    return '\n'.join(out + probe_listener(v)) + '\n'


def probe_on(v):
    return not v.get('probe_off') and not render_rt['user_listeners']


def probe_listener(v):
    """Наш блок listeners: вход для диагностики (PROBE) и вход VLESS для клиентов."""
    if render_rt['user_listeners']:
        return []
    out = []
    if probe_on(v):
        out += [f'  - name: {PROBE_NAME}', '    type: socks', f'    port: {PROBE_PORT}',
                '    listen: 127.0.0.1', '    udp: false', f'    proxy: {PROBE_GROUP}']
    out += vless_listener()
    return ['', 'listeners:'] + out if out else []


MANAGED_KEYS = {'geodata-mode', 'geodata-loader', 'geox-url', 'geo-auto-update', 'geo-update-interval',
                'dns', 'sniffer', 'proxies', 'proxy-providers', 'proxy-groups', 'rules', 'rule-providers'}


render_rt = {'user_listeners': False}


def render_config(txt, v):
    blocks, cur = [], None
    for line in txt.split('\n'):
        m = re.match(r'^([A-Za-z][\w-]*):', line)
        if m or cur is None:
            cur = [m.group(1) if m else '', []]
            blocks.append(cur)
        cur[1].append(line)
    kept = []
    render_rt['user_listeners'] = False
    for key, lines in blocks:
        if key in MANAGED_KEYS:
            continue
        if key == 'listeners':
            if any(PROBE_NAME in x or VLESS_NAME in x for x in lines):
                continue                  # наши входы (диагностика, VLESS) — пересобираются
            render_rt['user_listeners'] = True   # свои listeners пользователя не трогаем — тогда без нашего
        kept += lines
    head = '\n'.join(kept).rstrip('\n')
    return head + '\n\n' + build_managed(v)


def geo_ready():
    try:
        return (open(GEO_MARK).read().strip() == GEO_SRC and
                all(os.path.getsize(os.path.join(GEO_DIR, n)) > 1_000_000 for n in ('GeoIP.dat', 'GeoSite.dat')))
    except Exception:
        return False


def geo_download():
    # базы для умной маршрутизации (runetfreedom: ru-blocked, category-ru и др.), сначала через VPN
    if geo_ready():
        return
    for name, url in (('GeoIP.dat', 'geoip.dat'), ('GeoSite.dat', 'geosite.dat')):
        dst = os.path.join(GEO_DIR, name)
        ok = False
        for opener in (proxy_opener, direct_opener):
            try:
                with opener.open(urllib.request.Request(GEO_URL + url, headers={'User-Agent': 'curl/8.5'}),
                                 timeout=300) as r:
                    data = r.read()
                if len(data) > 1_000_000:
                    with open(dst + '.tmp', 'wb') as f:
                        f.write(data)
                    os.replace(dst + '.tmp', dst)
                    ok = True
                    break
            except Exception as e:
                log('geo download', name, e)
        if not ok:
            raise RuntimeError(f'не удалось скачать базу {name} с GitHub')
    with open(GEO_MARK, 'w') as f:
        f.write(GEO_SRC)


@with_mihomo_lock
def apply_vpn_config(v):
    txt = open(MIHOMO_CFG, encoding='utf-8').read()
    if v.get('routing', 'all') != 'all' or v.get('svc'):
        geo_download()
    new = render_config(txt, v)
    with open(MIHOMO_TEST_CFG, 'w', encoding='utf-8') as f:
        f.write(new)
    os.chmod(MIHOMO_TEST_CFG, 0o600)
    binary = shutil.which('mihomo') or '/usr/bin/mihomo'
    r = run([binary, '-d', GEO_DIR, '-f', MIHOMO_TEST_CFG, '-t'], 180)
    if r.returncode != 0 and VLESS_NAME in open(MIHOMO_TEST_CFG, encoding='utf-8').read():
        # вход VLESS не принят — применяем остальное без него (это важнее), VLESS выключаем с причиной
        err = (r.stdout + r.stderr)[-300:]
        log('mihomo отклонил вход VLESS, пробую без него:', err)
        with lock:
            vl_was = dict(state['vless'])
            state['vless'].update(on=False, err=err.strip())
        new = render_config(txt, v)
        with open(MIHOMO_TEST_CFG, 'w', encoding='utf-8') as f:
            f.write(new)
        r = run([binary, '-d', GEO_DIR, '-f', MIHOMO_TEST_CFG, '-t'], 180)
        with lock:
            if r.returncode == 0:              # без VLESS принят — значит, дело было в нём: выключаем с причиной
                save_state()
                add_event('VLESS выключен: mihomo не принял его настройки')
            else:                              # без него тоже ошибка — VLESS ни при чём, возвращаем как было
                state['vless'] = vl_was
                new = render_config(txt, v)
    if r.returncode != 0 and PROBE_NAME in new:
        # старый mihomo не понимает вход для диагностики — работаем без него, остальное важнее
        log('mihomo отклонил вход диагностики, работаю без него:', (r.stdout + r.stderr)[-200:])
        with lock:
            v['probe_off'] = True
        with open(MIHOMO_TEST_CFG, 'w', encoding='utf-8') as f:
            f.write(render_config(txt, v))
        r = run([binary, '-d', GEO_DIR, '-f', MIHOMO_TEST_CFG, '-t'], 180)
    if r.returncode != 0:
        os.remove(MIHOMO_TEST_CFG)
        raise RuntimeError('mihomo отклонил конфиг: ' + (r.stdout + r.stderr)[-300:])
    shutil.copy2(MIHOMO_CFG, MIHOMO_BAK_CFG)
    os.replace(MIHOMO_TEST_CFG, MIHOMO_CFG)
    r = run(['systemctl', 'restart', 'mihomo'], 60)
    if r.returncode != 0:
        raise RuntimeError('mihomo не перезапустился: ' + r.stderr[-300:])
    with lock:
        v['applied'] = dict(snapshot(v), mode=v['mode'])
        save_state()


def prio_order(v, lst):
    names = [p['name'] for p in lst if p['name'] not in v['excluded']]
    return [n for n in v['priority'] if n in names] + [n for n in names if n not in v['priority']]


def prio_rank(v, lst):
    """Рабочий порядок: ваш порядок, но ненадёжные серверы — ниже устойчивых, а из двух протоколов одного
    сервера вперёд идёт заметно более быстрый."""
    order = prio_order(v, lst)
    if not v.get('auto_rank', True):
        return order
    order.sort(key=srv_tier)                    # сортировка устойчивая: внутри уровня порядок ваш
    info = {p['name']: p for p in lst}
    for i in range(len(order)):
        for j in range(i + 1, len(order)):
            a, b = order[i], order[j]
            sa, sb = srv_stat(a), srv_stat(b)
            if info[a].get('_prov') == info[b].get('_prov') and proxy_proto(info[a]) != proxy_proto(info[b]) \
                    and srv_tier(a) == srv_tier(b) and min(sa['n'], sb['n']) >= SRVQ_MIN and sb['ms'] \
                    and sb['ms'] < 0.75 * sa['ms']:
                order[i], order[j] = b, a
    return order


def prio_tick(force=False):
    v = state.get('vpn')
    if not v or v['mode'] != 'priority' or v['manual']:
        return
    lst = servers()
    order = prio_rank(v, lst)
    ok = {p['name']: bool(p.get('alive', True) and p.get('history') and delay_of(p)) for p in lst}
    for n in order:
        prio_streak[n] = prio_streak.get(n, 0) + 1 if ok.get(n) else 0
    live = [n for n in order if ok.get(n)]
    # сервер, который сами недавно забраковали (не пускает в Telegram, теряет соединения), — только если других нет
    target = next((n for n in live if not svc_is_bad(n)), live[0] if live else None)
    sel = api(f'/proxies/{SELECT_GROUP}')['now']
    if target is None or sel == target:
        return
    cur_ok = sel in order and ok.get(sel, False) and not svc_is_bad(sel)
    if cur_ok and not force and (prio_streak.get(target, 0) < 2 or not srv_ready(target)):
        return      # сервер выше по списку вернулся — ждём, пока он стабильно поработает
    if not force and sel in order and not ok.get(sel) and svc_probe(sel, STAB_URL, 2):
        return      # одна проверка сорвалась, но сервер отвечает — не дёргаемся
    api(f'/proxies/{SELECT_GROUP}', 'PUT', {'name': target})


def auto_members():
    try:
        return set(api(f'/proxies/{AUTO_GROUP}').get('all') or [])
    except Exception:
        return set()


def current_speed():
    req = urllib.request.Request(API + '/traffic', headers={'Authorization': 'Bearer ' + SECRET})
    r = direct_opener.open(req, timeout=5)
    try:
        r.readline()
        line = r.readline()
    finally:
        r.close()
    d = json.loads(line)
    return d.get('down', 0), d.get('up', 0)


def exit_ip():
    for url in EXIT_IP_URLS:
        try:
            req = urllib.request.Request(url, headers={'User-Agent': 'curl/8.5'})
            ip = proxy_opener.open(req, timeout=8).read().decode().strip()
            if IP_RE.match(ip):
                return ip
        except Exception:
            pass
    return 'не удалось определить'


def fmt_autoapply():
    """После обновления бота: если отличается только формат конфига, применить его самому."""
    v = state.get('vpn')
    a = dict((v or {}).get('applied') or {})
    if not v or a.get('fmt') == CFG_FORMAT:
        return
    cur = dict(snapshot(v))
    cur.pop('fmt'); a.pop('fmt', None); a.pop('mode', None)
    if cur != a:
        return                      # есть неприменённые правки пользователя — пусть применит сам
    time.sleep(90)                  # сначала пусть уйдут сообщения о запуске и обновлении: mihomo перезапустится
    for _ in range(30):
        try:
            api('/version')
            break
        except Exception:
            time.sleep(10)
    try:
        apply_vpn_config(v)
        time.sleep(5)
        if v['mode'] == 'priority' and not v['manual']:
            prio_tick(force=True)
        add_event(f'Конфиг VPN обновлён до формата {CFG_FORMAT}')
        log('конфиг mihomo переведён на формат', CFG_FORMAT)
    except Exception as e:
        log('не удалось обновить формат конфига mihomo:', e)


def run(cmd, timeout=30, inp=None):
    return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, input=inp)


# ---------------- сторож маршрута: wg0 / второй порт → таблица 100 → mihomo ----------------
route_miss = {'n': 0}


def lan2_conf():
    """Второй сетевой порт: {'if', 'addr', 'net'} или None, если не настроен."""
    try:
        kv = dict(ln.split('=', 1) for ln in open(LAN2_CONF, encoding='utf-8').read().split('\n') if '=' in ln)
    except OSError:
        return None
    iface = kv.get('LAN2_IF', '').strip().strip('\'"')
    if not re.fullmatch(r'[\w.:@-]{1,15}', iface):
        return None
    return {'if': iface, 'addr': kv.get('LAN2_ADDR', '').strip(), 'net': kv.get('LAN2_NET', '').strip()}


def lan2_status():
    """Строка о втором порте для экрана «Состояние» или None."""
    l2 = lan2_conf()
    if not l2:
        return None
    name = f'🔌 Второй порт {h(l2["if"])}'
    if not os.path.isdir(f'/sys/class/net/{l2["if"]}'):
        return f'{name}: ⚠️ порт не найден'
    try:
        carrier = open(f'/sys/class/net/{l2["if"]}/carrier').read().strip() == '1'
    except OSError:
        carrier = False               # порт выключен (down) — carrier не читается
    rules = run(['ip', 'rule', 'show'], 5).stdout
    if not re.search(rf'iif {re.escape(l2["if"])} lookup 100', rules):
        return f'{name}: ⚠️ не настроен (служба vpngw-lan2)'
    if not carrier:
        return f'{name}: кабель не подключён'
    if re.search(rf'iif {re.escape(l2["if"])} lookup main', rules):
        return f'{name}: 🟡 напрямую, без VPN (аварийный режим)'
    if run(['ip', 'link', 'show', 'mihomo'], 5).returncode != 0:
        return f'{name}: 🟡 напрямую, без VPN (mihomo не работает)'
    return f'{name}: 🟢 через шлюз'


def route_tick():
    """Трафик клиентов WireGuard и второго порта идёт в VPN через правила «iif … lookup 100» и маршрут
    «default dev mihomo» в таблице 100. Если что-то пропало (сбой при перезапуске mihomo, перенастройка сети) —
    возвращаем на место. Чиним со второй проверки подряд, чтобы не мешать обычному запуску mihomo."""
    if run(['ip', 'link', 'show', 'mihomo'], 5).returncode != 0:
        route_miss['n'] = 0          # mihomo не запущен — об этом предупреждают другие проверки
        return
    wg_up = run(['ip', 'link', 'show', WG_IF], 5).returncode == 0
    awg_up = awg_on() and run(['ip', 'link', 'show', AWG_IF], 5).returncode == 0
    l2 = lan2_conf()
    if l2 and run(['ip', 'link', 'show', l2['if']], 5).returncode != 0:
        l2 = None
    vl_port = vless_cfg().get('port') if vless_on() and vless_cfg().get('rt200') else None
    if not wg_up and not l2 and not awg_up:
        route_miss['n'] = 0
        return
    rules = run(['ip', 'rule', 'show'], 5).stdout
    table = run(['ip', 'route', 'show', 'table', '100'], 5).stdout
    missing = []
    if not re.search(r'^default dev mihomo\b', table, re.M):
        missing.append('route')
    if wg_up and not re.search(rf'iif {re.escape(WG_IF)} lookup 100', rules):
        missing.append('rule')
    if wg_up and not re.search(rf'iif {re.escape(WG_IF)} prohibit', rules):
        missing.append('kill')
    if l2 and not re.search(rf'iif {re.escape(l2["if"])} lookup 100', rules):
        missing.append('lan2')
    if awg_up and not re.search(rf'iif {AWG_IF} lookup 100', rules):
        missing.append('arule')
    if awg_up and not re.search(rf'iif {AWG_IF} prohibit', rules):
        missing.append('akill')
    if vl_port and not re.search(rf'ipproto tcp sport {vl_port} lookup 200', rules):
        missing.append('vl200')
    if not missing:
        route_miss['n'] = 0
        if route_miss.get('alert'):
            route_miss['alert'] = False
            notify('dead', '🟢 <b>Маршрутизация VPN снова в порядке</b>')
        return
    route_miss['n'] += 1
    if route_miss['n'] < 2:
        return
    route_miss['n'] = 0
    fixed, errs = [], []
    cmds = {'route': (['ip', 'route', 'replace', 'default', 'dev', 'mihomo', 'table', '100'],
                      'маршрут в таблице 100'),
            'rule': (['ip', 'rule', 'add', 'iif', WG_IF, 'lookup', '100', 'priority', '100'],
                     f'правило {WG_IF} → таблица 100'),
            'kill': (['ip', 'rule', 'add', 'iif', WG_IF, 'prohibit', 'priority', '101'], 'защита от утечек')}
    if l2:
        cmds['lan2'] = (['ip', 'rule', 'add', 'iif', l2['if'], 'lookup', '100', 'priority', '102'],
                        f'правило второго порта {l2["if"]} → таблица 100')
    cmds['arule'] = (['ip', 'rule', 'add', 'iif', AWG_IF, 'lookup', '100', 'priority', '103'],
                     f'правило {AWG_IF} → таблица 100')
    cmds['akill'] = (['ip', 'rule', 'add', 'iif', AWG_IF, 'prohibit', 'priority', '104'], 'защита от утечек AmneziaWG')
    if vl_port:
        cmds['vl200'] = (['ip', 'rule', 'add', 'ipproto', 'tcp', 'sport', str(vl_port), 'lookup', '200',
                          'priority', '92'], 'ответы клиентам VLESS через роутер')
    for k in missing:
        cmd, what = cmds[k]
        r = run(cmd, 5)
        (fixed if r.returncode == 0 else errs).append(what if r.returncode == 0 else f'{what}: {r.stderr.strip()}')
    if fixed:
        add_event('Сторож маршрута восстановил: ' + ', '.join(fixed))
    lost = ', '.join(cmds[k][1] for k in missing)
    wg_hit = (wg_up and bool({'route', 'rule'} & set(missing))) or (awg_up and bool({'route', 'arule'} & set(missing)))
    l2_hit = bool(l2) and bool({'route', 'lan2'} & set(missing))
    if errs:
        log('route_tick:', errs)
        if route_miss.get('alert'):
            return                    # уже предупредили, не повторяем каждую минуту
        route_miss['alert'] = True
        who = ([] if not wg_hit else ['Клиенты WireGuard сейчас без VPN.']) + \
              ([] if not l2_hit else ['Сеть за вторым портом идёт напрямую, без VPN.'])
        text = (f'⚠️ <b>Сбой маршрутизации VPN</b>\n\nПропало: {lost}.\n' + '\n'.join(who) +
                '\n\nНе удалось починить: ' + h('; '.join(errs)) +
                '\nПомогает «🔧 Управление → ♻️ Перезапуск mihomo».')
    else:
        route_miss['alert'] = False
        notes = []
        if wg_hit:
            notes.append('На время сбоя клиенты WireGuard были без VPN (утечки IP не было — сработала защита).'
                         if 'kill' not in missing else 'На время сбоя клиенты WireGuard могли идти без VPN.')
        if l2_hit:
            notes.append('Сеть за вторым портом на время сбоя шла напрямую.')
        text = f'🛠 <b>Восстановлена маршрутизация VPN</b>\n\nПропало: {lost}.' + \
               ('\n' + '\n'.join(notes) if notes else '')
    notify('dead', text, auto=not errs)


# ---------------- WireGuard ----------------
def wg_live():
    r = run(['wg', 'show', WG_IF, 'dump'], 5)
    lines = r.stdout.strip().split('\n')
    if r.returncode != 0 or not lines or not lines[0]:
        raise RuntimeError('WireGuard не запущен')
    head = lines[0].split('\t')
    info = {'pub': head[1], 'port': int(head[2]), 'peers': {}}
    for ln in lines[1:]:
        f = ln.split('\t')
        if len(f) >= 7:
            ts = int(f[4])
            info['peers'][f[0]] = {'endpoint': '' if f[2] == '(none)' else f[2],
                                   'age': time.time() - ts if ts else None,
                                   'rx': int(f[5]), 'tx': int(f[6])}
    return info


def wg_import():
    peers, txt = {}, open(WG_CONF, encoding='utf-8').read()
    for i, block in enumerate(txt.split('[Peer]')[1:], 1):
        kv, name = {}, None
        for ln in block.strip().split('\n'):
            ln = ln.strip()
            if ln.startswith('#') and name is None:
                name = ln.lstrip('# ').strip()
            elif '=' in ln:
                k, v = ln.split('=', 1)
                kv[k.strip()] = v.strip()
        if 'PublicKey' not in kv:
            continue
        name = name or f'Пир {i}'
        mt = 'mikrotik' in name.lower()
        peers[kv['PublicKey']] = {
            'name': name, 'kind': 'mikrotik' if mt else 'device', 'ip': kv.get('AllowedIPs', '').split('/')[0],
            'psk': kv.get('PresharedKey'), 'priv': None, 'enabled': True, 'monitor': mt, 'created': time.time()}
    return peers


def wg_state():
    w = state.get('wg')
    if w is None:
        try:
            host = run(['hostname', '-I'], 5).stdout.split()[0]
        except Exception:
            host = ''
        w = {'endpoint': WG_ENDPOINT_DEFAULT or host, 'peers': wg_import()}
        with lock:
            state['wg'] = w
            save_state()
    return w


def wg_write():
    txt = open(WG_CONF, encoding='utf-8').read()
    head = txt.split('[Peer]')[0].rstrip() + '\n'
    blocks = []
    for pub, p in wg_state()['peers'].items():
        if not p['enabled'] or p.get('wg_off'):
            continue
        b = f'\n[Peer]\n# {p["name"]}\nPublicKey = {pub}\n'
        if p.get('psk'):
            b += f'PresharedKey = {p["psk"]}\n'
        b += f'AllowedIPs = {p["ip"]}/32\n'
        blocks.append(b)
    shutil.copy2(WG_CONF, WG_CONF + '.bak-bot')
    tmp = WG_CONF + '.tmp'
    with open(tmp, 'w', encoding='utf-8') as f:
        f.write(head + ''.join(blocks))
    os.chmod(tmp, 0o600)
    os.replace(tmp, WG_CONF)
    r = run(['bash', '-c', f'wg syncconf {WG_IF} <(wg-quick strip {WG_IF})'], 20)
    if r.returncode != 0:
        raise RuntimeError('wg syncconf: ' + r.stderr[-300:])


DNS_HOST = 53          # WG_NET.53 — DNS для клиентов: такого узла нет, запросы перехватывает mihomo


def wg_dns():
    return f'{WG_NET}.{DNS_HOST}'


def wg_free_ip():
    used = {p['ip'] for p in wg_state()['peers'].values()}
    for n in range(2, 255):
        if n != DNS_HOST and f'{WG_NET}.{n}' not in used:
            return f'{WG_NET}.{n}'
    raise RuntimeError('закончились свободные адреса')


def wg_new_peer(name, kind):
    priv = run(['wg', 'genkey'], 5).stdout.strip()
    pub = run(['wg', 'pubkey'], 5, inp=priv + '\n').stdout.strip()
    psk = run(['wg', 'genpsk'], 5).stdout.strip()
    if not (priv and pub and psk):
        raise RuntimeError('не удалось сгенерировать ключи WireGuard')
    with lock:
        w = wg_state()
        w['peers'][pub] = {'name': name, 'kind': kind, 'ip': wg_free_ip(), 'psk': psk, 'priv': priv,
                           'enabled': True, 'monitor': kind == 'mikrotik', 'created': time.time()}
        save_state()
    wg_write()
    return pub


IP_RE = re.compile(r'^\d{1,3}(\.\d{1,3}){3}$')


def split_hostport(text):
    m = re.match(r'^(.*?)(?::(\d{1,5}))?$', text.strip())
    return m.group(1), m.group(2)


def wg_eps():
    """Адреса для подключения клиентов: домен (основной) и IP (запасной), плюс внешний порт."""
    w = wg_state()
    host, port = split_hostport(w.get('endpoint') or lan_ip() or '127.0.0.1')
    e = w.get('ep')
    if not isinstance(e, dict):
        e = w['ep'] = {'domain': '', 'ip': '', 'port': port or ''}
    if host and host not in (e.get('domain'), e.get('ip')):   # адрес поменял установщик или старая версия
        e['ip' if IP_RE.match(host) else 'domain'] = host
        if port:
            e['port'] = port
    return e


def wg_port():
    e = wg_eps()
    if e.get('port'):
        return str(e['port'])
    try:
        return str(wg_live()['port'])
    except Exception:
        return '51820'


def wg_endpoint(via=None):
    """via: 'd' — по домену, 'i' — по IP, None — основной (домен, если задан)."""
    e = wg_eps()
    if via == 'i' and e.get('ip'):
        host = e['ip']
    elif via == 'd' and e.get('domain'):
        host = e['domain']
    else:
        host = e.get('domain') or e.get('ip') or lan_ip() or '127.0.0.1'
    return f'{host}:{wg_port()}'


def wg_set_ep(which, host, port=None):
    with lock:
        w = wg_state()
        e = wg_eps()
        e['domain' if which == 'd' else 'ip'] = host
        if port:
            e['port'] = port
        prim = e.get('domain') or e.get('ip') or lan_ip() or '127.0.0.1'
        w['endpoint'] = f'{prim}:{e["port"]}' if e.get('port') else prim
        save_state()


def both_eps():
    e = wg_eps()
    return bool(e.get('domain') and e.get('ip'))


def public_ip():
    for url in ('https://ipv4-internet.yandex.net/api/v0/ip', 'https://api.ipify.org'):
        try:
            with direct_opener.open(urllib.request.Request(url, headers={'User-Agent': 'curl/8.5'}), timeout=8) as r:
                ip = r.read().decode().strip().strip('"')
            if IP_RE.match(ip):
                return ip
        except Exception:
            pass
    return ''


def check_domain(domain):
    """Куда указывает домен и совпадает ли это с внешним IP шлюза. → (ок?, текст)"""
    try:
        ips = sorted({a[4][0] for a in socket.getaddrinfo(domain, None, socket.AF_INET)})
    except Exception as ex:
        return False, f'🔴 Домен <code>{h(domain)}</code> не находится в DNS ({h(str(ex))[:80]}).'
    pub = public_ip()
    e = wg_eps()
    mine = {x for x in (pub, e.get('ip')) if x}
    got = ', '.join(ips)
    if mine & set(ips):
        return True, f'✅ <code>{h(domain)}</code> → <code>{got}</code>, это адрес шлюза.'
    if not pub:
        return False, f'⚠️ <code>{h(domain)}</code> → <code>{got}</code>. Внешний IP шлюза узнать не удалось, сверьте сами.'
    return False, (f'⚠️ <code>{h(domain)}</code> → <code>{got}</code>, а внешний IP шлюза <code>{pub}</code>. '
                   'Если DNS меняли недавно, подождите до часа. Иначе проверьте запись у регистратора.')


def wg_server_pub():
    return run(['wg', 'show', WG_IF, 'public-key'], 5).stdout.strip()


def ep_mark(p, proto, host):
    """Запомнить, с каким адресом выдан конфиг: после переезда видно, у кого в конфиге старый IP."""
    if (p.get('ep_host') or {}).get(proto) != host:
        with lock:
            p.setdefault('ep_host', {})[proto] = host
            save_state()


def ep_stale():
    """(со старым адресом, с IP при заданном домене, неизвестно) — списки ключей клиентов."""
    e = wg_eps()
    cur = {x for x in (e.get('domain'), e.get('ip')) if x}
    old, by_ip, unknown = [], [], []
    for pub, p in wg_state()['peers'].items():
        if not p['enabled'] or (p['kind'] == 'mikrotik' and (p.get('mt') or {}).get('local')):
            continue
        hosts = [(p.get('ep_host') or {}).get(k) for k in peer_protos(p)]
        if not any(hosts):
            unknown.append(pub)
        elif any(x and x not in cur for x in hosts):
            old.append(pub)
        elif e.get('domain') and any(x and IP_RE.match(x) for x in hosts):
            by_ip.append(pub)
    return old, by_ip, unknown


def wg_client_conf(pub, via=None):
    p = wg_state()['peers'][pub]
    host, port = wg_endpoint(via).rsplit(':', 1)
    ep_mark(p, 'wg', host)
    if p['kind'] == 'mikrotik':
        return mt_conf(p, via)
    return '\n'.join([
        # DNS — адрес внутри туннеля, а не 1.1.1.1: к 1.1.1.1 Android и Chrome сами переходят на зашифрованный
        # DNS мимо шлюза и получают IPv6-адреса; ::/0 у телефонов не даёт IPv6 уйти мимо VPN
        '[Interface]', f'PrivateKey = {p["priv"]}', f'Address = {p["ip"]}/32', f'DNS = {wg_dns()}',
        f'MTU = {1280 if p["kind"] in ("phone", "device") else 1380}', '',
        '[Peer]', f'PublicKey = {wg_server_pub()}', f'PresharedKey = {p["psk"]}', f'Endpoint = {host}:{port}',
        'AllowedIPs = ' + ('0.0.0.0/0, ::/0' if p['kind'] in ('phone', 'device') else '0.0.0.0/0'),
        'PersistentKeepalive = 25', ''])


def wg_qr(conf):
    try:
        r = subprocess.run(['qrencode', '-t', 'PNG', '-s', '8', '-m', '2', '-o', '-'],
                           input=conf.encode(), capture_output=True, timeout=10)
        return r.stdout if r.returncode == 0 and r.stdout else None
    except Exception:
        return None


def peer_file_name(p):
    tr = dict(zip('абвгдеёжзийклмнопрстуфхцчшщъыьэюя',
                  ['a', 'b', 'v', 'g', 'd', 'e', 'e', 'zh', 'z', 'i', 'y', 'k', 'l', 'm', 'n', 'o', 'p', 'r', 's',
                   't', 'u', 'f', 'h', 'ts', 'ch', 'sh', 'sch', '', 'y', '', 'e', 'yu', 'ya']))
    lat = ''.join(tr.get(c.lower(), c) for c in p['name'])
    return (re.sub(r'[^A-Za-z0-9_-]+', '_', lat).strip('_') or 'peer')[:15]


def wg_mail(pub, to, via=None):
    """Письмо клиенту: файл .conf (или .rsc для MikroTik), QR-код и инструкция."""
    p = wg_state()['peers'][pub]
    conf = wg_client_conf(pub, via)
    safe = peer_file_name(p)
    name = p['name']
    extra = []
    if p.get('expires'):
        extra.append(f'Доступ действует до {fmt_date(p["expires"])}.')
    if p.get('limit'):
        extra.append(f'Лимит трафика: {fmt_bytes(p["limit"])} в месяц.')
    warn = 'В файле и QR-коде — личный ключ доступа. Не пересылайте это письмо другим людям.'
    subject = f'{GW_NAME}: доступ к VPN для «{name}»'
    att, inline = [], []
    if p['kind'] == 'mikrotik':
        att.append((f'{safe}.rsc', conf.encode(), 'application', 'octet-stream'))
        text = '\n'.join([f'Здравствуйте!', '', f'Это настройки подключения MikroTik «{name}» к VPN «{GW_NAME}».', '',
                          f'Откройте вложенный файл {safe}.rsc, скопируйте его содержимое и вставьте в терминал '
                          'MikroTik (Winbox → New Terminal). Проверка после этого: /ping ' + f'{WG_NET}.1', '',
                          *extra, '', warn])
        html_body = None
    else:
        png = wg_qr(conf)
        att.append((f'{safe}.conf', conf.encode(), 'application', 'octet-stream'))
        if png:
            att.append((f'{safe}-qr.png', png, 'image', 'png'))
            inline.append(('qr', png, 'image', 'png'))
        text = '\n'.join([
            'Здравствуйте!', '', f'Это доступ к VPN «{GW_NAME}» для «{name}».', '',
            'Телефон или планшет:',
            '  1. Установите приложение WireGuard:',
            f'     iPhone/iPad: {WG_IOS}',
            f'     Android: {WG_ANDROID}',
            f'     {AMNEZIA_NOTE}',
            '  2. Нажмите «+» → «Сканировать QR-код» и наведите камеру на QR-код из этого письма '
            '(откройте письмо на другом экране).',
            '     Или откройте вложенный файл .conf прямо на телефоне и выберите WireGuard.',
            '  3. Включите туннель.', '',
            'Компьютер (Windows, macOS):',
            '  1. Установите WireGuard: https://www.wireguard.com/install/',
            f'  2. «Импорт туннелей из файла» → выберите вложенный файл {safe}.conf → «Подключить».', '',
            *extra, *([''] if extra else []), warn])
        e = html.escape
        html_body = (
            '<div style="font-family:Arial,sans-serif;font-size:15px;line-height:1.5;color:#222">'
            f'<p>Здравствуйте!</p><p>Это доступ к VPN <b>{e(GW_NAME)}</b> для <b>«{e(name)}»</b>.</p>'
            '<h3 style="margin:18px 0 6px">📱 Телефон или планшет</h3><ol style="margin-top:0">'
            f'<li>Установите приложение <b>WireGuard</b>: <a href="{WG_IOS}">App Store</a> (iPhone, iPad) или '
            f'<a href="{WG_ANDROID}">Google Play</a> (Android).<br>'
            f'<span style="color:#555">{html.escape(AMNEZIA_NOTE)}</span></li>'
            '<li>Нажмите <b>«+»</b> → <b>«Сканировать QR-код»</b> и наведите камеру на код ниже '
            '(откройте письмо на другом экране).<br>Или откройте вложенный файл <b>.conf</b> прямо на телефоне.</li>'
            '<li>Включите туннель.</li></ol>'
            + ('<p><img src="cid:qr" alt="QR-код WireGuard" width="300" height="300" '
               'style="border:1px solid #ddd;border-radius:8px"></p>' if png else '')
            + '<h3 style="margin:18px 0 6px">💻 Компьютер</h3><ol style="margin-top:0">'
            '<li>Установите WireGuard: <a href="https://www.wireguard.com/install/">wireguard.com/install</a></li>'
            f'<li><b>«Импорт туннелей из файла»</b> → выберите вложенный файл <b>{e(safe)}.conf</b> → '
            '<b>«Подключить»</b>.</li></ol>'
            + ''.join(f'<p>{e(x)}</p>' for x in extra)
            + f'<p style="color:#a33">⚠️ {e(warn)}</p></div>')
    send_mail(subject, text, to=[to], html_body=html_body, attachments=att, inline=inline)


def wg_send_conf(chat, pub, only=None, via=None):
    p = wg_state()['peers'][pub]
    conf = wg_client_conf(pub, via)
    safe = peer_file_name(p)
    if p['kind'] == 'mikrotik':
        tg_file('sendDocument', chat, 'document', f'{safe}.rsc', conf.encode(),
                f'📡 Команды для MikroTik «{h(p["name"])}». Откройте файл и вставьте его содержимое '
                f'в терминал MikroTik.\n\n⚠️ Внутри приватный ключ, не пересылайте файл посторонним.')
        return
    phone = p['kind'] in ('phone', 'device')
    want_qr = only == 'qr' or (only is None and phone)
    want_file = only == 'file' or (only is None)
    if want_qr:
        png = wg_qr(conf)
        if png:
            tg_file('sendPhoto', chat, 'photo', 'qr.png', png,
                    f'🔳 <b>{h(p["name"])}</b>: QR-код для приложения WireGuard\n\n'
                    f'1. Установите WireGuard: <a href="{WG_IOS}">App Store</a> · <a href="{WG_ANDROID}">Google Play</a>\n'
                    '2. «+» → «Сканировать QR-код»\n3. Включите туннель\n\n'
                    f'💡 {AMNEZIA_NOTE}\n\n'
                    '⚠️ QR — это ключ доступа, не показывайте его посторонним.')
        else:
            raw_send(chat, 'ℹ️ QR-код не создан: на сервере нет программы qrencode '
                           '(<code>sudo apt install -y qrencode</code>).', ttl_kind='files')
    if want_file:
        how = (f'Импорт: WireGuard (<a href="{WG_IOS}">App Store</a> · <a href="{WG_ANDROID}">Google Play</a>) → '
               '«+» → «Импорт из файла». Подойдёт и AmneziaWG.' if phone else
               'Windows/macOS: установите WireGuard с <a href="https://www.wireguard.com/install/">wireguard.com</a> → «Импорт туннелей из файла» → «Подключить».\n'
               'Linux: <code>sudo cp файл.conf /etc/wireguard/ &amp;&amp; sudo wg-quick up имя</code>.')
        tg_file('sendDocument', chat, 'document', f'{safe}.conf', conf.encode(),
                f'{KIND_ICON.get(p["kind"], "📱")} Конфиг «{h(p["name"])}»\n\n{how}\n\n'
                f'⚠️ Внутри приватный ключ, не пересылайте посторонним.')


# ---------------- протоколы клиента: WireGuard (как было), AmneziaWG 2.0 и VLESS Reality ----------------
# Каждый клиент — это пир WireGuard (ключ — его имя в состоянии). К нему можно добавить AmneziaWG
# (отдельный интерфейс awg0 со своей подсетью) и/или VLESS (вход в mihomo). Срок, лимит, выключение и
# удаление действуют на все протоколы клиента сразу. Пока AmneziaWG/VLESS на шлюзе не включены, всё как раньше.
AWG_IF = 'awg0'
AWG_DIR = '/etc/amnezia/amneziawg'
AWG_CONF = f'{AWG_DIR}/{AWG_IF}.conf'
AWG_UNIT = f'awg-quick@{AWG_IF}'
AWG_APPS = 'AmneziaWG (версии 2.0 и новее)'
AWG_ANDROID = 'https://play.google.com/store/apps/details?id=org.amnezia.awg'
AWG_IOS = 'https://apps.apple.com/app/amneziawg/id6478942365'          # iPhone, iPad и Mac
AWG_WIN = 'https://github.com/amnezia-vpn/amneziawg-windows-client/releases/latest'
# Happ — одно приложение для VLESS на всех устройствах (ссылки с официальной страницы happ.su)
HAPP_IOS_RU = 'https://apps.apple.com/ru/app/happ-lite/id6799917773'
HAPP_IOS = 'https://apps.apple.com/app/happ-proxy-utility/id6504287215'
HAPP_ANDROID = 'https://play.google.com/store/apps/details?id=com.happproxy'
HAPP_APK = 'https://github.com/Happ-proxy/happ-android/releases/latest/download/Happ.apk'
HAPP_WIN = 'https://github.com/Happ-proxy/happ-desktop/releases/latest/download/setup-Happ.x64.exe'
HAPP_MAC_RU = 'https://apps.apple.com/ru/app/happ-proxy-utility/id6783623643'
HAPP_DMG = 'https://github.com/Happ-proxy/happ-desktop/releases/latest/download/Happ.macOS.universal.dmg'
VLESS_NAME = 'vpngw-vless'
# запасной список маскировки (TLS 1.3 + HTTP/2, Reality с ними работает; www.microsoft.com — нет). Лучше всего —
# сайт-сосед по сети шлюза (🔎 поиск): тогда имя сайта и адрес сервера правдоподобно совпадают
VLESS_DESTS = ['www.samsung.com:443', 'dl.google.com:443', 'www.nvidia.com:443', 'www.amd.com:443',
               'www.apple.com:443', 'ya.ru:443']
# поиск соседей: те же пробы, что в server/install-vless.sh (openssl + curl с самого шлюза, напрямую)
VLESS_SCAN_SH = r'''
probe_ip() {
    local ip=$1 out dom r v code t same=0 dest
    out=$(timeout 4 openssl s_client -connect "$ip:443" -tls1_3 -alpn h2 -groups X25519 </dev/null 2>/dev/null) || return 0
    grep -q 'ALPN protocol: h2' <<<"$out" || return 0
    dom=$(openssl x509 -noout -subject -ext subjectAltName 2>/dev/null <<<"$out" \
        | grep -oE '(CN ?= ?|DNS:)[A-Za-z0-9.-]+\.[A-Za-z]{2,}' | sed -E 's/^(CN ?= ?|DNS:)//' | grep -v '^\*' | head -1)
    [ -n "$dom" ] || return 0
    r=$(curl -s -o /dev/null --max-time 6 --tlsv1.3 --http2 --resolve "$dom:443:$ip" \
        -w '%{http_version} %{http_code} %{time_appconnect}' "https://$dom/") || return 0
    read -r v code t <<<"$r"
    [ "$v" = 2 ] && [ "$code" != 000 ] || return 0
    if getent ahostsv4 "$dom" 2>/dev/null | awk '{print $1}' | grep -q "^$NET\."; then same=1; dest=$dom; else dest=$ip; fi
    echo "$dom $dest $(awk -v t="$t" 'BEGIN{printf "%d", t*1000}') $same n"
}
export -f probe_ip
export NET="${IP%.*}"
seq 1 254 | grep -vx "${IP##*.}" | sed "s/^/$NET./" | xargs -P 48 -I{} bash -c 'probe_ip {}' 2>/dev/null
'''
VLESS_APPS = 'Happ (iPhone, Android, Windows, Mac); подойдут и v2RayTun, v2rayNG, Hiddify, Streisand'
PROTO_ICON = {'wg': '🔐', 'awg': '🛡', 'vless': '🕶'}
PROTO_RU = {'wg': 'WireGuard', 'awg': 'AmneziaWG', 'vless': 'VLESS'}
proto_rt = {'vl_conns': {}, 'vl_seen': {}, 'vl_active': {}, 'awg_err': '', 'job': None}


# --- X25519 для ключей REALITY (без внешних библиотек, RFC 7748) ---
def _x25519(k, u):
    p = 2 ** 255 - 19
    k = bytearray(k)
    k[0] &= 248
    k[31] &= 127
    k[31] |= 64
    k = int.from_bytes(k, 'little')
    x1, x2, z2, x3, z3, swap = u, 1, 0, u, 1, 0
    for t in reversed(range(255)):
        kt = (k >> t) & 1
        swap ^= kt
        if swap:
            x2, x3, z2, z3 = x3, x2, z3, z2
        swap = kt
        a, b = (x2 + z2) % p, (x2 - z2) % p
        aa, bb = a * a % p, b * b % p
        e = (aa - bb) % p
        c, d = (x3 + z3) % p, (x3 - z3) % p
        da, cb = d * a % p, c * b % p
        x3, z3 = pow(da + cb, 2, p), x1 * pow(da - cb, 2, p) % p
        x2, z2 = aa * bb % p, e * (aa + 121665 * e) % p
    if swap:
        x2, z2 = x3, z3
    return (x2 * pow(z2, p - 2, p) % p).to_bytes(32, 'little')


def b64u(b):
    return base64.urlsafe_b64encode(b).decode().rstrip('=')


def reality_keypair():
    priv = os.urandom(32)
    return b64u(priv), b64u(_x25519(priv, 9))


def reality_pub(priv):
    raw = base64.urlsafe_b64decode(priv + '=' * (-len(priv) % 4))
    return b64u(_x25519(raw, 9))


# --- общее ---
def port_busy(port, proto='tcp'):
    """Кто слушает порт: '' — свободен; 'mihomo' — наш вход; иначе имя программы."""
    r = run(['ss', '-Hlnp' + ('t' if proto == 'tcp' else 'u'), f'sport = :{port}'], 5)
    out = r.stdout.strip()
    if not out:
        return ''
    m = re.search(r'users:\(\("([^"]+)"', out)
    return m.group(1) if m else 'другая программа'


def ufw_active():
    return shutil.which('ufw') is not None and 'Status: active' in run(['ufw', 'status'], 10).stdout


def ufw_allow(*rules):
    if not ufw_active():
        return
    for r in rules:
        run(['ufw'] + r.split(), 15)


def router_table():
    """Таблица 200 — ответы клиентам через роутер с пробросом порта (если установщик её настроил)."""
    return bool(run(['ip', 'route', 'show', 'table', '200'], 5).stdout.strip())


def peer_protos(p):
    out = [] if p.get('wg_off') else ['wg']
    if p.get('awg'):
        out.append('awg')
    if p.get('vless'):
        out.append('vless')
    return out


# --- AmneziaWG ---
def awg_cfg():
    return state.get('awg') or {}


def awg_on():
    return bool(awg_cfg().get('on'))


def awg_installed():
    return shutil.which('awg') is not None and run(['modinfo', 'amneziawg'], 5).returncode == 0


def awg_net():
    a = awg_cfg()
    if a.get('net'):
        return a['net']
    x = WG_NET.split('.')
    return '.'.join(x[:2] + [str((int(x[2]) + 1) % 256)])


def awg_params():
    rnd = random.SystemRandom()
    jmin = rnd.randint(40, 89)
    s1 = rnd.randint(15, 150)
    s2 = rnd.choice([x for x in range(15, 151) if x != s1 + 56])
    hs, base = [], 100_000_000
    for i in range(4):                       # четыре непересекающихся диапазона, верх ≤ 2^31-1 (клиент Windows)
        lo = base + i * 500_000_000 + rnd.randint(0, 200_000_000)
        hs.append(f'{lo}-{lo + rnd.randint(1_000_000, 50_000_000)}')
    return {'Jc': rnd.randint(3, 6), 'Jmin': jmin, 'Jmax': jmin + rnd.randint(50, 250), 'S1': s1, 'S2': s2,
            'S3': rnd.randint(8, 55), 'S4': rnd.randint(4, 27), 'H1': hs[0], 'H2': hs[1], 'H3': hs[2],
            'H4': hs[3], 'I1': f'<r {rnd.randint(64, 160)}>'}


AWG_KEYS = ('Jc', 'Jmin', 'Jmax', 'S1', 'S2', 'S3', 'S4', 'H1', 'H2', 'H3', 'H4', 'I1')


def awg_ip(p):
    return f'{awg_net()}.{p["ip"].rsplit(".", 1)[1]}'


def awg_server_conf():
    a = awg_cfg()
    port, net = a['port'], awg_net()
    up = [f'ip rule add iif {AWG_IF} lookup 100 priority 103', f'ip rule add iif {AWG_IF} prohibit priority 104']
    down = [f'ip rule del iif {AWG_IF} lookup 100 priority 103', f'ip rule del iif {AWG_IF} prohibit priority 104']
    if a.get('rt200'):
        up.append(f'ip rule add ipproto udp sport {port} lookup 200 priority 91')
        down.append(f'ip rule del ipproto udp sport {port} lookup 200 priority 91')
    lines = ['# Настраивает бот VPN-шлюза: правки вручную будут перезаписаны', '[Interface]',
             f'Address = {net}.1/24', f'ListenPort = {port}', f'PrivateKey = {a["priv"]}', 'MTU = 1380']
    lines += [f'{k} = {a["params"][k]}' for k in AWG_KEYS if k in a['params']]
    lines += ['PostUp = ' + '; '.join(up), 'PostDown = ' + '; '.join(down)]
    for pub, p in wg_state()['peers'].items():
        x = p.get('awg')
        if x and p['enabled']:
            lines += ['', '[Peer]', f'# {p["name"]}', f'PublicKey = {x["pub"]}', f'PresharedKey = {x["psk"]}',
                      f'AllowedIPs = {awg_ip(p)}/32']
    return '\n'.join(lines) + '\n'


def awg_write(restart=False):
    if not awg_on():
        return
    os.makedirs(AWG_DIR, exist_ok=True)
    tmp = AWG_CONF + '.tmp'
    with open(tmp, 'w', encoding='utf-8') as f:
        f.write(awg_server_conf())
    os.chmod(tmp, 0o600)
    os.replace(tmp, AWG_CONF)
    if restart or run(['ip', 'link', 'show', AWG_IF], 5).returncode != 0:
        r = run(['systemctl', 'restart', AWG_UNIT], 60)
        if r.returncode != 0:
            raise RuntimeError('AmneziaWG не запустился: ' + (r.stderr or r.stdout)[-300:])
        return
    r = run(['bash', '-c', f'awg syncconf {AWG_IF} <(awg-quick strip {AWG_IF})'], 20)
    if r.returncode != 0:
        raise RuntimeError('awg syncconf: ' + r.stderr[-300:])


def awg_live():
    r = run(['awg', 'show', AWG_IF, 'dump'], 5)
    lines = r.stdout.strip().split('\n')
    if r.returncode != 0 or not lines or not lines[0]:
        return {}
    out = {}
    for ln in lines[1:]:
        f = ln.split('\t')
        if len(f) >= 7:
            ts = int(f[4]) if f[4].isdigit() else 0
            out[f[0]] = {'endpoint': '' if f[2] == '(none)' else f[2], 'age': time.time() - ts if ts else None,
                         'rx': int(f[5]), 'tx': int(f[6])}
    return out


def awg_by_wg():
    """{ключ WireGuard клиента: живые данные AmneziaWG}"""
    lv = awg_live() if awg_on() else {}
    return {pub: lv[p['awg']['pub']] for pub, p in wg_state()['peers'].items()
            if p.get('awg') and p['awg']['pub'] in lv}


def gen_wg_keys():
    priv = run(['wg', 'genkey'], 5).stdout.strip()
    pub = run(['wg', 'pubkey'], 5, inp=priv + '\n').stdout.strip()
    psk = run(['wg', 'genpsk'], 5).stdout.strip()
    if not (priv and pub and psk):
        raise RuntimeError('не удалось сгенерировать ключи')
    return priv, pub, psk


def awg_add(pub):
    if not awg_on():
        raise RuntimeError('AmneziaWG на шлюзе не включён (🧩 Протоколы)')
    priv, apub, psk = gen_wg_keys()
    with lock:
        wg_state()['peers'][pub]['awg'] = {'priv': priv, 'pub': apub, 'psk': psk, 'created': time.time()}
        save_state()
    awg_write()


def awg_port_ext():
    a = awg_cfg()
    return str(a.get('ext_port') or a.get('port'))


def awg_client_conf(pub, via=None):
    p = wg_state()['peers'][pub]
    x, a = p['awg'], awg_cfg()
    host = wg_endpoint(via).rsplit(':', 1)[0]
    ep_mark(p, 'awg', host)
    pc = p['kind'] == 'pc'
    lines = ['[Interface]', f'PrivateKey = {x["priv"]}', f'Address = {awg_ip(p)}/32', f'DNS = {awg_net()}.53',
             'MTU = 1280']
    lines += [f'{k} = {a["params"][k]}' for k in AWG_KEYS if k in a['params']]
    lines += ['', '[Peer]', f'PublicKey = {a["pub"]}', f'PresharedKey = {x["psk"]}', f'Endpoint = {host}:{awg_port_ext()}',
              'AllowedIPs = ' + ('0.0.0.0/0' if pc else '0.0.0.0/0, ::/0'), 'PersistentKeepalive = 25', '']
    return '\n'.join(lines)


def awg_setup_job(port, report):
    """Установка AmneziaWG (PPA amnezia) и запуск awg0. report(text) — ход установки. Ошибка не трогает wg0."""
    if not awg_installed():
        osr = open('/etc/os-release').read() if os.path.exists('/etc/os-release') else ''
        if 'ID=ubuntu' not in osr:
            raise RuntimeError('автоматическая установка AmneziaWG — только на Ubuntu')
        report('⏳ Устанавливаю AmneziaWG из PPA amnezia (сборка модуля ядра, 3–10 минут)…')
        # прерванная установка пакетов (выключили питание, оборвалось обновление) блокирует apt: сначала
        # доделываем её (если dpkg занят автообновлением — ждём до 3 минут)
        script = ('export DEBIAN_FRONTEND=noninteractive; '
                  'for i in 1 2 3 4 5 6; do dpkg --configure -a --force-confdef --force-confold && break; sleep 30; done; '
                  'set -e; A="apt-get -o DPkg::Lock::Timeout=600 -o Dpkg::Options::=--force-confdef '
                  '-o Dpkg::Options::=--force-confold -y -qq"; $A -f install; '
                  '$A update; $A install software-properties-common python3-launchpadlib gnupg2 '
                  '"linux-headers-$(uname -r)" || $A install software-properties-common gnupg2 linux-headers-generic; '
                  'add-apt-repository -y ppa:amnezia/ppa; $A update; $A install amneziawg; '
                  # модуль собирается DKMS под текущее ядро; если пакет уже стоял (новый сервер, новое ядро) — досборка
                  'dkms autoinstall -k "$(uname -r)" || true; modprobe amneziawg')
        r = run(['bash', '-c', script], 1800)
        if r.returncode != 0 or not awg_installed():
            tail = list(dict.fromkeys(x.strip() for x in (r.stdout + r.stderr).strip().split('\n') if x.strip()))[-4:]
            raise RuntimeError('не установился: ' + ' / '.join(tail)[-400:])
    report('⏳ Настраиваю интерфейс awg0…')
    a = dict(awg_cfg())
    if not a.get('priv'):
        priv = run(['wg', 'genkey'], 5).stdout.strip()
        a.update(priv=priv, pub=run(['wg', 'pubkey'], 5, inp=priv + '\n').stdout.strip())
    a.setdefault('params', awg_params())
    a.update(on=True, port=int(port), net=a.get('net') or awg_net(), rt200=router_table())
    with lock:
        state['awg'] = a
        save_state()
    try:
        ufw_allow(f'allow {port}/udp', f'route allow in on {AWG_IF}')
        os.makedirs(f'/etc/systemd/system/{AWG_UNIT}.service.d', exist_ok=True)
        with open(f'/etc/systemd/system/{AWG_UNIT}.service.d/after.conf', 'w') as f:
            f.write('[Unit]\nAfter=mihomo.service\nWants=mihomo.service\n')
        run(['systemctl', 'daemon-reload'], 30)
        awg_write(restart=True)
        run(['systemctl', 'enable', AWG_UNIT], 30)
    except Exception:
        with lock:
            state['awg']['on'] = False
            save_state()
        run(['systemctl', 'disable', '--now', AWG_UNIT], 60)
        raise


def awg_disable():
    with lock:
        if state.get('awg'):
            state['awg']['on'] = False
            save_state()
    run(['systemctl', 'disable', '--now', AWG_UNIT], 60)


def awg_status():
    """(значок, текст) для экранов."""
    a = awg_cfg()
    if not a.get('on'):
        return '⚪', 'выключен'
    if run(['ip', 'link', 'show', AWG_IF], 5).returncode != 0:
        if proto_rt.get('job'):
            return '⏳', proto_rt['job']
        if not shutil.which('awg'):
            why = 'не установлен на этом сервере (так бывает после переезда)'
        elif not awg_installed():
            why = 'модуль ядра не собран под текущее ядро'
        else:
            why = 'интерфейс awg0 не поднят'
        left = AWG_HEAL_EVERY - (time.time() - awg_heal_rt['ts'])
        when = (f'следующая попытка починить — через {fmt_dur(left)}' if awg_heal_rt['ts'] and left > 0
                else 'бот чинит сам в течение получаса')
        return '🔴', f'{why} — {when}, или нажмите «🔧 Починить AmneziaWG»'
    return '🟢', f'работает, порт {a["port"]}/udp, подсеть {awg_net()}.0/24'


AWG_HEAL_EVERY = 6 * 3600          # самопочинка AmneziaWG — не чаще раза в 6 часов (установка долгая)
awg_heal_rt = {'ts': 0}


def awg_heal(force=False):
    """AmneziaWG включён, а awg0 не поднят: после переезда пакета нет, после смены ядра нет модуля, или служба
    упала. Ставим/дособираем и поднимаем с прежними ключами и параметрами — клиентам ничего менять не нужно.
    → текст результата или '' (чинить нечего / рано)."""
    a = awg_cfg()
    if not a.get('on') or proto_rt.get('job') or run(['ip', 'link', 'show', AWG_IF], 5).returncode == 0:
        return ''
    if not force and time.time() - awg_heal_rt['ts'] < AWG_HEAL_EVERY:
        return ''
    awg_heal_rt['ts'] = time.time()
    was = 'не установлен' if not shutil.which('awg') else 'нет модуля ядра' if not awg_installed() else 'awg0 не поднят'

    def report(text):
        proto_rt['job'] = plain(text).lstrip('⏳ ')
    proto_rt['job'] = 'Чиню AmneziaWG…'
    try:
        awg_setup_job(a.get('port') or awg_port_default(), report)
        ok = run(['ip', 'link', 'show', AWG_IF], 5).returncode == 0
    except Exception as e:
        log('awg heal: не удалось —', e)
        ok, err = False, str(e)
    finally:
        proto_rt['job'] = None
    n = sum(1 for p in wg_state()['peers'].values() if p.get('awg'))
    if ok:
        add_event(f'AmneziaWG починен сам ({was})')
        msg = (f'🛡 <b>AmneziaWG снова работает</b> ({h(was)} — исправлено). Ключи и параметры прежние'
               + (f': клиентам ({n}) ничего делать не нужно.' if n else '.'))
    else:
        msg = (f'🔴 <b>AmneziaWG не удалось починить</b> ({h(was)}): {h(locals().get("err") or "интерфейс не поднялся")[:300]}\n'
               'WireGuard и VLESS работают. Следующая попытка — через 6 часов, или 🧩 Протоколы → 🔧 Починить.')
    notify('actions', msg, auto=ok and not force)
    return msg


def awg_heal_loop():
    time.sleep(120)                  # после запуска (в том числе после переезда) даём всему подняться
    while True:
        try:
            awg_heal()
        except Exception:
            log('awg_heal:', traceback.format_exc())
        time.sleep(1800)


# --- VLESS Reality (вход mihomo) ---
def vless_cfg():
    return state.get('vless') or {}


def vless_on():
    return bool(vless_cfg().get('on'))


def vless_user(pub):
    return tag(pub)


def vless_listener():
    """Строки входа VLESS для блока listeners конфига mihomo ([] — выключен или нет клиентов)."""
    v = vless_cfg()
    if not v.get('on'):
        return []
    users = [(pub, p) for pub, p in wg_state()['peers'].items() if p.get('vless') and p['enabled']]
    if not users:
        return []
    sni = vless_sni()
    out = [f'  - name: {VLESS_NAME}', '    type: vless', f'    port: {v["port"]}', '    listen: 0.0.0.0', '    users:']
    for pub, p in users:
        out += [f'      - username: {vless_user(pub)}', f'        uuid: {p["vless"]["uuid"]}',
                '        flow: xtls-rprx-vision']
    out += ['    reality-config:', f'      dest: {v["dest"]}', f'      private-key: {v["priv"]}',
            f'      short-id: [{v["sid"]}]', f'      server-names: [{sni}]']
    return out


def vless_sni():
    """Имя сайта маскировки (SNI). Для соседа по сети адрес (dest) может быть IP, имя — отдельно."""
    v = vless_cfg()
    return v.get('sni') or (v.get('dest') or VLESS_DESTS[0]).rsplit(':', 1)[0]


def vless_scan_ip():
    """Внешний адрес, к которому подключаются клиенты: в его сети ищем соседей."""
    cands = [lan_ip()]
    try:
        cands.append(socket.gethostbyname(wg_endpoint().rsplit(':', 1)[0]))
    except Exception:
        pass
    for ip in cands:
        try:
            if ip and ipaddress.ip_address(ip).is_global:
                return ip
        except ValueError:
            pass
    return public_ip()


def vless_scan():
    """Сайты-соседи по сети шлюза для маскировки VLESS: [{'dom', 'dest', 'ms', 'same'}], лучшие первыми."""
    ip = vless_scan_ip()
    if not ip or not IP_RE.match(ip) or not shutil.which('openssl') or not shutil.which('curl'):
        return []
    r = subprocess.run(['bash', '-c', VLESS_SCAN_SH], capture_output=True, text=True, timeout=150,
                       env=dict(os.environ, IP=ip, LC_ALL='C'))
    out, seen = [], set()
    for ln in r.stdout.splitlines():
        f = ln.split()
        if len(f) >= 4 and f[0] not in seen:
            seen.add(f[0])
            out.append({'dom': f[0], 'dest': f[1], 'ms': int(f[2]) if f[2].isdigit() else 0, 'same': f[3] == '1'})
    out.sort(key=lambda c: (not c['same'], c['ms']))       # сначала те, чьё имя и правда в этой сети
    return out[:8]


def dest_near(dest):
    """Сайт, введённый вручную, — сосед по сети шлюза (его адрес в той же /24)?"""
    try:
        me = vless_scan_ip() or ''
        ips = {x[4][0] for x in socket.getaddrinfo(dest.rsplit(':', 1)[0], 443, socket.AF_INET)}
        return bool(me) and any(ip.rsplit('.', 1)[0] == me.rsplit('.', 1)[0] for ip in ips)
    except Exception:
        return False


def vless_port_ext():
    v = vless_cfg()
    return str(v.get('ext_port') or v.get('port'))


def vless_url(uuid_, host, port):
    v = vless_cfg()
    qs = urllib.parse.urlencode({'encryption': 'none', 'flow': 'xtls-rprx-vision', 'security': 'reality',
                                 'sni': vless_sni(), 'fp': 'chrome', 'pbk': v['pub'],
                                 'sid': v['sid'], 'type': 'tcp'})
    return f'vless://{uuid_}@{host}:{port}?{qs}'


def vless_link(pub, via=None):
    p = wg_state()['peers'][pub]
    host = wg_endpoint(via).rsplit(':', 1)[0]
    ep_mark(p, 'vless', host)
    return vless_url(p['vless']['uuid'], host, vless_port_ext()) + '#' + q(f'{GW_NAME} {p["name"]}'[:60])


@with_mihomo_lock
def vless_reload():
    """Пересобрать конфиг mihomo со списком клиентов VLESS: без перезапуска (горячая загрузка), а если
    не вышло — обычным применением с перезапуском."""
    v = vpn()
    txt = open(MIHOMO_CFG, encoding='utf-8').read()
    new = render_config(txt, v)
    if new == txt:
        return
    with open(MIHOMO_TEST_CFG, 'w', encoding='utf-8') as f:
        f.write(new)
    os.chmod(MIHOMO_TEST_CFG, 0o600)
    binary = shutil.which('mihomo') or '/usr/bin/mihomo'
    r = run([binary, '-d', GEO_DIR, '-f', MIHOMO_TEST_CFG, '-t'], 180)
    if r.returncode != 0:
        os.remove(MIHOMO_TEST_CFG)
        raise RuntimeError('mihomo отклонил настройки VLESS: ' + (r.stdout + r.stderr)[-300:])
    shutil.copy2(MIHOMO_CFG, MIHOMO_BAK_CFG)
    os.replace(MIHOMO_TEST_CFG, MIHOMO_CFG)
    try:
        api('/configs?force=true', 'PUT', {'path': MIHOMO_CFG}, timeout=30)
    except Exception as e:
        log('горячая загрузка не удалась, перезапускаю mihomo:', e)
        r = run(['systemctl', 'restart', 'mihomo'], 60)
        if r.returncode != 0:
            raise RuntimeError('mihomo не перезапустился: ' + r.stderr[-300:])


def vless_enable(port, dest=None):
    v = dict(vless_cfg())
    if not v.get('priv'):
        v['priv'], v['pub'] = reality_keypair()
        v['sid'] = os.urandom(8).hex()
    if dest:
        v.update(dest=dest['dest'] + ':443', sni=dest['dom'], near=True) if isinstance(dest, dict) else \
            v.update(dest=dest, sni='', near=False)
    elif not v.get('dest'):
        v.update(dest=VLESS_DESTS[0], sni='', near=False)
    v.update(on=True, port=int(port), err='')
    with lock:
        old = state.get('vless')
        state['vless'] = v
        save_state()
    render_config(open(MIHOMO_CFG, encoding='utf-8').read(), vpn())   # есть ли в конфиге чужой блок listeners
    if render_rt['user_listeners']:
        with lock:
            state['vless'] = dict(old or v, on=False)
            save_state()
        raise RuntimeError('в config.yaml mihomo есть свой блок listeners — бот его не трогает, '
                           'поэтому вход VLESS добавить не может')
    try:
        vless_reload()
    except Exception:
        with lock:
            state['vless'] = dict(v, on=False) if not old else old
            save_state()
        raise
    ufw_allow(f'allow {port}/tcp')


def vless_disable():
    with lock:
        if state.get('vless'):
            state['vless']['on'] = False
            save_state()
    vless_reload()


def vless_add(pub):
    if not vless_on():
        raise RuntimeError('VLESS на шлюзе не включён (🧩 Протоколы)')
    with lock:
        wg_state()['peers'][pub]['vless'] = {'uuid': str(uuid.uuid4()), 'created': time.time()}
        save_state()
    vless_reload()


def vless_status():
    v = vless_cfg()
    if not v.get('on'):
        return '⚪', 'выключен' + (f' (ошибка: {v["err"][:120]})' if v.get('err') else '')
    n = sum(1 for p in wg_state()['peers'].values() if p.get('vless') and p['enabled'])
    if not n:
        return '🟡', f'включён, порт {v["port"]}/tcp — пока нет клиентов (вход откроется с первым)'
    who = port_busy(v['port'])
    if who != 'mihomo':
        return '🔴', f'порт {v["port"]} не слушает mihomo' + (f' (занят: {who})' if who else '')
    return '🟢', f'работает, порт {v["port"]}/tcp, маскировка под {vless_sni()}' + \
        (' (сосед по сети)' if v.get('near') else '')


def vless_tick():
    """Учёт трафика клиентов VLESS по соединениям mihomo (поле inboundUser) и время последней активности."""
    if not vless_on():
        return
    users = {vless_user(pub): pub for pub, p in wg_state()['peers'].items() if p.get('vless')}
    if not users:
        return
    try:
        conns = (api('/connections') or {}).get('connections') or []
    except Exception:
        return
    seen, now, active = {}, time.time(), {}
    last = proto_rt['vl_conns']
    delta = {}
    cmap = {}
    for c in conns:
        md = c.get('metadata') or {}
        pub = users.get(md.get('inboundUser') or '')
        if not pub:
            continue
        if md.get('sourceIP') and md.get('sourcePort'):
            cmap[f'{md["sourceIP"]}:{md["sourcePort"]}'] = pub
        cid = c.get('id')
        up, down = int(c.get('upload') or 0), int(c.get('download') or 0)
        lu, ld = last.get(cid, (0, 0))
        d = delta.setdefault(pub, [0, 0])
        d[0] += max(down - ld, 0)
        d[1] += max(up - lu, 0)
        seen[cid] = (up, down)
        active[pub] = active.get(pub, 0) + 1
        proto_rt['vl_seen'][pub] = now
        if md.get('sourceIP'):
            proto_rt.setdefault('vl_ip', {})[pub] = md['sourceIP']
            with lock:
                wg_state()['peers'][pub].setdefault('eps', {})['vless'] = [md['sourceIP'], now]
    proto_rt['vl_conns'] = seen
    proto_rt['vl_active'] = active
    try:
        ips = {}
        for c in conns:
            md = c.get('metadata') or {}
            pub_ = users.get(md.get('inboundUser') or '')
            moved = (int(c.get('upload') or 0), int(c.get('download') or 0)) != last.get(c.get('id'), (0, 0))
            if pub_ and md.get('sourceIP') and moved:
                ips.setdefault(pub_, set()).add(md['sourceIP'])
        share_vless(ips, now)
    except Exception:
        log('share_vless:', traceback.format_exc())
    dt = now - (proto_rt.get('vl_ts') or now)
    proto_rt['vl_ts'] = now
    proto_rt['vl_rate'] = {pub: (d[0] / dt, d[1] / dt) for pub, d in delta.items()} if dt > 0 else {}
    try:
        vlq_tick(cmap, now)
    except Exception:
        log('vlq_tick:', traceback.format_exc())
    if not delta:
        return
    today = date.today().isoformat()
    with lock:
        peers = wg_state()['peers']
        for pub, d in delta.items():
            if pub in peers and (d[0] or d[1]):
                t = peers[pub].setdefault('stats', {}).setdefault(today, [0, 0])
                t[0] += d[0]
                t[1] += d[1]
                peers[pub]['vl_seen'] = now
        save_state()


# --- качество VLESS: «замершие» соединения и скорость ---
# Типичная поломка через мобильных операторов: соединение открылось, прошло 15–20 КБ, и дальше данные до
# клиента не доходят. Шлюз это видит по TCP: отправленные данные не подтверждаются (unacked > 0), а последнее
# подтверждение было давно (lastack). Такие соединения считаем «замершими» — по клиенту и по оператору.
VLQ_LAG = 10_000                 # мс без подтверждения при неподтверждённых данных — соединение замерло
VLQ_BUCKET = 600                 # статистика по 10 минут
VLQ_ALERT_MIN = 20               # оценённых соединений за час, чтобы судить об операторе
VLQ_ALERT_PCT = 30               # столько % замерших — уведомление
vlq_rt = {'socks': {}, 'ts': 0, 'alert_ts': 0}


def tcp_socks(port):
    """Входящие TCP-соединения на порт: {'ip:порт клиента': {'acked', 'unacked', 'lastack'}}."""
    r = run(['ss', '-Hnti', 'state', 'established', f'( sport = :{port} )'], 5)
    out, peer = {}, None
    for ln in r.stdout.splitlines():
        if not ln[:1].isspace():
            f = ln.split()
            peer = f[3] if len(f) >= 4 else None
            if peer:
                peer = peer.replace('[::ffff:', '').replace(']', '')
            continue
        if not peer:
            continue
        kv = dict(x.split(':', 1) for x in ln.split() if ':' in x and not x.startswith(('rtt', 'wscale')))
        try:
            out[peer] = {'acked': int(kv.get('bytes_acked', 0)), 'unacked': int(kv.get('unacked', 0)),
                         'lastack': int(kv.get('lastack', 0))}
        except ValueError:
            pass
        peer = None
    return out


def vlq_add(scope, key, good, stall, now, keep):
    q = state.setdefault('vlq', {}).setdefault(scope, {})
    b = q.setdefault(key, {})
    k = str(int(now // VLQ_BUCKET * VLQ_BUCKET))
    x = b.setdefault(k, [0, 0])
    x[0] += good
    x[1] += stall
    for old in [t for t in b if now - int(t) > keep]:
        del b[old]


def vlq_stats(scope, key, since=86400, until=None):
    """(хороших, замерших) соединений за период."""
    b = ((state.get('vlq') or {}).get(scope) or {}).get(key) or {}
    now = time.time()
    g = s = 0
    for t, (a, z) in b.items():
        t = int(t)
        if now - t <= since and (until is None or t < until):
            g += a
            s += z
    return g, s


def vlq_line(g, s, short=False):
    n = g + s
    if not n:
        return 'нет данных' if short else 'соединений ещё не было'
    pct = 100 * s / n
    mark = '🟢' if pct < 10 else '🟡' if pct < VLQ_ALERT_PCT else '🔴'
    return f'{mark} замирает {pct:.0f} %' + (f' ({s} из {n})' if not short else f' из {n}')


def vlq_tick(conns_map, now):
    """conns_map: {'ip:порт': ключ клиента} из соединений mihomo. Вызывается из vless_tick раз в 10 с."""
    v = vless_cfg()
    try:
        socks = tcp_socks(v['port'])
    except Exception:
        return
    st = vlq_rt['socks']
    done = []
    for k, x in socks.items():
        s = st.get(k)
        if not s:
            s = st[k] = {'t0': now, 'stall': False, 'acked': 0, 'pub': None}
        s['acked'] = x['acked']
        s['pub'] = s['pub'] or conns_map.get(k)
        if x['unacked'] > 0 and x['lastack'] >= VLQ_LAG:
            s['stall'] = True
    for k in [k for k in st if k not in socks]:
        done.append((k, st.pop(k)))
    for k, s in list(st.items()):                # замершее и долго открытое — считаем сразу, не дожидаясь закрытия
        if s['stall'] and not s.get('counted') and now - s['t0'] > 60:
            s['counted'] = True
            done.append((k, dict(s, counted=False)))
    if not done:
        return
    with lock:
        for k, s in done:
            if s.get('counted'):
                continue
            good, stall = (0, 1) if s['stall'] else ((1, 0) if s['acked'] > 0 else (0, 0))
            if not good and not stall:
                continue
            ip = k.rsplit(':', 1)[0]
            op = ip_operator(ip, fetch=False) or 'неизвестный оператор'
            vlq_add('all', 'all', good, stall, now, 7 * 86400)
            vlq_add('op', op, good, stall, now, 86400)
            if s['pub']:
                vlq_add('peer', s['pub'], good, stall, now, 86400)
    vlq_alert(now)


def vlq_alert(now):
    if now - vlq_rt['alert_ts'] < 600:
        return
    vlq_rt['alert_ts'] = now
    al = state.setdefault('vlq', {}).setdefault('alerts', {})
    for op in list(((state.get('vlq') or {}).get('op') or {}).keys()):
        g, s = vlq_stats('op', op, 3600)
        n = g + s
        pct = 100 * s / n if n else 0
        if n >= VLQ_ALERT_MIN and pct >= VLQ_ALERT_PCT and now - al.get(op, 0) > 6 * 3600:
            al[op] = now
            add_event(f'VLESS через {op}: замирает {pct:.0f} % соединений')
            notify('svc', f'🕶 <b>VLESS плохо работает через {h(op)}</b>\n\nЗа час замерло {pct:.0f} % соединений '
                          f'({s} из {n}): данные перестают доходить до клиентов. Обычно оператору не нравится '
                          'маскировка или подсеть сервера. Попробуйте другой сайт-сосед: 👥 Клиенты → 🧩 Протоколы → '
                          '🎭 Сайт маскировки.')
        elif al.get(op) and n >= 10 and pct < 10:
            al.pop(op)
            notify('svc', f'🟢 <b>VLESS через {h(op)} снова работает нормально</b> (замирает {pct:.0f} %)')
    save_state()


def vlq_mask_note():
    """Качество до и после последней смены маскировки."""
    v = vless_cfg()
    ts = v.get('mask_ts')
    if not ts:
        g, s = vlq_stats('all', 'all', 86400)
        return f'Качество за сутки: {vlq_line(g, s)}' if g + s else ''
    since = time.time() - ts
    g, s = vlq_stats('all', 'all', since)
    g0, s0 = vlq_stats('all', 'all', 7 * 86400, until=ts)
    line = f'С этой маскировкой (с {time.strftime("%d.%m %H:%M", time.localtime(ts))}): {vlq_line(g, s)}'
    if g0 + s0:
        line += f'; до смены: {vlq_line(g0, s0)}'
    return line


def vl_rate_line(pub):
    r = proto_rt.get('vl_rate', {}).get(pub)
    if not r or not (r[0] or r[1]):
        return ''
    return f'Скорость сейчас: ↓ {fmt_mbit(r[0])} ↑ {fmt_mbit(r[1])}'


def vless_loop():
    while True:
        try:
            vless_tick()
        except Exception:
            log('vless_tick:', traceback.format_exc())
        time.sleep(10)


def peer_live(pub, p, wl=None, al=None):
    """Связь клиента по всем протоколам: {'age', 'endpoint', 'proto', 'by': {proto: {...}}}"""
    by = {}
    if wl and wl.get(pub) and not p.get('wg_off'):
        by['wg'] = wl[pub]
    if al and al.get(pub):
        by['awg'] = al[pub]
    if p.get('vless'):
        ts = proto_rt['vl_seen'].get(pub) or p.get('vl_seen')
        if ts:
            by['vless'] = {'age': 0 if proto_rt['vl_active'].get(pub) else time.time() - ts,
                           'endpoint': proto_rt.get('vl_ip', {}).get(pub, ''), 'conns': proto_rt['vl_active'].get(pub, 0)}
    seen = [(x['age'], k) for k, x in by.items() if x.get('age') is not None]
    if not seen:
        return {'age': None, 'endpoint': '', 'proto': None, 'by': by} if by else None
    age, k = min(seen)
    return {'age': age, 'endpoint': by[k].get('endpoint', ''), 'proto': k, 'by': by}


def peers_live():
    """Связь всех клиентов: {ключ: peer_live}. Ошибки WireGuard не роняют экран."""
    try:
        wl = wg_live()['peers']
    except Exception:
        wl = {}
    try:
        al = awg_by_wg()
    except Exception:
        al = {}
    return {pub: peer_live(pub, p, wl, al) for pub, p in wg_state()['peers'].items()}


def mihomo_uptime():
    try:
        pid = run(['systemctl', 'show', '-p', 'MainPID', '--value', 'mihomo'], 5).stdout.strip()
        if pid and pid != '0':
            return int(run(['ps', '-o', 'etimes=', '-p', pid], 5).stdout.strip())
    except Exception:
        pass
    return None


# ---------------- форматирование ----------------
def fmt_bytes(n):
    n = float(n)
    for unit, size in (('ТБ', 1 << 40), ('ГБ', 1 << 30), ('МБ', 1 << 20), ('КБ', 1 << 10)):
        if n >= size:
            return f'{n / size:.2f} {unit}' if size >= 1 << 30 else f'{n / size:.1f} {unit}'
    return f'{int(n)} Б'


def fmt_mbit(bps):
    return f'{bps * 8 / 1e6:.1f} Мбит/с'


def fmt_dur(s):
    s = int(s)
    d, s = divmod(s, 86400)
    hh, s = divmod(s, 3600)
    m, s = divmod(s, 60)
    if d:
        return f'{d} д {hh} ч'
    if hh:
        return f'{hh} ч {m} мин'
    if m:
        return f'{m} мин {s} с'
    return f'{s} с'


# ---------------- учёт трафика ----------------
def _traffic_delta(c=None):
    c = api('/connections') if c is None else c
    down, up = c.get('downloadTotal', 0), c.get('uploadTotal', 0)
    last = state.get('last_raw')
    if last and down >= last[0] and up >= last[1]:
        dd, du = down - last[0], up - last[1]
    elif last:          # mihomo перезапускался, счётчики начались заново
        dd, du = down, up
    else:
        dd, du = 0, 0
    return down, up, dd, du, len(c.get('connections') or [])


def sample_traffic():
    c = api('/connections')           # запрос к mihomo — без замка состояния, чтобы зависший API не держал бота
    with lock:
        down, up, dd, du, _ = _traffic_delta(c)
        t = state['traffic'].setdefault(date.today().isoformat(), [0, 0])
        t[0] += dd
        t[1] += du
        state['last_raw'] = [down, up]
        cutoff = (date.today() - timedelta(days=60)).isoformat()
        for k in [k for k in state['traffic'] if k < cutoff]:
            del state['traffic'][k]
        save_state()


def traffic_view():
    try:
        c = api('/connections')       # экран обновляется раз в 3 с — HTTP-запрос не под замком состояния
    except Exception:
        c = None
    with lock:
        days = {k: list(v) for k, v in state['traffic'].items()}
        dd = du = 0
        conns = None
        if c is not None:
            _, _, dd, du, conns = _traffic_delta(c)
    t = days.setdefault(date.today().isoformat(), [0, 0])
    t[0] += dd
    t[1] += du
    return days, conns


def period(days, n):
    start = (date.today() - timedelta(days=n - 1)).isoformat()
    d = u = 0
    for k, v in days.items():
        if k >= start:
            d += v[0]
            u += v[1]
    return d, u


# ---------------- экраны ----------------
def kb_back(refresh=None):
    row = []
    if refresh:
        row.append(btn('🔄 Обновить', refresh))
    row.append(btn('🏠 Меню', 'menu'))
    return [row]


def scr_menu(uid):
    try:
        mode, cur = mode_and_current()
        alive = server_info(cur).get('alive', True)
        days, _ = traffic_view()
        td = days.get(date.today().isoformat(), [0, 0])
        head = (f'{"🟢" if alive else "🔴"} Сервер: <b>{h(cur)}</b> ({MODE_RU[mode]})\n'
                f'📈 Сегодня: ↓ {fmt_bytes(td[0])}  ↑ {fmt_bytes(td[1])}')
    except Exception:
        head = '🔴 <b>mihomo не отвечает</b>'
    text = f'🛡 <b>{h(GW_NAME)}</b>\n\n{head}\n\nВыберите раздел:'
    kb = [[btn('📊 Статус', 'status'), btn('🌍 Серверы', 'servers')],
          [btn('👥 Клиенты', 'wg'), btn('📈 Трафик', 'traffic')],
          [btn('🖥 Сервер' + (' ⚠️' if srv_problems() else ''), 'srv'), btn('⚡ Скорость', 'speed')],
          [btn('⚙️ Настройки', 'set'), btn('🔧 Управление', 'manage')],
          [btn('📜 Журнал', 'log'), btn('🧹 Очистить чат', 'clean')]]
    last = [btn('🔔 Уведомления', 'notif')]
    if is_owner(uid):
        last.append(btn('👥 Админы', 'admins'))
    kb.append(last)
    row = gw_row(uid)
    if row:
        kb.insert(0, row)
    return text, kb


def gw_load_line():
    """«🖥 Шлюз: процессор 12 %, память 41 %, 54 °C» — по последнему замеру истории нагрузки."""
    x = HIST[-1] if HIST else None
    if not x or time.time() - x['t'] > 120:
        return ''
    parts = []
    if x.get('c') is not None:
        parts.append(f'процессор {x["c"]} %')
    if x.get('m') is not None:
        parts.append(f'память {x["m"]} %')
    if x.get('T') is not None:
        parts.append(f'{x["T"]} °C' + (' ⚠️' if x['T'] >= 85 else ''))
    return '🖥 Шлюз: ' + ', '.join(parts) if parts else ''


def scr_status(uid):
    lines = ['📊 <b>Статус шлюза</b>', '']
    rows, doc = [], mkdoc('Главное', '', 'ok')
    i = inc()
    if i:
        lines += [f'🚨 <b>Сейчас сбой</b> ({fmt_dur(max(int(time.time() - i["ts"]), 1))}): '
                  + h(i.get('cause') or INC_TITLE.get(i['kind'], 'выясняю причину')), '']
    try:
        mode, cur = mode_and_current()
        info = server_info(cur)
        alive = info.get('alive', True)
        ip = exit_ip()
        doc.update(h=f'VPN работает: {cur}, {fmt_delay(info)}' if alive else f'Сервер {cur} не отвечает',
                   s='ok' if alive else 'bad', r='Главное' if alive else 'Срочно',
                   l=f'Шлюз выходит в интернет через {cur} ({MODE_RU[mode].lower()}), внешний адрес {ip}.')
        rows += [['Сервер', cur, 'ok' if alive else 'bad'], ['Пинг', fmt_delay(info), ''], ['Режим', MODE_RU[mode], ''],
                 ['Внешний IP', ip, '']]
        lines += [
            '🟢 VPN работает' if alive else '🔴 Текущий сервер не отвечает',
            f'🌍 Сервер: <b>{h(cur)}</b>',
            f'⚙️ Режим: {MODE_RU[mode]}',
            f'📶 Пинг: {fmt_delay(info)}',
            f'🌐 Внешний IP: <code>{h(ip)}</code>',
        ]
        try:
            down, up = current_speed()
            lines.append(f'⚡ Сейчас: ↓ {fmt_mbit(down)}  ↑ {fmt_mbit(up)}')
            rows.append(['Скорость', f'↓ {fmt_mbit(down)} ↑ {fmt_mbit(up)}', ''])
        except Exception:
            pass
        days, conns = traffic_view()
        td = days.get(date.today().isoformat(), [0, 0])
        lines.append(f'📈 Сегодня: ↓ {fmt_bytes(td[0])}  ↑ {fmt_bytes(td[1])}')
        rows.append(['Сегодня', f'↓ {fmt_bytes(td[0])} ↑ {fmt_bytes(td[1])}', ''])
        if conns is not None:
            lines.append(f'🔗 Активных соединений: {conns}')
            rows.append(['Соединений', str(conns), ''])
        up_s = mihomo_uptime()
        if up_s is not None:
            lines.append(f'⏱ mihomo работает: {fmt_dur(up_s)}')
            rows.append(['mihomo', f'работает {fmt_dur(up_s)}', 'ok'])
    except Exception as e:
        lines.append(f'🔴 <b>mihomo не отвечает</b>\n<code>{h(str(e))[:200]}</code>')
        doc.update(h='mihomo не отвечает', s='bad', r='Срочно', l='VPN на шлюзе не работает: служба mihomo не отвечает.')
    lines.append('')
    try:
        wg_live()
        live = peers_live()
        peers = wg_state()['peers']
        online = 0
        for pub, p in peers.items():
            lv = live.get(pub)
            up = bool(lv and lv['age'] is not None and lv['age'] < WG_STALE)
            online += up
            if p.get('monitor') and p['enabled']:
                lines.append(f'{"📡" if p["kind"] == "mikrotik" else "📱"} {h(p["name"])}: '
                             + (f'🟢 на связи ({fmt_dur(lv["age"])} назад)' if up else '🔴 нет связи'))
        lbl = '👥 Клиенты'
        lines.append(f'{lbl}: на связи {online} из {len([p for p in peers.values() if p["enabled"]])}')
        rows.append(['WireGuard', f'на связи {online} из {len([p for p in peers.values() if p["enabled"]])}', ''])
        for k, (ic, st) in (('awg', awg_status()), ('vless', vless_status())):
            if ic != '⚪':
                lines.append(f'{PROTO_ICON[k]} {PROTO_RU[k]}: {ic} {h(st)}')
                rows.append([PROTO_RU[k], st, 'ok' if ic == '🟢' else 'warn' if ic == '🟡' else 'bad'])
    except Exception:
        lines.append('👥 Клиенты: ⚠️ WireGuard не запущен')
        rows.append(['WireGuard', 'не запущен', 'bad'])
    l2s = lan2_status()
    if l2s:
        lines.append(l2s)
        rows.append(['Второй порт', plain(l2s).split(': ', 1)[-1], 'warn' if '⚠️' in l2s else ''])
    gl = gw_load_line()
    if gl:
        lines.append(gl)
        rows.append(['Шлюз', gl.split(': ', 1)[-1], 'warn' if '⚠️' in gl else ''])
    if i:
        doc.update(r='Срочно', s='bad', h='Сбой: ' + (i.get('cause') or INC_TITLE.get(i['kind'], 'выясняю причину')),
                   l=i.get('why') or doc['l'])
    doc['w'] = rows
    lines += ['', f'<i>Обновлено {time.strftime("%H:%M:%S")}</i>']
    return styled('\n'.join(lines), doc), kb_back('status')


def scr_servers(uid, note=''):
    mode, cur = mode_and_current()
    lst = servers()
    members = auto_members()
    lines = ['🌍 <b>Серверы</b>', '']
    rows = []
    if mode == 'auto':
        lines.append(f'Режим: 🤖 <b>Авто</b>, сейчас {h(cur)}')
    elif mode == 'priority':
        lines.append(f'Режим: 📋 <b>По приоритету</b>, сейчас {h(cur)}')
    else:
        lines.append(f'Режим: ✋ <b>Вручную</b>: {h(cur)}')
        lines.append('<i>Если сервер перестанет отвечать, шлюз сам включит автовыбор.</i>')
    lines.append('')
    kb, row = [], []
    for i, p in enumerate(lst):
        name = p['name']
        if name == cur:
            icon = '✅'
        elif not p.get('history'):
            icon = '⚪'
        elif p.get('alive', True) and delay_of(p):
            icon = '🟢'
        else:
            icon = '🔴'
        extra = '' if name in members else ' · вне авто'
        if svc_is_bad(name):
            extra += f' · ⚠️ {svc_bad[name]["why"]}'
        lines.append(f'{icon} {h(name)} — {fmt_delay(p)}{extra}')
        rows.append([('● ' if name == cur else '') + name, fmt_delay(p) + (' ⚠' if svc_is_bad(name) else ''),
                     'ok' if icon in ('✅', '🟢') else 'bad' if icon == '🔴' else ''])
        label = ('📍 ' if name == cur and mode == 'manual' else '') + name
        row.append(btn(label[:40], f'srv:{i}:{tag(name)}'))
        if len(row) == 2:
            kb.append(row)
            row = []
    if row:
        kb.append(row)
    lines += ['', 'Нажмите на сервер, чтобы выбрать его вручную.']
    if note:
        lines += ['', note]
    prio = (state.get('vpn') or {}).get('mode') == 'priority'
    kb.append([btn(('✅ ' if mode != 'manual' else '') + ('📋 По приоритету' if prio else '🤖 Авто'), 'auto'),
               btn('📶 Замерить пинг', 'ping')])
    kb.append([btn('🏠 Меню', 'menu')])
    good = sum(1 for r in rows if r[2] == 'ok')
    ci = next((p for p in lst if p['name'] == cur), {})
    doc = mkdoc('Курсы серверов', f'Сейчас {cur}: {fmt_delay(ci)}' if ci else f'Сейчас {cur}',
                'ok' if good else 'bad', f'{MODE_RU[mode]}. Отвечают {good} из {len(rows)}. Меньше пинг — лучше.',
                rows, plain(note) if note else '')
    return styled('\n'.join(lines), doc), kb


def scr_traffic(uid):
    days, _ = traffic_view()
    today = date.today()

    def row(label, d, u):
        return f'{label:<8} ↓ {fmt_bytes(d):>10}  ↑ {fmt_bytes(u):>9}'

    t = days.get(today.isoformat(), [0, 0])
    y = days.get((today - timedelta(days=1)).isoformat(), [0, 0])
    lines = ['📈 <b>Трафик через VPN</b>', '', '<pre>' + '\n'.join([
        row('Сегодня', *t), row('Вчера', *y),
        row('7 дней', *period(days, 7)), row('30 дней', *period(days, 30))]) + '</pre>']
    daily = []
    week = [(today - timedelta(days=i), days.get((today - timedelta(days=i)).isoformat())) for i in range(7)]
    top = max([v[0] + v[1] for _, v in week if v] or [1]) or 1
    for d, v in week:
        if v:
            n = round((v[0] + v[1]) / top * 12)
            daily.append(f'{d.strftime("%d.%m")} {"█" * n}{"▏" if n == 0 else ""} {fmt_bytes(v[0] + v[1])}')
    if daily:
        lines += ['<b>По дням</b> (всего)', '<pre>' + '\n'.join(daily) + '</pre>']
    lines.append('<i>↓ получено, ↑ отправлено. Учёт ведётся с момента запуска бота.</i>')
    return '\n'.join(lines), kb_back('traffic')


def scr_manage(uid, note=''):
    lines = ['🔧 <b>Управление</b>', '']
    try:
        for sb in subs():
            lines.append(sub_summary(sb))
    except Exception:
        lines.append('🔴 mihomo не отвечает')
    if note:
        lines += ['', note]
    lines.append(f'🧩 Версия шлюза: {BOT_VERSION}' + (
        f' · доступна <b>{h(state["upd"]["latest"])}</b>' if update_available() else ''))
    kb = [[btn('🔄 Обновить подписки', 'do:update'), btn('📦 Подписки', 'subs')],
          [btn('♻️ Перезапуск mihomo', 'ask:mihomo'), btn('🔌 Перезапуск WireGuard', 'ask:wg')],
          [btn('🩺 Самодиагностика', 'diag')]]
    if is_owner(uid):
        kb.append([btn('🛰 Свои серверы', 'vs')])
        kb.append([btn('🆕 Обновления' + (' •' if update_available() else ''), 'upd'),
                   btn('🐧 Ubuntu' + (' •' if reboot_needed()[0] or (state.get('os') or {}).get('sec') else ''), 'os')])
    kb.append([btn('🏠 Меню', 'menu')])
    return '\n'.join(lines), kb


def scr_notif(uid):
    n = state['admins'][str(uid)]['notify']
    text = ('🔔 <b>Уведомления</b>\n\nЧто присылать вам в Telegram. '
            'Нажмите, чтобы включить или выключить:')
    if quiet_on():
        text += ('\n\n🤫 <b>Тихий режим включён.</b> Если бот починил всё сам (сменил сервер, перезапустил службу, '
                 'VPN лежал меньше 3 минут), сообщения не будет. Приходит только то, где нужны вы или где клиенты '
                 'это заметили.')
    else:
        text += '\n\n🔊 Тихий режим выключен: бот пишет обо всём, в том числе о том, что починил сам.'
    kb = [[btn(('✅ ' if n.get(k, True) else '⬜ ') + label, f'nt:{k}')] for k, label in NOTIFY_KINDS]
    if is_owner(uid):
        kb.insert(0, [btn(('✅' if quiet_on() else '⬜') + ' 🤫 Тихий режим: только важное', 'ntq')])
    kb.append([btn('🤫 Что починил сам', 'ntl')])
    kb.append([btn('🏠 Меню', 'menu')])
    return text, kb


def scr_quiet(uid, note=''):
    lst = (state.get('quiet_log') or [])[::-1]
    day = sum(1 for t, _ in lst if time.time() - t < 86400)
    lines = ['🤫 <b>Что бот починил сам</b>', '', f'За сутки: {day}. Сообщений об этом не было.', '']
    for t, x in lst[:12]:
        one = re.sub(r'\s*\n+\s*', ' · ', x)
        lines.append(f'<code>{time.strftime("%d.%m %H:%M", time.localtime(t))}</code> {h(cut(one, 170))}')
    if not lst:
        lines.append('Пока ничего.')
    return '\n'.join(lines), [[btn('🔄 Обновить', 'ntl'), btn('🔔 Уведомления', 'notif')], [btn('🏠 Меню', 'menu')]]


def scr_admins(uid, note=''):
    lines = ['👥 <b>Администраторы</b>', '']
    kb = []
    for aid, a in state['admins'].items():
        if int(aid) == OWNER:
            lines.append(f'👑 {h(a["name"])} — владелец')
        else:
            lines.append(f'👤 {h(a["name"])} · <code>{aid}</code>')
            if gw_nodes() or LINK_MODE:
                have = [gw_name(x) for x in a.get('gw', ['m']) if x == 'm' or x in gw_nodes()]
                lines.append('      шлюзы: ' + (h(', '.join(have)) if have else 'нет'))
                kb.append([btn(f'🏢 {a["name"]}'[:30] + ': шлюзы', f'adm:gws:{aid}'),
                           btn('🗑', f'adm:del:{aid}')])
            else:
                kb.append([btn(f'🗑 {a["name"]}'[:40], f'adm:del:{aid}')])
    lines += ['', 'Чтобы добавить администратора, попросите его написать боту /start: '
                  'вам придёт запрос с кнопкой «Дать доступ». Или добавьте по Telegram ID.']
    if note:
        lines += ['', note]
    kb.append([btn('➕ Добавить по ID', 'adm:add')])
    kb.append([btn('🏠 Меню', 'menu')])
    return '\n'.join(lines), kb


def scr_log(uid):
    ev = state['events'][-20:][::-1]
    lines = ['📜 <b>Журнал событий</b>', '']
    if not ev:
        lines.append('Пока пусто.')
    for ts, text in ev:
        lines.append(f'<code>{time.strftime("%d.%m %H:%M", time.localtime(ts))}</code> {h(text)}')
    return '\n'.join(lines), kb_back('log')


def fmt_int(s):
    return f'{s // 60} мин' if s % 60 == 0 else f'{s} с'


def scr_settings(uid, note=''):
    lines = ['⚙️ <b>Настройки</b>', '']
    try:
        v = vpn()
        lines.append(f'🔀 Переключение VPN: <b>{MODES[v["mode"]]}</b>')
        lines.append(f'🧭 Маршрутизация: <b>{ROUTING[v.get("routing", "all")][0]}</b>')
        if vpn_dirty(v):
            lines.append('    ⚠️ есть неприменённые изменения')
    except Exception:
        lines.append('🔀 Переключение VPN: 🔴 mihomo не отвечает')
    if is_owner(uid):
        e = email_cfg()
        lines.append('📧 Почта: ' + (('✅ ' + h(', '.join(e['to']))) if e['enabled'] and e['to'] else '⛔ выключена'))
        b = bk_cfg()
        lines.append('💾 Автобэкап: ' + (f'✅ раз в {b["every"]} дн.' if b['auto'] else '⛔ выключен')
                     + ('' if not b['auto'] or b.get('last_ok', True) else ' · ⚠️ последний с ошибкой'))
    if note:
        lines += ['', note]
    kb = [[btn('🔀 Переключение VPN', 'sw')], [btn('🧭 Маршрутизация', 'swr')]]
    if is_owner(uid):
        kb.append([btn('📦 Подписки VPN', 'subs')])
        kb.append([btn('📧 Почтовые уведомления', 'em')])
        kb.append([btn('💾 Резервные копии', 'bk')])
        kb.append([btn('🏢 Шлюзы: несколько серверов в одном боте', 'gw:set')])
        kb.append([btn('🌐 Веб-панель' + (' 🟢' if panel_ready() else ''), 'pnl')])
    kb.append([btn(f'🎨 Вид экранов: {STYLES.get((state["admins"].get(str(uid)) or {}).get("style"), STYLES["plain"])[0]}',
                   'sty')])
    kb.append([btn('🧹 Чистый чат', 'cl')])
    kb.append([btn('🏠 Меню', 'menu')])
    return '\n'.join(lines), kb


def scr_sw(uid, note=''):
    v = vpn()
    lines = ['🔀 <b>Переключение VPN</b>', '', f'Режим: <b>{MODES[v["mode"]]}</b>',
             f'<i>{MODE_HELP[v["mode"]]}</i>', '',
             f'⏱ Проверка серверов: каждые {fmt_int(v["interval"])}']
    if v['mode'] != 'priority':
        lines.append(f'📏 Порог переключения: {v["tolerance"]} мс')
    try:
        lst = servers()
        n_in = len([p for p in lst if p['name'] not in v['excluded']])
        lines.append(f'🌍 В автовыборе: {n_in} из {len(lst)} серверов')
    except Exception:
        pass
    sc = v.get('svc_check', True)
    lines.append(f'🩺 Проверка серверов (устойчивость, Telegram, YouTube): {"✅" if sc else "⛔ выключена"}')
    lines.append(f'✋ Ручной выбор держится: {fmt_ttl(manual_ttl(v))}')
    if v.get('svc_pin') and v['manual']:
        lines += ['', f'📌 Сейчас закреплён {h(v["svc_pin"])}: прежний сервер не пускал в Telegram или YouTube. '
                      'Автовыбор вернётся сам, когда он снова предложит рабочий сервер.']
    elif v['manual']:
        lines += ['', '✋ Сейчас сервер выбран вручную. Если он перестанет отвечать, шлюз сам включит '
                      'автовыбор. Вернуть вручную: «🌍 Серверы → Авто».']
    dirty = vpn_dirty(v)
    if dirty:
        lines += ['', '⚠️ <b>Есть неприменённые изменения.</b> При применении VPN прервётся на 5–10 секунд.']
    if note:
        lines += ['', note]

    def mk(m, label):
        return btn(('✅ ' if v['mode'] == m else '') + label, f'swm:{m}')
    kb = [[mk('fast', '⚡ Быстрый'), mk('stable', '🛡 Стабильный')], [mk('priority', '📋 По приоритету')]]
    row = [btn(f'⏱ Интервал: {fmt_int(v["interval"])}', 'swi')]
    if v['mode'] != 'priority':
        row.append(btn(f'📏 Порог: {v["tolerance"]} мс', 'swt'))
    kb.append(row)
    row = [btn('🌍 Серверы в авто', 'sws')]
    if v['mode'] == 'priority':
        row.append(btn('🔢 Порядок', 'swp'))
    kb.append(row)
    kb.append([btn(('✅ ' if sc else '⛔ ') + '🩺 Проверка серверов', 'swsc'),
               btn(f'✋ Ручной: {fmt_ttl(manual_ttl(v))}', 'swmt')])
    if dirty:
        kb.append([btn('✅ Применить', 'swapply'), btn('↩️ Отменить', 'swreset')])
    kb.append([btn('⬅️ Настройки', 'set'), btn('🏠 Меню', 'menu')])
    return '\n'.join(lines), kb


def scr_sw_route(uid, note=''):
    v = vpn()
    cur = v.get('routing', 'all')
    lines = ['🧭 <b>Маршрутизация</b>', '', 'Какой трафик отправлять через VPN:', '']
    for k, (label, help_) in ROUTING.items():
        lines.append(f'{"✅" if k == cur else "▫️"} <b>{label}</b>\n<i>{help_}</i>\n')
    nd, np_ = len(v.get('rules_direct', [])), len(v.get('rules_proxy', []))
    lines.append(f'✏️ Исключения: напрямую — {nd}, через VPN — {np_}')
    for key, pid in (v.get('svc') or {}).items():
        if key in SERVICES and sub_by_id(pid):
            lines.append(f'🎯 {h(SERVICES[key][0].split(":")[0])} → подписка «{h(sub_by_id(pid)["name"])}»')
    lines.append('Касается всех: и MikroTik, и устройств WireGuard. Базы адресов обновляются раз в сутки.')
    if vpn_dirty(v):
        lines += ['', '⚠️ <b>Есть неприменённые изменения.</b> При применении VPN прервётся на 5–10 секунд '
                      '(в первый раз для умного режима — до пары минут, пока скачиваются базы адресов).']
    if note:
        lines += ['', note]
    kb = [[btn(('✅ ' if k == cur else '') + label, f'swr:{k}')] for k, (label, _) in ROUTING.items()]
    if cur == 'list':
        kb.append([btn(f'📋 Сервисы через VPN ({len(v.get("list_svc", LIST_DEFAULT))})', 'swl')])
    kb.append([btn('✏️ Исключения', 'swe'), btn('🎯 Сервисы через подписку', 'svs')])
    kb.append([btn('🔎 Куда идёт сайт', 'site'), btn('🚀 zapret' + (' ✅' if (state.get('zt') or {}).get('on') else ''),
                                                    'zt')])
    kb.append([btn('🧲 Торренты: ' + TOR_MODES[tor_mode(v)][1], 'tor')])
    if vpn_dirty(v):
        kb.append([btn('✅ Применить', 'swapply:r'), btn('↩️ Отменить', 'swreset:r')])
    kb.append([btn('⬅️ Настройки', 'set'), btn('🏠 Меню', 'menu')])
    return '\n'.join(lines), kb


def scr_sw_exc(uid, note=''):
    v = vpn()
    lines = ['✏️ <b>Исключения маршрутизации</b>', '',
             'Работают в любом режиме и проверяются первыми. Домен действует вместе с поддоменами '
             '(<code>example.com</code> = и <code>www.example.com</code>). Можно указать IP или подсеть.', '']
    kb = []
    for title, key, out in (('🏠 Всегда напрямую', 'rules_direct', 'd'), ('🔒 Всегда через VPN', 'rules_proxy', 'p')):
        items = v.get(key, [])
        lines.append(f'<b>{title}</b>: ' + (', '.join(f'<code>{h(x)}</code>' for x in items) if items else 'пусто'))
        for x in items:
            kb.append([btn(f'🗑 {"🏠" if out == "d" else "🔒"} {x}'[:40], f'swed:{out}:{tag(x)}')])
    if vpn_dirty(v):
        lines += ['', '⚠️ Чтобы изменения заработали, нажмите «Применить».']
    if note:
        lines += ['', note]
    kb.append([btn('➕ Напрямую', 'swea:d'), btn('➕ Через VPN', 'swea:p')])
    if vpn_dirty(v):
        kb.append([btn('✅ Применить', 'swapply:e'), btn('↩️ Отменить', 'swreset:e')])
    kb.append([btn('⬅️ Маршрутизация', 'swr')])
    return '\n'.join(lines), kb


def scr_sw_list(uid, note=''):
    v = vpn()
    sel = v.get('list_svc', LIST_DEFAULT)
    lines = ['📋 <b>Сервисы через VPN</b>', '',
             'В режиме «Только выбранные сервисы» через VPN идёт только отмеченное здесь и ваши исключения '
             '«через VPN». Остальное — напрямую. Сайт, которого нет в списке, добавьте в ✏️ Исключения.', '']
    if v.get('routing') != 'list':
        lines += ['ℹ️ Сейчас выбран другой режим — список начнёт работать, когда включите '
                  '«📋 Только выбранные сервисы».', '']
    if not sel:
        lines += ['⚠️ Ничего не отмечено — весь трафик пойдёт напрямую.', '']
    kb = [[btn((('✅ ' if k in sel else '▫️ ') + title)[:40], f'swl:{k}')] for k, (title, _, _) in LIST_CATALOG.items()]
    if vpn_dirty(v):
        lines += ['⚠️ <b>Есть неприменённые изменения.</b> При применении VPN прервётся на 5–10 секунд.']
        kb.append([btn('✅ Применить', 'swapply:l'), btn('↩️ Отменить', 'swreset:l')])
    if note:
        lines += ['', note]
    kb.append([btn('✔️ Все', 'swl:+all'), btn('▫️ Только основные', 'swl:+def')])
    kb.append([btn('⬅️ Маршрутизация', 'swr')])
    return '\n'.join(lines), kb


def scr_svc(uid, note=''):
    v = vpn()
    svc = v.get('svc') or {}
    lines = ['🎯 <b>Сервисы через подписку</b>', '',
             'Можно отправить отдельные сервисы через серверы конкретной подписки — например, Google и Gemini '
             'через свой сервер, который Google не считает российским. Если все её серверы недоступны, '
             'сервис временно пойдёт через общий автовыбор.', '']
    if len(subs()) < 2:
        lines.append('ℹ️ Сейчас подписка одна. Добавьте вторую: 🔧 Управление → 📦 Подписки → ➕.')
    kb = []
    for key, (title, _) in SERVICES.items():
        sb = sub_by_id(svc.get(key, ''))
        lines.append(f'{"🎯" if sb else "▫️"} {h(title)} — ' + (f'<b>{h(sb["name"])}</b>' if sb else 'как всё остальное'))
        kb.append([btn(f'{"🎯 " if sb else ""}{title}'[:40], f'svc:{key}')])
    if vpn_dirty(v):
        lines += ['', '⚠️ <b>Есть неприменённые изменения.</b> При применении VPN прервётся на 5–10 секунд.']
        kb.append([btn('✅ Применить', 'swapply:s'), btn('↩️ Отменить', 'swreset:s')])
    if note:
        lines += ['', note]
    kb.append([btn('⬅️ Маршрутизация', 'swr')])
    return '\n'.join(lines), kb


def scr_svc_pick(uid, key):
    v = vpn()
    cur = (v.get('svc') or {}).get(key)
    text = f'🎯 <b>{h(SERVICES[key][0])}</b>\n\nЧерез какую подписку отправлять?'
    kb = [[btn(('✅ ' if not cur else '') + '↩️ Как всё остальное', f'svcs:{key}:-')]]
    for sb in subs():
        kb.append([btn(('✅ ' if cur == sb['id'] else '') + f'📦 {sb["name"]}', f'svcs:{key}:{sb["id"]}')])
    kb.append([btn('⬅️ Назад', 'svs')])
    return text, kb


def scr_sw_choice(uid, what):
    v = vpn()
    if what == 'i':
        text = ('⏱ <b>Интервал проверки серверов</b>\n\nКак часто mihomo проверяет все серверы. '
                'Реже — меньше лишних переключений, но дольше реакция на падение сервера '
                '(при активном трафике сбой обычно замечается быстрее).')
        opts, cur, fmt = INTERVALS, v['interval'], fmt_int
    else:
        text = ('📏 <b>Порог переключения</b>\n\nmihomo сменит сервер, только если другой быстрее '
                'текущего на это значение или больше. Маленький порог — частые переключения, '
                'большой — держится за текущий сервер, пока тот работает.')
        opts, cur, fmt = TOLERANCES, v['tolerance'], (lambda x: f'{x} мс')
    kb, row = [], []
    for o in opts:
        row.append(btn(('✅ ' if o == cur else '') + fmt(o), f'sw{what}:{o}'))
        if len(row) == 3:
            kb.append(row)
            row = []
    if row:
        kb.append(row)
    kb.append([btn('⬅️ Назад', 'sw')])
    return text, kb


def scr_sw_srv(uid, note=''):
    v = vpn()
    lst = servers()
    text = ('🌍 <b>Серверы в автовыборе</b>\n\nОтмеченные ✅ участвуют в автоматическом выборе. '
            'Новые серверы из подписки добавляются сами.')
    if note:
        text += '\n\n' + note
    kb, row = [], []
    for p in lst:
        n = p['name']
        row.append(btn(('⬜ ' if n in v['excluded'] else '✅ ') + n, f'swx:{tag(n)}'))
        if len(row) == 2:
            kb.append(row)
            row = []
    if row:
        kb.append(row)
    kb.append([btn('⬅️ Назад', 'sw')])
    return text, kb


def scr_sw_prio(uid):
    v = vpn()
    lst = servers()
    order = prio_order(v, lst)
    ar = v.get('auto_rank', True)
    lines = ['🔢 <b>Порядок приоритета</b>', '',
             'Работа идёт через первый живой сервер сверху. ⬆️ — поднять на одну позицию, ⏫ — в начало.', '']
    lines += [f'{i + 1}. {h(n)} — {srv_quality(n)}' for i, n in enumerate(order)]
    if ar:
        rank = prio_rank(v, lst)
        lines += ['', '🧠 <b>Умный порядок включён</b>: ненадёжные серверы я сам опускаю ниже устойчивых, а из VLESS и '
                      'AnyTLS одного сервера ставлю вперёд тот, что лучше.']
        lines.append('Сейчас порядок ваш.' if rank == order else
                     'Сейчас работаю так: ' + ' → '.join(h(n) for n in rank[:5]))
    else:
        lines += ['', '✋ Умный порядок выключен: строго ваш порядок.']
    kb = [[btn(f'⬆️ {i + 1}. {n}'[:40], f'swu:{tag(n)}'), btn('⏫', f'swtop:{tag(n)}')]
          for i, n in enumerate(order) if i > 0]
    kb.append([btn(('✅' if ar else '⬜') + ' 🧠 Умный порядок', 'swrk')])
    kb.append([btn('⬅️ Назад', 'sw')])
    return '\n'.join(lines), kb


MAIL_PRESETS = {
    'yandex': ('Яндекс', 'smtp.yandex.ru', 465,
               'Пароль приложения: id.yandex.ru → Безопасность → Пароли приложений → Почта.'),
    'mailru': ('Mail.ru', 'smtp.mail.ru', 465,
               'Пароль приложения: Настройки → Безопасность → Пароли для внешних приложений.'),
    'gmail': ('Gmail', 'smtp.gmail.com', 465,
              'Нужна двухэтапная аутентификация, затем пароль приложения: myaccount.google.com/apppasswords. '
              'Из России Gmail иногда работает нестабильно.'),
}


def scr_email(uid, note=''):
    e = email_cfg()
    cfg = e['smtp']
    sender = (f'{h(e.get("from_name") or GW_NAME)} &lt;{h(cfg.get("user", ""))}&gt; · '
              f'{h(cfg.get("host", ""))}:{cfg.get("port", "")}') if cfg.get('host') else 'не настроен'
    lines = ['📧 <b>Почтовые уведомления</b>', '',
             '✅ Включены' if e['enabled'] else '⛔ Выключены',
             f'📤 Отправитель: {sender}',
             '📨 Получатели: ' + (h(', '.join(e['to'])) if e['to'] else 'не заданы')]
    if e['enabled'] and (not cfg.get('host') or not e['to']):
        lines.append('⚠️ Письма не уходят: ' + ('настройте отправителя' if not cfg.get('host') else 'добавьте получателя'))
    if mail_rt['via'] == 'vpn':
        lines.append('↪️ Письма уходят через VPN-сервер: хостер этого сервера закрыл почтовые порты.')
    if e.get('last_error'):
        lines.append(f'⚠️ Последняя ошибка: <code>{h(e["last_error"][:200])}</code>')
    lines += ['', 'Ниже — какие события отправлять на почту.',
              '<i>Если Telegram недоступен больше 10 минут, письмо придёт в любом случае — '
              'с подсказкой, как управлять шлюзом из консоли.</i>']
    if note:
        lines += ['', note]
    kb = [[btn('⛔ Выключить почту' if e['enabled'] else '✅ Включить почту', 'em:on')],
          [btn('🔧 Отправитель', 'em:smtp'), btn('✏️ Имя отправителя', 'em:name')],
          [btn('➕ Получатель', 'em:add'), btn('✉️ Тестовое письмо', 'em:test')]]
    for a in e['to']:
        kb.append([btn(f'🗑 {a}'[:40], f'em:del:{tag(a)}')])
    for k, label in NOTIFY_KINDS:
        kb.append([btn(('✅ ' if e['kinds'].get(k) else '⬜ ') + label, f'em:k:{k}')])
    kb.append([btn('⬅️ Настройки', 'set'), btn('🏠 Меню', 'menu')])
    return '\n'.join(lines), kb


# ---------------- мониторинг сервера ----------------
_srv_prev = {}


def srv_cfg():
    c = state.setdefault('srvmon', {})
    for k, val in SRV_DEFAULTS.items():
        c.setdefault(k, val)
    c.setdefault('alerts', {})
    return c


def cpu_times():
    f = open('/proc/stat').readline().split()[1:]
    v = [int(x) for x in f]
    idle = v[3] + (v[4] if len(v) > 4 else 0)
    return sum(v), idle


def cpu_percent(interval=0.5):
    t1, i1 = cpu_times()
    time.sleep(interval)
    t2, i2 = cpu_times()
    return 100.0 * (1 - (i2 - i1) / max(t2 - t1, 1))


def mem_info():
    m = {}
    for line in open('/proc/meminfo'):
        k, v = line.split(':', 1)
        m[k] = int(v.split()[0]) * 1024
    total, avail = m.get('MemTotal', 0), m.get('MemAvailable', m.get('MemFree', 0))
    return {'total': total, 'used': total - avail, 'swap_total': m.get('SwapTotal', 0),
            'swap_used': m.get('SwapTotal', 0) - m.get('SwapFree', 0)}


def disks():
    seen, out = set(), []
    for line in open('/proc/mounts'):
        dev, mnt, fs = line.split()[:3]
        if fs not in ('ext4', 'ext3', 'xfs', 'btrfs', 'zfs', 'f2fs') or dev in seen:
            continue
        if mnt.startswith(('/snap', '/boot/efi')):
            continue
        seen.add(dev)
        try:
            u = shutil.disk_usage(mnt)
            if u.total < GB and mnt != '/':          # мелкие служебные разделы не показываем
                continue
            out.append({'mount': mnt, 'total': u.total, 'used': u.used, 'free': u.free})
        except Exception:
            pass
    return out


CPU_SENSORS = ('coretemp', 'k10temp', 'zenpower', 'cpu_thermal', 'soc_thermal')
temp_rt = {'virt': None}


def is_virtual():
    """Виртуальная машина? У неё датчиков нет или они показывают не то — температуру не показываем."""
    if temp_rt['virt'] is None:
        try:
            r = run(['systemd-detect-virt', '--vm'], 10)
            temp_rt['virt'] = r.returncode == 0 and r.stdout.strip() not in ('', 'none')
        except Exception:
            temp_rt['virt'] = False
    return temp_rt['virt']


def temperature():
    """Температура процессора, °C: сначала датчики процессора (Intel coretemp, AMD k10temp), иначе самая горячая
    тепловая зона. На виртуальной машине — None."""
    if is_virtual():
        return None
    import glob
    cpu, other = [], []
    for d in glob.glob('/sys/class/hwmon/hwmon*'):
        try:
            name = open(d + '/name').read().strip()
        except OSError:
            continue
        for f in glob.glob(d + '/temp*_input'):
            try:
                t = int(open(f).read().strip()) / 1000
            except Exception:
                continue
            if 0 < t < 150:
                (cpu if name in CPU_SENSORS else other).append(t)
    for f in glob.glob('/sys/class/thermal/thermal_zone*'):
        try:
            kind = open(f + '/type').read().strip()
            t = int(open(f + '/temp').read().strip()) / 1000
        except Exception:
            continue
        if 0 < t < 150:
            (cpu if kind in ('x86_pkg_temp', 'cpu-thermal', 'cpu_thermal') else other).append(t)
    vals = cpu or other
    return max(vals) if vals else None


# ---------------- история нагрузки: последний час, раз в 30 с ----------------
# Нужна, чтобы после сбоя сказать, что было перед ним: «память за 6 минут выросла с 70 до 99 %».
HIST_FILE = '/var/lib/vpnbot/hist.json'
HIST_EVERY = 30
HIST_LEN = 120
HIST = []
hist_rt = {'cpu': None, 'oom_ts': None}


def cpu_now():
    try:
        v = [int(x) for x in open('/proc/stat').readline().split()[1:]]
    except Exception:
        return None
    idle, total = v[3] + (v[4] if len(v) > 4 else 0), sum(v)
    prev, hist_rt['cpu'] = hist_rt['cpu'], (idle, total)
    if not prev or total <= prev[1]:
        return None
    return round(100 * (1 - (idle - prev[0]) / (total - prev[1])))


def mem_pct():
    try:
        m = dict(re.findall(r'^(\w+):\s+(\d+)', open('/proc/meminfo').read(), re.M))
        return round(100 * (1 - int(m['MemAvailable']) / int(m['MemTotal'])))
    except Exception:
        return None


def hist_load():
    try:
        HIST[:] = json.load(open(HIST_FILE))[-HIST_LEN:]
    except Exception:
        pass


def hist_save():
    try:
        tmp = HIST_FILE + '.tmp'
        with open(tmp, 'w') as f:
            json.dump(HIST[-HIST_LEN:], f)
        os.replace(tmp, HIST_FILE)
    except Exception:
        pass


def hist_tick():
    cpu, mem, t = cpu_now(), mem_pct(), temperature()
    try:
        la = float(open('/proc/loadavg').read().split()[0])
    except Exception:
        la = None
    HIST.append({'t': int(time.time()), 'c': cpu, 'm': mem, 'T': round(t) if t is not None else None, 'l': la})
    del HIST[:-HIST_LEN]


def span(vals, unit):
    vals = [x for x in vals if x is not None]
    if not vals:
        return None
    lo, hi = min(vals), max(vals)
    return f'{lo}{unit}' if lo == hi else f'{lo}–{hi}{unit}'


def hist_before(ts, minutes=10):
    """Что было с сервером за minutes минут до ts: «ЦП до 34 %, память 61 % → 98 %, 71 °C»."""
    pts = [x for x in HIST if ts - minutes * 60 <= x['t'] <= ts + 5]
    if len(pts) < 2:
        return ''
    out = []
    c = [x['c'] for x in pts if x.get('c') is not None]
    if c:
        out.append(f'процессор до {max(c)} %')
    m = [x['m'] for x in pts if x.get('m') is not None]
    if m:
        out.append(f'память {m[0]} % → {m[-1]} %' if abs(m[-1] - m[0]) >= 10 else f'память {m[-1]} %')
    T = [x['T'] for x in pts if x.get('T') is not None]
    if T:
        out.append(f'до {max(T)} °C')
    return ', '.join(out) + f' (за {minutes} мин до этого)'


def cpu_avg(minutes=5, now=None):
    """Средняя загрузка процессора за последние минуты, % (None — данных ещё мало)."""
    now = now or time.time()
    c = [x['c'] for x in HIST if x.get('c') is not None and now - x['t'] <= minutes * 60 + 15]
    return sum(c) / len(c) if len(c) >= max(3, minutes) else None


def cpu_line(avg=None):
    a5, a60 = cpu_avg(5), cpu_avg(60)
    parts = ([f'за 5 минут {a5:.0f}%'] if a5 is not None else []) + ([f'за час {a60:.0f}%'] if a60 is not None else [])
    return 'в среднем ' + ', '.join(parts) if parts else ''


def hist_summary():
    """Строка для экрана «Сервер»: как прошёл последний час."""
    if len(HIST) < 4:
        return ''
    c = [x['c'] for x in HIST if x.get('c') is not None]
    parts = []
    if c:
        parts.append(f'процессор не выше {max(c)} %')
    m = span([x.get('m') for x in HIST], ' %')
    if m:
        parts.append('память ' + m)
    T = span([x.get('T') for x in HIST], ' °C')
    if T:
        parts.append('температура ' + T)
    mins = round((HIST[-1]['t'] - HIST[0]['t']) / 60)
    return f'За {mins} мин: ' + ', '.join(parts) if parts else ''


def oom_tick():
    """Ядро убило процесс из-за нехватки памяти — сказать, кого, и что было с памятью перед этим."""
    since = hist_rt['oom_ts'] or time.time() - 120
    hist_rt['oom_ts'] = time.time()
    try:
        out = run(['journalctl', '-k', '--since', '@%d' % int(since), '--no-pager', '-o', 'cat'], 15).stdout
    except Exception:
        return
    for m in re.finditer(r'Out of memory: Killed process (\d+) \(([^)]+)\)', out):
        name = m.group(2)
        pre = hist_before(time.time(), 10)
        text = (f'💥 <b>Нехватка памяти: ядро остановило «{h(name)}»</b>\n'
                + (f'Перед этим: {h(pre)}.\n' if pre else '')
                + {'mihomo': 'VPN на шлюзе прерывался. mihomo перезапустится сам — проверю.',
                   'python3': 'Это бот. systemd поднимет его сам.'}.get(name, 'Проверю, поднялась ли служба.'))
        add_event(f'Нехватка памяти: остановлен {name}')
        notify('server', text, keep=True)


def hist_loop():
    n = 0
    while True:
        try:
            hist_tick()
            week_tick()
            n += 1
            if n % 20 == 0:
                week_save()
            if n % 4 == 0:
                hist_save()
                oom_tick()
        except Exception:
            log('история нагрузки:', traceback.format_exc())
        time.sleep(HIST_EVERY)


def net_bytes():
    out = {}
    for line in open('/proc/net/dev').readlines()[2:]:
        name, data = line.split(':', 1)
        f = data.split()
        out[name.strip()] = (int(f[0]), int(f[8]))
    return out


def unit_info(unit):
    # по именам, а не по порядку строк: новый systemd (Ubuntu 26.04) выводит свойства в порядке запроса,
    # старый — в своём, и «MainPID» принимался за состояние службы (все службы были 🔴)
    d = svc_show(unit, ('ActiveState', 'MainPID'))
    active = d.get('ActiveState') or 'unknown'
    pid = d.get('MainPID') or '0'
    rss = 0
    try:
        for line in open(f'/proc/{pid}/status'):
            if line.startswith('VmRSS:'):
                rss = int(line.split()[1]) * 1024
    except Exception:
        pass
    return active, rss


def apt_updates():
    try:
        txt = open('/var/lib/update-notifier/updates-available', encoding='utf-8', errors='ignore').read()
    except Exception:
        return None, None
    total = sec = 0
    for line in txt.splitlines():
        m = re.match(r'\s*(\d+)\s', line)
        if not m:
            continue
        if re.search(r'security|безопасност', line, re.I):
            sec = int(m.group(1))
        elif re.search(r'update|обновлен', line, re.I) and not total:
            total = int(m.group(1))
    return total, sec


def srv_snapshot(sample=True):
    n1 = net_bytes()
    cpu = cpu_percent(1.0 if sample else 0.2)
    n2 = net_bytes()
    la = [float(x) for x in open('/proc/loadavg').read().split()[:3]]
    up = float(open('/proc/uptime').read().split()[0])
    iface = None
    try:
        iface = run(['ip', 'route', 'show', 'default'], 5).stdout.split('dev ')[1].split()[0]
    except Exception:
        pass
    rate = None
    if iface and iface in n1 and iface in n2:
        rate = (n2[iface][0] - n1[iface][0], n2[iface][1] - n1[iface][1])
    return {'cpu': cpu, 'load': la, 'cores': os.cpu_count() or 1, 'mem': mem_info(), 'disks': disks(),
            'temp': temperature(), 'uptime': up, 'iface': iface, 'rate': rate,
            'reboot': os.path.exists('/var/run/reboot-required')}


def srv_problems():
    return [k for k, v in srv_cfg().get('alerts', {}).items() if v]


def scr_srv(uid, note=''):
    c = srv_cfg()
    sn = srv_snapshot()
    m = sn['mem']
    lines = [f'🖥 <b>Сервер {h(platform.node())}</b>', '']
    try:
        osname = re.search(r'^PRETTY_NAME="?([^"\n]*)', open('/etc/os-release').read(), re.M).group(1)
    except Exception:
        osname = 'Linux'
    lines.append(f'{h(osname)} · ядро {h(platform.release())}')
    lines.append(f'⏱ Работает без перезагрузки: {fmt_dur(sn["uptime"])}')
    lines.append('')
    a5 = cpu_avg(5)
    hot = a5 is not None and a5 >= c['cpu']
    lines.append(f'🧠 Процессор: <code>{bar(sn["cpu"] / 100)}</code> {sn["cpu"]:.0f}%' + (' ⚠️' if hot else ''))
    if cpu_line():
        lines.append(f'      {cpu_line()}')
    mp = 100 * m['used'] / max(m['total'], 1)
    lines.append(f'💾 Память: <code>{bar(mp / 100)}</code> {fmt_bytes(m["used"])} из {fmt_bytes(m["total"])} '
                 f'({mp:.0f}%)' + (' ⚠️' if mp >= c['ram'] else ''))
    if m['swap_total']:
        lines.append(f'      подкачка: {fmt_bytes(m["swap_used"])} из {fmt_bytes(m["swap_total"])}')
    for d in sn['disks']:
        dp = 100 * d['used'] / max(d['total'], 1)
        lines.append(f'💿 Диск {h(d["mount"])}: <code>{bar(dp / 100)}</code> {fmt_bytes(d["used"])} из '
                     f'{fmt_bytes(d["total"])} ({dp:.0f}%), свободно {fmt_bytes(d["free"])}' + (' ⚠️' if dp >= c['disk'] else ''))
    if sn['temp'] is not None:
        lines.append(f'🌡 Температура процессора: {sn["temp"]:.0f}°C' + (' ⚠️' if sn['temp'] >= 85 else ''))
    hs = hist_summary()
    if hs:
        lines.append(f'📈 {h(hs)}')
    if sn['rate']:
        lines.append(f'🌐 Сеть {h(sn["iface"])}: ↓ {fmt_mbit(sn["rate"][0])}  ↑ {fmt_mbit(sn["rate"][1])}')
    lines.append('')
    svc = []
    for unit, title in (('mihomo', 'mihomo'), (f'wg-quick@{WG_IF}', 'WireGuard'), ('vpnbot', 'бот')):
        act, rss = unit_info(unit)
        svc.append(f'{"🟢" if act == "active" else "🔴"} {title}' + (f' ({fmt_bytes(rss)})' if rss else ''))
    lines.append('⚙️ Службы: ' + ' · '.join(svc))
    oc = state.get('os') or {}
    upd, sec = (oc.get('upd'), oc.get('sec')) if oc.get('chk') else apt_updates()
    if upd:
        lines.append(f'📦 Обновлений Ubuntu: {upd}' + (f', из них безопасности: {sec}' if sec else '') +
                     ' — 🔧 Управление → 🐧 Ubuntu')
    if sn['reboot']:
        lines.append('🔁 После обновлений Ubuntu нужна перезагрузка' + (
            f' — шлюз сделает её ночью ({os_slot_text(os_slot())}).' if oc.get('auto', True) else
            ' (🔧 Управление → 🐧 Ubuntu).'))
    lines += ['', f'🚨 Уведомлю, если: диск ≥ {c["disk"]}%, память ≥ {c["ram"]}%, '
                  f'процессор ≥ {c["cpu"]}% дольше 5 минут, упадёт служба.']
    if note:
        lines += ['', note]
    lines.append(f'<i>Обновлено {time.strftime("%H:%M:%S")}</i>')
    kb = [[btn('📊 Монитор', 'mon'), btn('🔄 Обновить', 'srv')], [btn('🧹 Освободить место', 'srvclean')]]
    if is_owner(uid):
        kb.append([btn('🚨 Пороги уведомлений', 'srvthr')])
    kb.append([btn('🏠 Меню', 'menu')])
    warn = lambda x: 'warn' if x else ''
    rows = [['Процессор', f'{sn["cpu"]:.0f} %' + (f' · за 5 мин {a5:.0f} %' if a5 is not None else ''), warn(hot)],
            ['Память', f'{mp:.0f} % · {fmt_bytes(m["used"])}', warn(mp >= c['ram'])]]
    for d in sn['disks']:
        dp = 100 * d['used'] / max(d['total'], 1)
        rows.append([f'Диск {d["mount"]}', f'{dp:.0f} % · свободно {fmt_bytes(d["free"])}', warn(dp >= c['disk'])])
    if sn['temp'] is not None:
        rows.append(['Температура', f'{sn["temp"]:.0f} °C', 'bad' if sn['temp'] >= 85 else ''])
    if sn['rate']:
        rows.append(['Сеть', f'↓ {fmt_mbit(sn["rate"][0])} ↑ {fmt_mbit(sn["rate"][1])}', ''])
    for x in svc:
        rows.append([plain(x)[2:].split(' (')[0], 'работает' if x.startswith('🟢') else 'остановлен',
                     'ok' if x.startswith('🟢') else 'bad'])
    bad = [r for r in rows if r[2] in ('warn', 'bad')]
    hd = ('Сервер в порядке' if not bad else
          f'{bad[0][0]}: {bad[0][1]}' + ('' if len(bad) == 1 else f' (и ещё {len(bad) - 1})'))
    doc = mkdoc('Сервер', hd, 'bad' if any(r[2] == 'bad' for r in rows) else 'warn' if bad else 'ok',
                f'{osname}, работает без перезагрузки {fmt_dur(sn["uptime"])}.' + (f' {hs}.' if hs else ''),
                rows, plain(note) if note else '')
    return styled('\n'.join(lines), doc), kb


# ---------------- живой монитор: процессор, память, сеть раз в 3 секунды ----------------
MON_PERIOD = 3
MON_LEN = 180                      # потом «▶️ Ещё»: не дёргать Telegram, если экран забыли открытым
SPARK = '▁▂▃▄▅▆▇█'
mon_rt = {}                        # chat → {'tok', 'mid'}
live_rt = {}                       # chat → {'tok', 'mid', 'data'}: открытый экран, который обновляется сам
_live_locks = {}
_live_guard = threading.Lock()


def live_lock(chat):
    """Замок чата — только для фоновых потоков одного чата. Нажатие кнопки его НЕ ждёт: иначе медленный
    Telegram (правка через прокси до 10+ с) задерживает ответ на кнопку и все следующие нажатия."""
    with _live_guard:
        return _live_locks.setdefault(chat, threading.Lock())


def live_stop(chat, keep_mon=False):
    live_rt.pop(chat, None)               # без замка: кнопка не ждёт фоновую правку
    if not keep_mon:
        mon_rt.pop(chat, None)


def live_paused():
    return time.time() < (tg_rt.get('flood_until') or 0)


def live_edit(chat, mid, tok, rt, text, kb):
    """Правка из фонового обновления — только если экран всё ещё открыт (тот же токен).
    None — экран уже сменили или Telegram просит притормозить; иначе ответ Telegram (пусто — не прошла)."""
    if (rt.get(chat) or {}).get('tok') != tok or live_paused():
        return None
    with live_lock(chat):
        if (rt.get(chat) or {}).get('tok') != tok:
            return None
        return put_screen(chat, mid, text, kb, 5)[0] or False


def spark(vals, top=None):
    top = top or max(vals or [0]) or 1
    return ''.join(SPARK[min(int(v / top * (len(SPARK) - 1) + 0.5), len(SPARK) - 1)] for v in vals)


def mon_sample():
    t, i = cpu_times()
    return {'ts': time.time(), 'cpu': (t, i), 'net': net_bytes()}


def mon_iface():
    try:
        return run(['ip', 'route', 'show', 'default'], 5).stdout.split('dev ')[1].split()[0]
    except Exception:
        return None


def mon_frame(m, left):
    """Один кадр монитора. m — {'prev', 'hist', 'iface'}; копит историю для графиков."""
    cur = mon_sample()
    prev = m['prev']
    dt = max(cur['ts'] - prev['ts'], 0.5)
    cpu = 100.0 * (1 - (cur['cpu'][1] - prev['cpu'][1]) / max(cur['cpu'][0] - prev['cpu'][0], 1))

    def rate(dev):
        a, b = prev['net'].get(dev), cur['net'].get(dev)
        if not a or not b:
            return 0.0, 0.0
        return (b[0] - a[0]) * 8 / dt / 1e6, (b[1] - a[1]) * 8 / dt / 1e6
    rx, tx = rate(m['iface'])
    wrx, wtx = rate(WG_IF)
    m['prev'] = cur
    hs = m['hist']
    for k, v in (('cpu', cpu), ('rx', rx), ('tx', tx)):
        hs[k] = (hs.get(k, []) + [v])[-12:]
    mem = mem_info()
    mp = 100 * mem['used'] / max(mem['total'], 1)
    top = max(hs['rx'] + hs['tx'] + [1])
    try:
        conns = len(api('/connections').get('connections') or [])
        now = api(f'/proxies/{SELECT_GROUP}')['now']
        if now == AUTO_GROUP:
            now = f'автовыбор → {api(f"/proxies/{AUTO_GROUP}")["now"]}'
        mh = f'соединений: {conns} · сервер: {h(now)}'
    except Exception:
        mh = '🔴 mihomo не отвечает'
    peers = 0
    for ln in run(['wg', 'show', WG_IF, 'latest-handshakes'], 5).stdout.splitlines():
        f = ln.split()
        if len(f) == 2 and f[1].isdigit() and f[1] != '0' and time.time() - int(f[1]) < 180:
            peers += 1
    gb = lambda b: f'{b / GB:.1f}'
    lines = [f'📊 <b>Монитор · {h(platform.node())}</b>', '', '<code>',
             f'ЦП  {spark(hs["cpu"], 100):<12} {cpu:4.0f}%',
             f'ОЗУ {bar(mp / 100, 12)} {mp:4.0f}%  {gb(mem["used"])}/{gb(mem["total"])} ГБ',
             f'↓   {spark(hs["rx"], top):<12} {rx:6.1f} Мбит/с',
             f'↑   {spark(hs["tx"], top):<12} {tx:6.1f} Мбит/с',
             '</code>', f'🔐 WireGuard ↓ {wrx:.1f} ↑ {wtx:.1f} Мбит/с · на связи: {peers}',
             f'🧠 Процессор {cpu_line() or "— собираю среднее"} · сеть {h(m["iface"] or "?")}',
             f'🛡 {mh}', '']
    lines.append(f'<i>{time.strftime("%H:%M:%S")} · обновляется раз в {MON_PERIOD} с'
                 + (f', ещё {int(left) // 60}:{int(left) % 60:02d}</i>' if left > 0 else ' — остановлено</i>'))
    return '\n'.join(lines)


def mon_kb(live):
    return [[btn('⏹ Стоп', 'mon:stop') if live else btn('▶️ Ещё 3 минуты', 'mon'), btn('⬅️ Сервер', 'srv')],
            [btn('🏠 Меню', 'menu')]]


def mon_start(chat, mid):
    """Первый кадр сразу (замер за 1 с), дальше — фоновый поток правит то же сообщение."""
    m = {'prev': mon_sample(), 'hist': {}, 'iface': mon_iface()}
    time.sleep(1)
    if chat == CLI_CHAT:                          # в консоли для живой панели есть «vpngw top»
        return mon_frame(m, 0), mon_kb(False)
    tok = os.urandom(4).hex()
    end = time.time() + MON_LEN
    mon_rt[chat] = {'tok': tok, 'mid': mid}

    def loop():
        while True:
            time.sleep(MON_PERIOD)
            if (mon_rt.get(chat) or {}).get('tok') != tok:
                return                            # нажали другую кнопку или открыли монитор заново
            left = end - time.time()
            try:
                if left <= 0:
                    live_edit(chat, mid, tok, mon_rt, mon_frame(m, 0), mon_kb(False))
                    if (mon_rt.get(chat) or {}).get('tok') == tok:
                        mon_rt.pop(chat, None)
                    return
                if live_edit(chat, mid, tok, mon_rt, mon_frame(m, left), mon_kb(True)) is None:
                    return
            except Exception as e:
                log('монитор:', e)
                mon_rt.pop(chat, None)
                return
    threading.Thread(target=loop, daemon=True).start()
    return mon_frame(m, MON_LEN), mon_kb(True)


def scr_srv_thr(uid, note=''):
    c = srv_cfg()
    text = ('🚨 <b>Пороги уведомлений</b>\n\nКогда присылать предупреждение. Процессор — средняя загрузка '
            'за 5 минут: короткие всплески не считаются.')
    if note:
        text += '\n\n' + note

    def row(key, vals, fmt):
        return [btn(('✅ ' if c[key] == x else '') + fmt(x), f'srvt:{key}:{x}') for x in vals]
    kb = [[btn('💿 Диск заполнен на:', 'noop')], row('disk', (80, 85, 90, 95), lambda x: f'{x}%'),
          [btn('💾 Память занята на:', 'noop')], row('ram', (85, 90, 95), lambda x: f'{x}%'),
          [btn('🧠 Процессор занят на:', 'noop')], row('cpu', (80, 90, 95), lambda x: f'{x}%'),
          [btn('⬅️ Сервер', 'srv')]]
    return text, kb


def srv_cleanup():
    before = sum(d['free'] for d in disks())
    steps = []
    r = run(['journalctl', '--vacuum-size=200M'], 60)
    steps.append('журналы systemd сжаты до 200 МБ' if r.returncode == 0 else 'журналы: ошибка')
    run(['apt-get', 'clean'], 120)
    steps.append('кэш пакетов apt очищен')
    import glob
    old = sorted(glob.glob('/etc/mihomo/config.yaml.bak-*'))[:-3]
    for f in old + glob.glob(os.path.join(UPDATE_DIR, '*.deb')):
        try:
            os.remove(f)
        except OSError:
            pass
    steps.append(f'старые копии конфига и пакеты обновлений удалены ({len(old)})')
    freed = sum(d['free'] for d in disks()) - before
    return freed, steps


def top_mem(n=3):
    """Кто занимает память: «\nБольше всех: mihomo 410 МБ, python3 120 МБ»."""
    try:
        out = run(['ps', '-eo', 'rss=,comm=', '--sort=-rss'], 10).stdout.split('\n')[:n]
        items = [f'{x.split(None, 1)[1]} {fmt_bytes(int(x.split()[0]) * 1024)}' for x in out if x.strip()]
        return '\nБольше всех: ' + h(', '.join(items)) if items else ''
    except Exception:
        return ''


def top_cpu(n=3):
    """Кто занимает процессор прямо сейчас: «\nБольше всех: mihomo 64%, python3 9%» (доля всех ядер)."""
    try:
        out = run(['top', '-b', '-n', '2', '-d', '1', '-w', '200'], 15).stdout
        rows = re.findall(r'^\s*\d+\s+\S+\s+\S+\s+\S+\s+\S+\s+\S+\s+\S+\s+\S\s+([\d.,]+)\s+[\d.,]+\s+\S+\s+(.+?)\s*$',
                          out[out.rindex('PID '):], re.M)[:n]
        cores = os.cpu_count() or 1
        items = [f'{c} {float(p.replace(",", ".")) / cores:.0f}%' for p, c in rows if float(p.replace(',', '.')) >= 1]
        return '\nБольше всех: ' + h(', '.join(items)) if items else ''
    except Exception:
        return ''


def srv_tick():
    c = srv_cfg()
    al = c['alerts']
    sn = srv_snapshot(sample=False)
    msgs = []

    def flag(key, bad, good, text_bad, text_good):
        cnt_key = '_n_' + key
        if bad:
            al[cnt_key] = al.get(cnt_key, 0) + 1
        else:
            al[cnt_key] = 0
        need = 1 if key.startswith('disk') else 3          # память и нагрузку подтверждаем 3 проверками
        if bad and al[cnt_key] >= need and not al.get(key):
            al[key] = True
            msgs.append(text_bad)
        elif good and al.get(key):
            al[key] = False
            msgs.append(text_good)
    for d in sn['disks']:
        dp = 100 * d['used'] / max(d['total'], 1)
        flag(f'disk:{d["mount"]}', dp >= c['disk'], dp < c['disk'] - 5,
             f'💿 <b>Диск {h(d["mount"])} заполнен на {dp:.0f}%</b>\nСвободно {fmt_bytes(d["free"])}. '
             'Освободить: 🖥 Сервер → 🧹 Освободить место.',
             f'✅ Диск {h(d["mount"])}: место освободилось ({dp:.0f}%)')
    m = sn['mem']
    mp = 100 * m['used'] / max(m['total'], 1)
    flag('ram', mp >= c['ram'], mp < c['ram'] - 5,
         f'💾 <b>Память занята на {mp:.0f}%</b> ({fmt_bytes(m["used"])} из {fmt_bytes(m["total"])})'
         + (f'\nКак росла: {h(hist_before(time.time(), 30))}.' if hist_before(time.time(), 30) else '')
         + top_mem(),
         f'✅ Память в норме ({mp:.0f}%)')
    for k in ('load', '_n_load'):
        al.pop(k, None)                       # до 2.11.2 порог был в «средней нагрузке»
    a5 = cpu_avg(5)
    if a5 is not None:
        flag('cpu', a5 >= c['cpu'], a5 < c['cpu'] - 15,
             f'🧠 <b>Процессор занят на {a5:.0f}%</b> уже больше 5 минут' + top_cpu(),
             f'✅ Процессор разгрузился ({a5:.0f}%)')
    if sn['temp'] is not None:
        flag('temp', sn['temp'] >= 85, sn['temp'] < 75,
             f'🌡 <b>Перегрев процессора: {sn["temp"]:.0f}°C</b>\nПри перегреве процессор снижает частоту, а при '
             '100 °C и выше сервер может выключиться. Проверьте вентиляторы и пыль.',
             f'✅ Температура в норме ({sn["temp"]:.0f}°C)')
    act, _ = unit_info(f'wg-quick@{WG_IF}')
    flag('wg', act != 'active', act == 'active', '🔴 <b>Служба WireGuard остановлена</b>\nКлиенты не могут подключиться. '
         'Перезапуск: 🔧 Управление → 🔌 Перезапуск WireGuard.', '✅ WireGuard снова работает')
    if sn['reboot']:
        try:
            boot = open('/proc/sys/kernel/random/boot_id').read().strip()
        except Exception:
            boot = ''
        if al.get('reboot_note') != boot and not os_cfg().get('auto'):
            al['reboot_note'] = boot
            msgs.append('🔁 Ubuntu установила обновления, которым нужна перезагрузка сервера. '
                        'Ночная перезагрузка выключена — сделайте её сами: 🔧 Управление → 🐧 Ubuntu.')
    save_state()
    for t in msgs:
        add_event(plain(t).split('\n')[0])
        notify('server', t)


# ---------------- Ubuntu: обновления и ночная перезагрузка ----------------
OS_UNIT = 'vpngw-osupgrade'
OS_DIR = '/var/lib/vpngw/os'
OS_LOG = '/var/log/vpngw-os-upgrade.log'
OS_WIN_END = 5 * 60                 # окно обслуживания заканчивается в 05:00 (время сервера)
OS_SLOT_VPS = 3 * 60                # 03:00 — свои VPS по одному
OS_SLOT_GW = 3 * 60 + 30            # 03:30 — ведомые и самостоятельные шлюзы
OS_SLOT_MAIN = 4 * 60 + 15          # 04:15 — главный шлюз последним
OS_CHECK_EVERY = 20 * 3600
OS_SEC_NAG = 3 * 86400              # обновления безопасности висят дольше — напомнить
MPTCP_SYSCTL = '/etc/sysctl.d/99-vpngw-mptcp.conf'
os_rt = {'busy': False, 'last': 0.0}


def os_cfg():
    with lock:
        c = state.setdefault('os', {})
        c.setdefault('auto', True)
        return c


def os_slot():
    if not LINK_MODE and gw_nodes():
        return OS_SLOT_MAIN
    return OS_SLOT_GW


def os_slot_text(start):
    return f'{start // 60:02d}:{start % 60:02d}–{OS_WIN_END // 60:02d}:00'


def in_window(start, now=None):
    t = time.localtime(now or time.time())
    m = t.tm_hour * 60 + t.tm_min
    return start <= m < OS_WIN_END


def boot_id():
    try:
        return open('/proc/sys/kernel/random/boot_id').read().strip()
    except Exception:
        return ''


def uptime_s():
    try:
        return float(open('/proc/uptime').read().split()[0])
    except Exception:
        return 0.0


def kernel_newest():
    try:
        ks = [f[8:] for f in os.listdir('/boot') if f.startswith('vmlinuz-')]
    except OSError:
        return None
    return max(ks, key=vtuple) if ks else None


def reboot_needed():
    """(нужна ли перезагрузка, с какого времени, пакеты)."""
    p = '/var/run/reboot-required'
    if not os.path.exists(p):
        return False, None, []
    try:
        pkgs = sorted({x.strip() for x in open(p + '.pkgs', encoding='utf-8', errors='ignore') if x.strip()})
    except OSError:
        pkgs = []
    try:
        since = os.path.getmtime(p)
    except OSError:
        since = None
    return True, since, pkgs


def mptcp_on():
    try:
        return open('/proc/sys/net/mptcp/enabled').read().strip() == '1'
    except OSError:
        return False


def mptcp_off():
    """CVE-2026-98432: ядро можно взломать через MPTCP. Шлюзу MPTCP не нужен — выключаем навсегда."""
    if not mptcp_on():
        return False
    try:
        with open(MPTCP_SYSCTL, 'w') as f:
            f.write('# vpn-gateway: MPTCP выключен (CVE-2026-98432)\nnet.mptcp.enabled = 0\n')
        run(['sysctl', '-q', '-w', 'net.mptcp.enabled=0'], 10)
        log('MPTCP выключен (CVE-2026-98432)')
        return True
    except Exception as e:
        log('MPTCP:', e)
        return False


def uu_on():
    try:
        return 'APT::Periodic::Unattended-Upgrade "1"' in run(['apt-config', 'dump'], 20).stdout
    except Exception:
        return False


def apt_sim():
    """Сколько пакетов обновится и сколько из них — исправления безопасности."""
    r = run(['apt-get', '-s', '-o', 'Debug::NoLocking=1', 'upgrade', '--with-new-pkgs'], 180)
    inst = [x for x in r.stdout.splitlines() if x.startswith('Inst ')]
    return len(inst), sum(1 for x in inst if '-security' in x)


def os_job_running():
    return run(['systemctl', 'is-active', OS_UNIT], 10).stdout.strip() in ('active', 'activating')


def os_check(refresh=True):
    """Обновить сведения об обновлениях (apt-get update — до пары минут). Вызывать в отдельном потоке."""
    c = os_cfg()
    err = ''
    if refresh and not os_job_running():
        r = run(['apt-get', '-o', 'DPkg::Lock::Timeout=120', 'update', '-qq'], 400)
        if r.returncode != 0:
            err = (r.stderr or r.stdout).strip().splitlines()[-1:] or ['ошибка apt-get update']
            err = err[0][:200]
    n, sec = apt_sim()
    with lock:
        c.update(chk=time.time(), upd=n, sec=sec, uu=uu_on(), err=err)
        if sec:
            c.setdefault('sec_since', time.time())
        else:
            c.pop('sec_since', None)
            c.pop('sec_nag', None)
        save_state()
    return c


def os_check_async(refresh=True):
    if os_rt['busy']:
        return False

    def job():
        try:
            os_check(refresh)
        except Exception:
            log('os_check:', traceback.format_exc())
        finally:
            os_rt['busy'] = False
    os_rt['busy'] = True
    threading.Thread(target=job, daemon=True).start()
    return True


def os_upgrade_script(job_dir, log_file):
    return ('#!/bin/sh\n'
            'export DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=a\n'
            "O='-o DPkg::Lock::Timeout=600 -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold'\n"
            '{ echo "===== $(date \'+%F %T\') обновление системы"\n'
            '  apt-get $O update -q && apt-get $O -y -q upgrade --with-new-pkgs && apt-get $O -y -q autoremove --purge\n'
            f'}} >>{log_file} 2>&1\n'
            f'echo $? >{job_dir}/rc\n')


def os_start_upgrade(uid):
    """Обновление пакетов отдельной службой: если needrestart перезапустит бота, обновление продолжится."""
    if os_job_running():
        return 'обновление уже идёт'
    os.makedirs(OS_DIR, exist_ok=True)
    rc = os.path.join(OS_DIR, 'rc')
    if os.path.exists(rc):
        os.replace(rc, rc + '.old')
    path = os.path.join(OS_DIR, 'upgrade.sh')
    with open(path, 'w') as f:
        f.write(os_upgrade_script(OS_DIR, OS_LOG))
    c = os_cfg()
    with lock:
        c['job'] = {'ts': time.time(), 'uid': uid, 'n': c.get('upd')}
        save_state()
    run(['systemctl', 'reset-failed', OS_UNIT], 10)
    r = run(['systemd-run', '--quiet', '--collect', f'--unit={OS_UNIT}', '/bin/sh', path], 30)
    if r.returncode != 0:
        with lock:
            c.pop('job', None)
            save_state()
        return 'не удалось запустить: ' + (r.stderr or r.stdout).strip()[-200:]
    return None


def os_log_tail():
    try:
        lines = open(OS_LOG, encoding='utf-8', errors='ignore').read().splitlines()[-200:]
    except OSError:
        return ''
    skip = ('Get:', 'Hit:', 'Ign:', 'Reading', 'Building', 'Preparing', 'Unpacking', 'Selecting', '(Reading')
    return ' '.join(x.strip() for x in lines if x.strip() and not x.startswith(skip))[-300:]


def os_job_tick():
    c = os_cfg()
    job = c.get('job')
    if not job or os_job_running():
        return
    try:
        rc = open(os.path.join(OS_DIR, 'rc')).read().strip()
    except OSError:
        rc = ''
    if not rc and time.time() - job['ts'] < 120:
        return                            # служба только стартует
    try:
        os_check(refresh=False)
    except Exception:
        log('os_check:', traceback.format_exc())
    need, _, _ = reboot_needed()
    with lock:
        c.pop('job', None)
        c['last_job'] = {'ts': time.time(), 'rc': rc or '?'}
        save_state()
    kb = None
    if rc == '0':
        text = '✅ <b>Ubuntu обновлена</b>' + (f' ({job["n"]} пакетов)' if job.get('n') else '')
        if need:
            if c.get('auto'):
                text += f'\n\n🔁 Нужна перезагрузка — сделаю её ночью, {os_slot_text(os_slot())}. VPN пропадёт примерно на минуту.'
            else:
                text += '\n\n🔁 Нужна перезагрузка. Ночная перезагрузка выключена — перезагрузите, когда удобно.'
            kb = [[btn('🔁 Перезагрузить сейчас', 'os:rb'), btn('🐧 Ubuntu', 'os')]]
    else:
        text = (f'⚠️ <b>Обновление Ubuntu завершилось с ошибкой</b> (код {h(rc or "неизвестен")})\n'
                f'<code>{h(os_log_tail())}</code>\nПолный журнал: <code>{OS_LOG}</code>')
    add_event(plain(text).split('\n')[0])
    owner_on = (state['admins'].get(str(OWNER)) or {}).get('notify', {}).get('os', True)
    if kb and owner_on:                   # владельцу — с кнопкой перезагрузки, остальным — просто сообщение
        send(OWNER, gw_prefix(text), kb)
        notify('os', text, exclude=OWNER)
    else:
        notify('os', text)


def os_reboot(why, uid=None):
    """why: 'night' или 'manual'. Отметка нужна, чтобы после загрузки сообщить, как всё прошло."""
    need, _, pkgs = reboot_needed()
    c = os_cfg()
    with lock:
        c['boot'] = {'ts': time.time(), 'kernel': platform.release(), 'why': why, 'boot_id': boot_id(),
                     'pkgs': pkgs[:6], 'uid': uid}
        if why == 'night':
            c['auto_day'] = time.strftime('%Y-%m-%d')
        save_state()
    if why == 'night':
        newk = kernel_newest()
        text = ('🌙 <b>Ночное обслуживание: перезагружаю шлюз</b>\n\nПосле обновлений Ubuntu нужна перезагрузка'
                + (f' (ядро {h(platform.release())} → {h(newk)})' if newk and newk != platform.release() else '')
                + '. VPN пропадёт примерно на минуту, MikroTik на это время уйдёт на резервный канал, если он настроен.')
        add_event('Ночная перезагрузка шлюза')
        notify('os', text, keep=False, auto=True)
    time.sleep(3)
    run(['systemctl', 'reboot'], 10)


def os_after_boot():
    """При запуске бота: если перед этим перезагружали шлюз — сообщить итог. True — сообщение отправлено."""
    c = os_cfg()
    b = c.get('boot')
    if not b:
        return False
    if b.get('boot_id') == boot_id():
        if time.time() - b['ts'] < 600:
            return False                  # бот перезапустился, а перезагрузка ещё впереди
        with lock:
            c.pop('boot', None)
            save_state()
        notify('os', '⚠️ <b>Перезагрузка шлюза не произошла</b>\nПопробуйте ещё раз: 🔧 Управление → 🐧 Ubuntu.')
        return True
    down = max(time.time() - b['ts'], 0)
    kern = platform.release()
    title = {'night': '🌙 Ночное обслуживание завершено', 'manual': '✅ Шлюз перезагружен'}.get(b.get('why'), '✅ Шлюз перезагружен')
    lines = [f'<b>{title}</b>', '',
             f'VPN был недоступен ~{fmt_dur(down)}' if down < 3600 else f'Шлюз вернулся через {fmt_dur(down)}',
             f'Ядро: {h(b.get("kernel") or "?")} → <b>{h(kern)}</b>' if b.get('kernel') != kern else f'Ядро: {h(kern)}']
    need, _, _ = reboot_needed()
    if need:
        lines.append('⚠️ Ubuntu по-прежнему просит перезагрузку — посмотрите 🔧 Управление → 🐧 Ubuntu.')
    lines.append(f'Бот {h(BOT_VERSION)} на связи.')
    with lock:
        c.pop('boot', None)
        c['last_boot'] = {'ts': b['ts'], 'down': down, 'why': b.get('why'), 'from': b.get('kernel'), 'to': kern}
        save_state()
    text = '\n'.join(lines)
    add_event(plain(text).split('\n')[0])
    notify('os' if b.get('why') == 'night' else 'actions', text, keep=False,
           auto=b.get('why') == 'night' and not need and down < 600)
    return True


def os_tick():
    if time.time() - os_rt['last'] < 55:
        return
    os_rt['last'] = time.time()
    c = os_cfg()
    os_job_tick()
    if time.time() - (c.get('chk') or 0) > OS_CHECK_EVERY and not in_window(OS_SLOT_VPS):
        os_check_async(True)
    if c.get('sec') and not c.get('uu') and c.get('sec_since') and time.time() - c['sec_since'] > OS_SEC_NAG \
            and time.time() - (c.get('sec_nag') or 0) > 7 * 86400:
        with lock:
            c['sec_nag'] = time.time()
            save_state()
        notify('os', f'🛡 <b>{c["sec"]} обновлений безопасности Ubuntu не установлены</b>\n'
                     'Автообновления выключены. Установите их: 🔧 Управление → 🐧 Ubuntu → 📦 Обновить.')
    need, _, _ = reboot_needed()
    if not (need and c.get('auto') and in_window(os_slot())):
        return
    if c.get('auto_day') == time.strftime('%Y-%m-%d') or uptime_s() < 3600 or c.get('job') \
            or state.get('upd_pending') or state.get('upd_guard') or vps_rt.get('night') or zt_rt.get('worker'):
        return
    if run(['pgrep', '-x', 'dpkg|apt-get|apt|unattended-upgr'], 10).returncode == 0:
        return                            # идёт установка пакетов — перезагрузка сломала бы её, попробуем позже
    os_reboot('night')


def scr_os(uid, note=''):
    c = os_cfg()
    try:
        osname = re.search(r'^PRETTY_NAME="?([^"\n]*)', open('/etc/os-release').read(), re.M).group(1)
    except Exception:
        osname = 'Linux'
    kern, newk = platform.release(), kernel_newest()
    lines = ['🐧 <b>Ubuntu</b>', '', f'{h(osname)} · ядро {h(kern)}'
             + (f' (установлено новее: {h(newk)})' if newk and vtuple(newk) > vtuple(kern) else '')]
    if c.get('job'):
        lines.append(f'⏳ Идёт обновление пакетов (запущено {fmt_ago(c["job"]["ts"])})…')
    if c.get('chk'):
        if c.get('upd'):
            lines.append(f'📦 Обновлений: {c["upd"]}' + (f', из них безопасности: <b>{c["sec"]}</b>' if c.get('sec') else '')
                         + f' · проверено {fmt_ago(c["chk"])}')
        else:
            lines.append(f'📦 Все пакеты обновлены · проверено {fmt_ago(c["chk"])}')
        if c.get('err'):
            lines.append(f'⚠️ apt-get update: {h(c["err"])}')
        lines.append('🛡 Обновления безопасности ставятся сами' if c.get('uu') else
                     '⚠️ Автообновления безопасности выключены (unattended-upgrades)')
    else:
        lines.append('📦 Обновления ещё не проверялись')
    need, since, pkgs = reboot_needed()
    if need:
        lines.append('🔁 <b>Нужна перезагрузка</b>' + (f' (с {time.strftime("%d.%m %H:%M", time.localtime(since))})' if since else '')
                     + (f': {h(", ".join(pkgs[:4]))}' if pkgs else ''))
    lines.append(f'🌙 Ночная перезагрузка: ' + (f'<b>включена</b>, {os_slot_text(os_slot())}, только если она нужна'
                                               if c.get('auto') else '<b>выключена</b>'))
    lb = c.get('last_boot')
    if lb:
        lines.append(f'Последняя перезагрузка: {time.strftime("%d.%m %H:%M", time.localtime(lb["ts"]))}'
                     f' ({"ночная" if lb.get("why") == "night" else "вручную"}), без VPN ~{fmt_dur(lb.get("down") or 0)}')
    lj = c.get('last_job')
    if lj:
        lines.append(f'Последнее обновление пакетов: {time.strftime("%d.%m %H:%M", time.localtime(lj["ts"]))} — '
                     + ('успешно' if lj.get('rc') == '0' else f'ошибка (код {h(str(lj.get("rc")))})'))
    lines.append('🔒 MPTCP: ' + ('<b>включён</b> ⚠️ (CVE-2026-98432)' if mptcp_on() else 'выключен'))
    lines += ['', 'Очерёдность ночью: свои VPS с 03:00, ведомые шлюзы с 03:30, главный с 04:15. '
                  'Перезагрузка — только когда её просит Ubuntu, не чаще раза за ночь.']
    if note:
        lines += ['', note]
    kb = [[btn('🔍 Проверить', 'os:chk')]]
    if c.get('upd') and not c.get('job'):
        kb[0].append(btn(f'📦 Обновить ({c["upd"]})', 'os:ask'))
    kb.append([btn('🔁 Перезагрузить сейчас', 'ask:reboot')])
    kb.append([btn('🌙 Ночная перезагрузка: ' + ('вкл' if c.get('auto') else 'выкл'), 'os:auto')])
    kb.append([btn('⬅️ Управление', 'manage'), btn('🏠 Меню', 'menu')])
    return '\n'.join(lines), kb


def handle_os(uid, data, chat, mid):
    act = data.split(':', 1)[1] if ':' in data else ''
    c = os_cfg()
    if act == 'chk':
        edit(chat, mid, '🔍 Проверяю обновления Ubuntu (до пары минут)…')
        try:
            os_check(True)
        except Exception as e:
            return scr_os(uid, f'🔴 {h(str(e))[:300]}')
        return scr_os(uid)
    if act == 'ask':
        return ('📦 <b>Обновить Ubuntu?</b>\n\n'
                f'Обновится пакетов: {c.get("upd") or "?"}. Это идёт в фоне 2–10 минут, VPN не прерывается. '
                'Бот может перезапуститься сам — это нормально. По окончании придёт сообщение.\n\n'
                'Если после обновления понадобится перезагрузка, ' + (
                    f'шлюз сделает её ночью ({os_slot_text(os_slot())}).' if c.get('auto') else 'бот предложит её.'),
                [[btn('✅ Обновить', 'os:go'), btn('✖️ Отмена', 'os')]])
    if act == 'go':
        err = os_start_upgrade(uid)
        if err:
            return scr_os(uid, f'🔴 {h(err)}')
        add_event(f'{admin_name(uid)}: обновление Ubuntu')
        return scr_os(uid, '⏳ Обновление запущено. Пришлю сообщение, когда закончится.')
    if act == 'auto':
        with lock:
            c['auto'] = not c.get('auto')
            save_state()
        add_event(f'{admin_name(uid)}: ночная перезагрузка ' + ('включена' if c['auto'] else 'выключена'))
        return scr_os(uid, '✅ Сохранено')
    if act == 'rb':
        return CONFIRM['reboot'][0], [[btn('✅ Да', 'yes:reboot'), btn('✖️ Отмена', 'os')]]
    return scr_os(uid)


# ---------------- экран подписок ----------------
def sub_summary(sb, full=False):
    try:
        p = provider(sb['id'])
    except Exception:
        return f'📦 <b>{h(sb["name"])}</b>: 🔴 нет данных'
    cnt = len([x for x in (p.get('proxies') or []) if not HIDE_RE.search(x['name'])])
    stub = cnt == 0 and bool(p.get('proxies'))
    si = p.get('subscriptionInfo') or {}
    parts = [f'серверов {cnt}' if not stub else '⚠️ провайдер отдал заглушку']
    if si.get('Expire'):
        dl = days_left(si['Expire'])
        parts.append(f'до {fmt_date(si["Expire"])}' + (' ⚠️' if dl <= 7 else ''))
    used = (si.get('Upload') or 0) + (si.get('Download') or 0)
    if si.get('Total'):
        parts.append(f'трафик {fmt_bytes(used)} из {fmt_bytes(si["Total"])}')
    elif used:
        parts.append(f'трафик {fmt_bytes(used)}')
    line = f'📦 <b>{h(sb["name"])}</b>: ' + ', '.join(parts)
    if full:
        upd = (p.get('updatedAt') or '')[:16].replace('T', ' ')
        kind = 'ссылки vless (вручную)' if sb.get('type') == 'file' else 'подписка по ссылке, обновляется раз в 12 ч'
        line += f'\n      {kind}' + (f', обновлена {h(upd)}' if upd and sb.get('type') != 'file' else '')
        if sb.get('prefix'):
            line += f'\n      серверы с приставкой <code>{h(sb["prefix"].strip())}</code>'
    return line


def mask_url(u):
    if not u:
        return '—'
    m = re.match(r'^(https?://[^/]+/)(.*)$', u)
    if not m:
        return u[:12] + '…'
    tail = m.group(2)
    return m.group(1) + (tail[:3] + '…' + tail[-3:] if len(tail) > 8 else '…')


def scr_subs(uid, note=''):
    lines = ['📦 <b>Подписки VPN</b>', '']
    for sb in subs():
        lines.append(sub_summary(sb, full=True))
    lines += ['', 'Серверы всех подписок участвуют в общем автовыборе. Если у одного поставщика всё упадёт, '
                  'mihomo переключится на серверы другого.']
    if note:
        lines += ['', note]
    kb = [[btn(f'📦 {x["name"]}'[:40], f'sub:v:{x["id"]}')] for x in subs()]
    kb.append([btn('➕ Добавить подписку', 'sub:a')])
    kb.append([btn('⬅️ Управление', 'manage'), btn('🏠 Меню', 'menu')])
    return '\n'.join(lines), kb


def scr_sub(uid, pid, note=''):
    sb = sub_by_id(pid)
    if not sb:
        return scr_subs(uid, '⚠️ Подписка не найдена')
    lines = [sub_summary(sb, full=True), '',
             f'Ссылка: <code>{h(mask_url(sb.get("url")))}</code>' if sb.get('type') != 'file' else 'Ссылка: нет']
    if note:
        lines += ['', note]
    kb = [[btn('🔑 Заменить ссылку', f'sub:r:{pid}'), btn('✏️ Переименовать', f'sub:n:{pid}')]]
    if sb.get('type') != 'file':
        kb.append([btn('🔄 Обновить сейчас', f'sub:u:{pid}')])
    if len(subs()) > 1:
        kb.append([btn('🗑 Удалить', f'sub:d:{pid}')])
    kb.append([btn('⬅️ Подписки', 'subs')])
    return '\n'.join(lines), kb


def vless_to_proxy(link):
    u = urllib.parse.urlsplit(link.strip())
    if u.scheme != 'vless' or not u.hostname:
        return None
    qs = {k: v[0] for k, v in urllib.parse.parse_qs(u.query).items()}
    p = {'name': urllib.parse.unquote(u.fragment) or f'{u.hostname}:{u.port}', 'type': 'vless',
         'server': u.hostname, 'port': int(u.port or 443), 'uuid': urllib.parse.unquote(u.username or ''),
         'udp': True, 'network': qs.get('type', 'tcp')}
    sec = qs.get('security', 'none')
    if sec in ('tls', 'reality'):
        p['tls'] = True
        if qs.get('sni'):
            p['servername'] = qs['sni']
        if qs.get('fp'):
            p['client-fingerprint'] = qs['fp']
    if sec == 'reality':
        # Xray ≥ 26.9.8 пускает только клиентов, которые предлагают ключ X25519MLKEM768 (mihomo ≥ 1.19.9 умеет)
        p['reality-opts'] = {'public-key': qs.get('pbk', ''), 'short-id': qs.get('sid', ''),
                             'support-x25519mlkem768': True}
        p.setdefault('client-fingerprint', 'chrome')
    if qs.get('flow'):
        p['flow'] = qs['flow']
    if p['network'] == 'ws':
        p['ws-opts'] = {'path': qs.get('path', '/')}
        if qs.get('host'):
            p['ws-opts']['headers'] = {'Host': qs['host']}
    if p['network'] == 'grpc':
        p['grpc-opts'] = {'grpc-service-name': qs.get('serviceName', '')}
    return p


LINK_SCHEMES = ('vless://', 'anytls://', 'trojan://', 'hysteria2://', 'hy2://')


def _qs_name(link):
    u = urllib.parse.urlsplit(link.strip())
    qs = {k: v[0] for k, v in urllib.parse.parse_qs(u.query).items()}
    return u, qs, urllib.parse.unquote(u.fragment) or f'{u.hostname}:{u.port}'


def _tls_common(p, qs, sni_key='sni'):
    if qs.get(sni_key) or qs.get('peer'):
        p['sni'] = qs.get(sni_key) or qs['peer']
    if qs.get('insecure') in ('1', 'true') or qs.get('allowInsecure') in ('1', 'true'):
        p['skip-cert-verify'] = True
    if qs.get('pin'):                               # отпечаток сертификата (SHA-256): самоподписанный, но проверенный
        p['fingerprint'] = qs['pin'].replace(':', '').lower()
        p.pop('skip-cert-verify', None)
    if qs.get('alpn'):
        p['alpn'] = qs['alpn'].split(',')
    return p


def link_to_proxy(link):
    """Ссылка любого поддерживаемого вида → прокси mihomo (None — не разобрать)."""
    s = link.strip()
    if s.startswith('vless://'):
        return vless_to_proxy(s)
    try:
        u, qs, name = _qs_name(s)
        if not u.hostname or not u.port:
            return None
        pw = urllib.parse.unquote(u.username or '')
        if u.scheme == 'anytls' and pw:
            p = {'name': name, 'type': 'anytls', 'server': u.hostname, 'port': int(u.port), 'password': pw,
                 'udp': True, 'client-fingerprint': qs.get('fp', 'chrome')}
            return _tls_common(p, qs)
        if u.scheme == 'trojan' and pw:
            p = {'name': name, 'type': 'trojan', 'server': u.hostname, 'port': int(u.port), 'password': pw,
                 'udp': True, 'network': qs.get('type', 'tcp')}
            if qs.get('fp'):
                p['client-fingerprint'] = qs['fp']
            if p['network'] == 'ws':
                p['ws-opts'] = {'path': qs.get('path', '/')}
                if qs.get('host'):
                    p['ws-opts']['headers'] = {'Host': qs['host']}
            if p['network'] == 'grpc':
                p['grpc-opts'] = {'grpc-service-name': qs.get('serviceName', '')}
            return _tls_common(p, qs)
        if u.scheme in ('hysteria2', 'hy2') and pw:
            p = {'name': name, 'type': 'hysteria2', 'server': u.hostname, 'port': int(u.port), 'password': pw}
            if qs.get('obfs'):
                p['obfs'] = qs['obfs']
                p['obfs-password'] = qs.get('obfs-password', '')
            return _tls_common(p, qs)
    except (ValueError, TypeError):
        return None
    return None


def proxy_proto(p):
    """Протокол сервера для сводок: VLESS, AnyTLS, Trojan, Hysteria2…"""
    t = str((p or {}).get('type', '')).lower()
    return {'vless': 'VLESS', 'anytls': 'AnyTLS', 'trojan': 'Trojan', 'hysteria2': 'Hysteria2', 'tuic': 'TUIC',
            'ss': 'Shadowsocks', 'shadowsocks': 'Shadowsocks', 'vmess': 'VMess', 'wireguard': 'WireGuard'}.get(t, t or '?')


def mlkem_migrate():
    """Подписки из ссылок vless://, сохранённые до 2.4.1: добавить support-x25519mlkem768, без перезапуска mihomo."""
    for sb in list(subs()):
        if sb.get('type') != 'file':
            continue
        path = os.path.join(PROV_DIR, f'{sb["id"]}.yaml')
        try:
            lines = open(path, encoding='utf-8').read().splitlines()
        except OSError:
            continue
        out, changed = [], False
        for line in lines:
            m = re.match(r'^(\s*-\s*)(\{.*\})\s*$', line)
            if m:
                try:
                    pr = json.loads(m.group(2))
                except ValueError:
                    pr = None
                ro = (pr or {}).get('reality-opts')
                if isinstance(ro, dict) and not ro.get('support-x25519mlkem768'):
                    ro['support-x25519mlkem768'] = True
                    line = m.group(1) + json.dumps(pr, ensure_ascii=False)
                    changed = True
            out.append(line)
        if not changed:
            continue
        with open(path + '.tmp', 'w', encoding='utf-8') as f:
            f.write('\n'.join(out) + '\n')
        os.chmod(path + '.tmp', 0o600)
        os.replace(path + '.tmp', path)
        log('подписка', sb['name'], ': добавлен support-x25519mlkem768')
        threading.Thread(target=provider_reload, args=(sb['id'],), daemon=True).start()


def provider_reload(pid, tries=10):
    """Перечитать файл подписки в mihomo; при запуске шлюза mihomo может ещё не отвечать — повторяем."""
    for _ in range(tries):
        try:
            api(f'/providers/proxies/{pid}', 'PUT', timeout=40)
            return True
        except Exception:
            time.sleep(15)
    log('подписка', pid, ': mihomo не перечитал файл, перечитает при следующем запуске')
    return False


def sub_names(text):
    t = '\n' + text
    if '\nproxies:' in t:
        body = re.split(r'\n[A-Za-z][\w-]*:', t.split('\nproxies:', 1)[1], maxsplit=1)[0]
        names = []
        for m in re.finditer(r'^\s*-\s*(?:\{\s*)?["\']?name["\']?\s*:\s*(.+?)\s*$', body, re.M):
            n = m.group(1).rstrip(',}').strip()
            if len(n) >= 2 and n[0] == n[-1] and n[0] in '"\'':
                n = n[1:-1]
            names.append(n)
        return names
    raw = text.strip()
    if not any(k in raw for k in LINK_SCHEMES):
        try:
            import base64
            raw = base64.b64decode(raw + '=' * (-len(raw) % 4)).decode('utf-8', 'ignore')
        except Exception:
            return []
    return [p['name'] for p in map(link_to_proxy, re.split(r'\s+', raw)) if p]


def fetch_subscription(url):
    """Скачивает подписку так же, как это делает приложение. → (ua, содержимое, имена) или ошибка."""
    last = 'нет ответа'
    hdr = device_headers()
    for ua in SUB_UAS:
        for attempt in range(3):
            code, data = None, b''
            for opener in (direct_opener, proxy_opener):
                try:
                    req = urllib.request.Request(url, headers=dict(hdr, **{'User-Agent': ua}))
                    with opener.open(req, timeout=30) as r:
                        code, data = r.status, r.read()
                    break
                except urllib.error.HTTPError as e:
                    code = e.code
                    break
                except Exception as e:
                    last = str(e)
            if code == 429:
                time.sleep(20)
                continue
            break
        if code != 200:
            last = f'HTTP {code}' if code else last
            continue
        text = data.decode('utf-8', 'ignore')
        names = sub_names(text)
        real = [n for n in names if not re.search(r'поддерживается|Превышено|устройств', n, re.I)]
        if real:
            return ua, text, real
        if any(re.search(r'Превышено|устройств', n, re.I) for n in names):
            raise RuntimeError('провайдер ответил «Превышено количество устройств». Удалите старое устройство '
                               'в боте или личном кабинете провайдера и попробуйте снова.')
        last = 'провайдер отдал заглушку «приложение не поддерживается»'
    raise RuntimeError(f'не удалось получить серверы: {last}')


def new_sub_id():
    used = {x['id'] for x in subs()}
    return next(f'sub{i}' for i in range(2, 100) if f'sub{i}' not in used)


def save_sub(pid, name, text, chat):
    """Проверяет ссылку (или ссылки vless://, anytls://, trojan://, hysteria2://) и применяет. pid=None — новая."""
    links = [x for x in re.split(r'\s+', text.strip()) if x.startswith(LINK_SCHEMES)]
    if links:
        proxies = [p for p in map(link_to_proxy, links) if p]
        if not proxies:
            raise RuntimeError('не нашёл корректных ссылок (vless://, anytls://, trojan://, hysteria2://)')
        content = 'proxies:\n' + ''.join(f'  - {json.dumps(p, ensure_ascii=False)}\n' for p in proxies)
        entry = {'type': 'file', 'url': '', 'ua': SUB_UAS[0]}
        names = [p['name'] for p in proxies]
    else:
        url = text.strip()
        if not re.match(r'^https?://\S+$', url):
            raise RuntimeError('нужна ссылка вида https://… или ссылки vless://, anytls://, trojan://, hysteria2://')
        ua, content, names = fetch_subscription(url)
        entry = {'type': 'http', 'url': url, 'ua': ua}
    v = vpn()
    with lock:
        if pid is None:
            pid = new_sub_id()
            entry.update(id=pid, name=name, prefix=f'[{name}] ')
            state['subs'].append(entry)
        else:
            sb = sub_by_id(pid)
            sb.update(entry)
        save_state()
    os.makedirs(PROV_DIR, exist_ok=True)
    path = os.path.join(PROV_DIR, f'{pid}.yaml')
    if not content.lstrip().startswith('proxies:') and '\nproxies:' not in content:
        content = 'proxies:\n' + ''.join(f'  - {json.dumps(p, ensure_ascii=False)}\n'
                                          for p in map(link_to_proxy, re.split(r'\s+', content)) if p)
    with open(path, 'w', encoding='utf-8') as f:
        f.write(content)
    os.chmod(path, 0o600)
    apply_vpn_config(v)
    return pid, len(names)


def rename_sub(pid, new):
    sb = sub_by_id(pid)
    old_pref = sb.get('prefix', '')
    v = vpn()
    with lock:
        sb['name'] = new
        if sb['id'] != subs()[0]['id'] or old_pref:
            sb['prefix'] = f'[{new}] '
            for key in ('excluded', 'priority'):
                v[key] = [sb['prefix'] + n[len(old_pref):] if old_pref and n.startswith(old_pref) else n
                          for n in v.get(key, [])]
        save_state()
    if sb.get('prefix') != old_pref:
        apply_vpn_config(v)


def handle_sub(uid, data, chat, mid):
    parts = data.split(':')
    act, pid = parts[1], (parts[2] if len(parts) > 2 else None)
    who = admin_name(uid)
    if act == 'v':
        return scr_sub(uid, pid)
    if act == 'a':
        awaiting[uid] = ('sub_name', None)
        return ('➕ <b>Новая подписка</b>\n\nКак назвать поставщика? Это имя станет приставкой к его серверам, '
                'например <code>Lumpen</code> → «[Lumpen] 🇳🇱 Нидерланды».\n\nОтмена: /cancel',
                [[btn('✖️ Отмена', 'subs')]])
    sb = sub_by_id(pid)
    if not sb:
        return scr_subs(uid, '⚠️ Подписка не найдена')
    if act == 'r':
        awaiting[uid] = ('sub_url', {'id': pid, 'name': sb['name']})
        return (f'🔑 <b>Новая ссылка для «{h(sb["name"])}»</b>\n\nОтправьте ссылку на подписку (https://…) или '
                'одну-несколько ссылок vless://. Сообщение со ссылкой я сразу удалю из чата.\n\nОтмена: /cancel',
                [[btn('✖️ Отмена', f'sub:v:{pid}')]])
    if act == 'n':
        awaiting[uid] = ('sub_rename', pid)
        return (f'✏️ Новое имя для «{h(sb["name"])}»?\n\nОтмена: /cancel', [[btn('✖️ Отмена', f'sub:v:{pid}')]])
    if act == 'u':
        edit(chat, mid, '🔄 Обновляю…')
        try:
            api(f'/providers/proxies/{pid}', 'PUT', timeout=40)
            return scr_sub(uid, pid, '✅ Обновлено')
        except Exception as e:
            return scr_sub(uid, pid, f'🔴 {h(str(e))[:200]}')
    if act == 'd':
        return (f'🗑 Удалить подписку <b>{h(sb["name"])}</b>? Её серверы пропадут из списка, VPN на 5–10 секунд прервётся.',
                [[btn('✅ Удалить', f'sub:dd:{pid}'), btn('✖️ Отмена', f'sub:v:{pid}')]])
    if act == 'dd' and len(subs()) > 1:
        edit(chat, mid, '⏳ Удаляю и применяю…')
        try:
            err = delete_sub(pid, who)
        except Exception as e:
            return scr_subs(uid, f'🔴 {h(str(e))[:300]}')
        with lock:
            for x in vps_all().values():
                if x.get('sub') == pid:
                    x['sub'] = None
            save_state()
        return scr_subs(uid, f'🔴 {h(err)}' if err else f'🗑 Подписка «{h(sb["name"])}» удалена')
    return scr_subs(uid)


def handle_sub_input(uid, chat, m, kind, wdata, text):
    if kind == 'sub_name':
        name = re.sub(r'[\[\]\'"]', '', text.strip())[:20]
        if not name:
            send(chat, 'Имя не может быть пустым. Ещё раз или /cancel.')
            return
        if any(x['name'].lower() == name.lower() for x in subs()):
            send(chat, 'Подписка с таким именем уже есть. Другое имя или /cancel.')
            return
        awaiting[uid] = ('sub_url', {'id': None, 'name': name})
        send(chat, f'🔑 <b>Подписка «{h(name)}»</b>\n\nОтправьте ссылку на подписку (https://…) или ссылки vless://. '
                   'Сообщение со ссылкой я сразу удалю из чата.\n\nОтмена: /cancel')
        return
    if kind == 'sub_rename':
        name = re.sub(r'[\[\]\'"]', '', text.strip())[:20]
        if not name:
            send(chat, 'Имя не может быть пустым. Ещё раз или /cancel.')
            return
        awaiting.pop(uid, None)
        try:
            rename_sub(wdata, name)
            t, kb = scr_sub(uid, wdata, '✅ Переименовано')
        except Exception as e:
            t, kb = scr_sub(uid, wdata, f'🔴 {h(str(e))[:300]}')
        send(chat, t, kb)
        return
    # sub_url
    tg('deleteMessage', chat_id=chat, message_id=m['message_id'])
    awaiting.pop(uid, None)
    r = send(chat, '⏳ Проверяю подписку и применяю настройки (до минуты)…')
    try:
        pid, n = save_sub(wdata['id'], wdata['name'], text, chat)
        add_event(f'{admin_name(uid)}: подписка «{wdata["name"]}» ' + ('добавлена' if wdata['id'] is None else 'заменена'))
        t, kb = scr_sub(uid, pid, f'✅ Готово: серверов {n}. Они уже участвуют в автовыборе.')
    except Exception as e:
        back = wdata['id']
        t, kb = (scr_sub(uid, back, f'🔴 {h(str(e))[:400]}') if back else scr_subs(uid, f'🔴 {h(str(e))[:400]}'))
    if r:
        edit(chat, r['message_id'], t, kb)
    else:
        send(chat, t, kb)


# ---------------- свои серверы VLESS: развёртывание и управление по SSH ----------------
SSH_DIR = '/var/lib/vpnbot/ssh'
SSH_KEY = os.path.join(SSH_DIR, 'id_ed25519')
SSH_KNOWN = os.path.join(SSH_DIR, 'known_hosts')
VLESS_SCRIPT = '/usr/local/lib/vpngw/install-vless.sh'
REMOTE_SCRIPT = '/usr/local/sbin/vpngw-vless'
SUDOERS_FILE = '/etc/sudoers.d/zzz-vpngw-bot'   # последним: более поздние правила sudo главнее
BAD_GL = {'RU': 'Россия', 'BY': 'Беларусь', 'IR': 'Иран', 'CN': 'Китай', 'KP': 'КНДР', 'SY': 'Сирия', 'CU': 'Куба'}
CHROME_UA = ('Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) '
             'Chrome/131.0.0.0 Safari/537.36')
VS_BUSY = set()
VS_STEPS = [('ssh', 'Подключение по SSH'), ('key', 'Ключ бота на сервере'), ('sudo', 'Права администратора'),
            ('sys', 'Проверка системы'), ('xray', 'Установка Xray и подбор маскировки (1–3 мин)'),
            ('ru', 'Доступность порта из России'), ('vless', 'Проверка VLESS и страны для Google'),
            ('add', 'Добавление в шлюз (VPN прервётся на 5–10 с)')]


class VsError(Exception):
    def __init__(self, msg, data=None):
        super().__init__(msg)
        self.data = data or {}


def vps_all():
    with lock:
        return state.setdefault('vps', {})


def vps_by_host(host, port):
    return next((k for k, x in vps_all().items() if x['host'] == host and int(x['port']) == int(port)), None)


def flag(cc):
    return ''.join(chr(0x1F1E6 + ord(c) - 65) for c in cc) if cc and re.match(r'^[A-Z]{2}$', cc) else ''


def ssh_ensure_key():
    os.makedirs(SSH_DIR, mode=0o700, exist_ok=True)
    os.chmod(SSH_DIR, 0o700)
    if not os.path.exists(SSH_KEY + '.pub'):
        try:
            r = run(['ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-C', f'vpn-gateway-bot@{platform.node()}',
                     '-f', SSH_KEY], 30)
        except FileNotFoundError:
            raise RuntimeError('на шлюзе нет программ SSH — установите: <code>sudo apt install -y openssh-client</code>')
        if r.returncode != 0 or not os.path.exists(SSH_KEY + '.pub'):
            raise RuntimeError('не удалось создать SSH-ключ бота: ' + (r.stderr or r.stdout)[-200:])
    askpass = os.path.join(SSH_DIR, 'askpass')
    if not os.path.exists(askpass):
        with open(askpass, 'w') as f:
            f.write('#!/bin/sh\nprintf \'%s\\n\' "$VPNGW_SSH_SECRET"\n')
        os.chmod(askpass, 0o700)
    return open(SSH_KEY + '.pub').read().strip()


def ssh_argv(vs, auth=None, known=None, strict='yes'):
    """Команда ssh. auth=None — ключ бота; {'pw': пароль} — вход по паролю; {'key': файл} — ключ владельца."""
    argv = ['ssh', '-F', '/dev/null', '-p', str(vs.get('port') or 22), '-o', 'ConnectTimeout=15',
            '-o', 'ServerAliveInterval=15', '-o', 'ServerAliveCountMax=4', '-o', f'UserKnownHostsFile={known or SSH_KNOWN}',
            '-o', 'GlobalKnownHostsFile=/dev/null', '-o', f'StrictHostKeyChecking={strict}', '-o', 'LogLevel=ERROR',
            '-o', 'UpdateHostKeys=no']
    env = {k: val for k, val in os.environ.items() if not k.startswith(('SSH_', 'DISPLAY'))}
    if auth and auth.get('pw') is not None:
        argv += ['-o', 'PubkeyAuthentication=no', '-o', 'PreferredAuthentications=password,keyboard-interactive',
                 '-o', 'NumberOfPasswordPrompts=1']
        env.update(SSH_ASKPASS=os.path.join(SSH_DIR, 'askpass'), SSH_ASKPASS_REQUIRE='force', DISPLAY=':0',
                   VPNGW_SSH_SECRET=auth['pw'])
    else:
        argv += ['-o', 'BatchMode=yes', '-o', 'IdentitiesOnly=yes', '-o', 'PasswordAuthentication=no',
                 '-o', 'KbdInteractiveAuthentication=no', '-i', (auth or {}).get('key') or SSH_KEY]
    argv.append(f'{vs["user"]}@{vs["host"]}')
    return argv, env


def ssh_exec(vs, command, auth=None, inp=None, timeout=90, on_line=None, **kw):
    """Выполняет команду на сервере → (код, stdout, stderr). on_line — вызывается на каждую строку вывода."""
    argv, env = ssh_argv(vs, auth, **kw)
    try:
        p = subprocess.Popen(argv + [command], stdin=subprocess.PIPE if inp is not None else subprocess.DEVNULL,
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env,
                             start_new_session=True)
    except FileNotFoundError:
        raise RuntimeError('на шлюзе нет программы ssh — установите: sudo apt install -y openssh-client')
    err_buf = []
    t_err = threading.Thread(target=lambda: err_buf.append(p.stderr.read()), daemon=True)
    t_err.start()
    if inp is not None:
        try:
            p.stdin.write(inp)
            p.stdin.close()
        except (BrokenPipeError, OSError):
            pass
    out = []
    killed = []
    timer = threading.Timer(timeout, lambda: (killed.append(1), p.kill()))
    timer.start()
    try:
        for line in p.stdout:
            out.append(line)
            if on_line:
                try:
                    on_line(line.rstrip('\n'))
                except Exception:
                    pass
        p.wait()
    finally:
        timer.cancel()
    t_err.join(5)
    if killed:
        return 124, ''.join(out), 'timeout'
    return p.returncode, ''.join(out), ''.join(err_buf)


def ssh_err(err):
    e = (err or '').strip()
    for pat, txt in [
            ('HOST IDENTIFICATION HAS CHANGED', 'ключ сервера изменился (сервер переустановлен?). Если это ожидаемо, '
                                                'удалите сервер из бота и разверните заново'),
            ('Host key verification failed', 'ключ сервера не совпадает с сохранённым'),
            ('Permission denied', 'неверный пароль или ключ (или вход этому пользователю запрещён)'),
            ('Too many authentication failures', 'слишком много попыток входа — подождите и попробуйте снова'),
            ('Connection refused', 'порт SSH закрыт — соединение отклонено'),
            ('timed out', 'сервер не отвечает — проверьте IP-адрес и порт SSH'),
            ('Could not resolve', 'не удалось найти сервер по этому имени'),
            ('No route to host', 'нет маршрута до сервера'),
            ('Connection closed', 'сервер закрыл соединение'),
            ('Connection reset', 'соединение сброшено'),
            ('timeout', 'операция не уложилась по времени')]:
        if pat.lower() in e.lower():
            return txt
    return e.splitlines()[-1][:200] if e else 'неизвестная ошибка SSH'


def kh_pattern(host, port):
    return host if int(port) == 22 else f'[{host}]:{port}'


def kh_lines():
    try:
        return [x for x in open(SSH_KNOWN).read().splitlines() if x.strip()]
    except OSError:
        return []


def kh_set(host, port, lines):
    pat = kh_pattern(host, port)
    keep = [x for x in kh_lines() if x.split(' ', 1)[0] != pat]
    with open(SSH_KNOWN, 'w') as f:
        f.write('\n'.join(keep + list(lines)) + '\n')
    os.chmod(SSH_KNOWN, 0o600)


def kh_known(host, port):
    pat = kh_pattern(host, port)
    return [x for x in kh_lines() if x.split(' ', 1)[0] == pat]


def ssh_fp(line):
    typ, b64 = line.split()[1:3]
    digest = hashlib.sha256(base64.b64decode(b64)).digest()
    return typ, 'SHA256:' + base64.b64encode(digest).decode().rstrip('=')


def ssh_scan(host, port):
    """Получает ключ сервера (без входа) → строки для known_hosts."""
    ssh_ensure_key()
    tmp = os.path.join(SSH_DIR, f'scan-{uuid.uuid4().hex}')
    try:
        _, _, err = ssh_exec({'host': host, 'port': port, 'user': 'vpngw-check'}, 'true', known=tmp,
                             strict='accept-new', timeout=40)
        lines = [x for x in open(tmp).read().splitlines() if x.strip()] if os.path.exists(tmp) else []
    finally:
        if os.path.exists(tmp):
            os.remove(tmp)
    if not lines:
        raise RuntimeError(ssh_err(err))
    return lines


def as_root(vs, cmd):
    return cmd if vs['user'] == 'root' else 'sudo -n sh -c ' + shlex.quote(cmd)


def vs_script_text():
    try:
        return open(VLESS_SCRIPT, encoding='utf-8').read()
    except OSError:
        return fetch(raw_url('server/install-vless.sh'))


def parse_marks(out):
    data = {}
    for line in out.splitlines():
        if line.startswith('@@'):
            k, _, val = line[2:].partition(' ')
            if k in ('STEP', 'SNI_SKIP', 'SNI_FAIL', 'CAND'):
                data.setdefault(k, []).append(val)
            else:
                data[k] = val
    return data


def vs_call(vs, mode, env=None, timeout=900, on_step=None):
    """Загружает на сервер скрипт install-vless.sh и запускает его с правами root."""
    up = (f'mkdir -p /usr/local/sbin && cat > {REMOTE_SCRIPT}.new && chmod 700 {REMOTE_SCRIPT}.new '
          f'&& mv -f {REMOTE_SCRIPT}.new {REMOTE_SCRIPT}')
    rc, _, err = ssh_exec(vs, as_root(vs, up), inp=vs_script_text(), timeout=90)
    if rc != 0:
        raise VsError('не удалось загрузить скрипт на сервер: ' + ssh_err(err))
    envs = ' '.join(f'{k}={shlex.quote(str(val))}' for k, val in (env or {}).items())
    cmd = f'env {envs} bash {REMOTE_SCRIPT} {mode} </dev/null'

    def line_cb(line):
        if on_step and line.startswith('@@STEP '):
            on_step(line[7:])
    rc, out, err = ssh_exec(vs, as_root(vs, cmd), timeout=timeout, on_line=line_cb)
    data = parse_marks(out)
    if rc != 0 or 'ERROR' in data or not ({'OK', 'EXISTING'} & set(data)):
        if data.get('ERROR'):
            msg = data['ERROR']
        elif rc == 255 or err.strip().lower().startswith(('ssh:', 'connection')):
            msg = ssh_err(err)
        elif 'sudo' in err and 'password' in err:
            msg = 'sudo требует пароль. Нажмите «➕ Развернуть сервер» ещё раз и войдите по паролю'
        else:
            msg = (err or out).strip()[-300:] or f'код выхода {rc}'
        raise VsError(msg, data)
    return data


def tcp_open(host, port, timeout=8, tries=3):
    for i in range(tries):
        try:
            socket.create_connection((host, int(port)), timeout).close()
            return True
        except OSError:
            if i < tries - 1:
                time.sleep(2)
    return False


def free_port():
    s = socket.socket()
    s.bind(('127.0.0.1', 0))
    p = s.getsockname()[1]
    s.close()
    return p


def mihomo_log_reason(path):
    """Последняя ошибка соединения из журнала временного mihomo: «dial tcp …: i/o timeout», «REALITY …» и т.п."""
    try:
        lines = open(path, encoding='utf-8', errors='ignore').read().splitlines()
    except OSError:
        return ''
    for line in reversed(lines):
        if re.search(r'level=(warning|error)|ERR|WRN', line) and re.search(r'dial|reality|connect|EOF|timeout|refused|reset|handshake', line, re.I):
            m = re.search(r'msg="(.*?)"\s*$', line) or re.search(r'(?:ERR|WRN)\]?\s*(.*)$', line)
            return (m.group(1) if m else line)[-220:]
    return ''


def vless_check(link, geo=True):
    """Проверяет ссылку vless через отдельный временный mihomo (основной VPN не трогается).
    → {'ok', 'ms', 'ip', 'gl', 'err'}. gl — страна, которую видит Google (по YouTube)."""
    p = link_to_proxy(link)
    if not p:
        return {'ok': False, 'err': 'некорректная ссылка'}
    p = dict(p, name='T')
    port = free_port()
    base = '/var/lib/vpnbot' if os.path.isdir('/var/lib/vpnbot') else None
    d = tempfile.mkdtemp(prefix='vless-check-', dir=base)
    with open(os.path.join(d, 'config.yaml'), 'w', encoding='utf-8') as f:
        f.write('\n'.join([f'mixed-port: {port}', 'bind-address: 127.0.0.1', 'allow-lan: false', 'mode: rule',
                           'log-level: warning', 'ipv6: false', 'proxies:', '  - ' + json.dumps(p, ensure_ascii=False),
                           'rules:', '  - MATCH,T', '']))
    binary = shutil.which('mihomo') or '/usr/bin/mihomo'
    res = {'ok': False}
    logf = open(os.path.join(d, 'log.txt'), 'w')
    try:
        proc = subprocess.Popen([binary, '-d', d], stdout=logf, stderr=subprocess.STDOUT)
    except FileNotFoundError:
        logf.close()
        shutil.rmtree(d, ignore_errors=True)
        return {'ok': False, 'err': 'не найден mihomo'}
    try:
        for _ in range(40):
            try:
                socket.create_connection(('127.0.0.1', port), 0.5).close()
                break
            except OSError:
                if proc.poll() is not None:
                    break
                time.sleep(0.25)
        purl = f'http://127.0.0.1:{port}'
        op = urllib.request.build_opener(urllib.request.ProxyHandler({'http': purl, 'https': purl}))
        best, err = None, ''
        for _ in range(3):
            t0 = time.time()
            try:
                with op.open(urllib.request.Request(TEST_URL, headers={'User-Agent': CHROME_UA}), timeout=12) as r:
                    r.read()
                    ok = r.status in (200, 204)
                if ok:
                    ms = int((time.time() - t0) * 1000)
                    best = ms if best is None else min(best, ms)
            except Exception as e:
                err = str(e)
        if best is None:
            res['err'] = err or 'нет ответа'
            why = mihomo_log_reason(os.path.join(d, 'log.txt'))
            if why:                        # настоящая причина — в журнале mihomo (EOF от urllib её прячет)
                res['err'] = why
            return res
        res.update(ok=True, ms=best)
        if geo:
            try:
                with op.open(urllib.request.Request('https://api.ipify.org', headers={'User-Agent': CHROME_UA}),
                             timeout=12) as r:
                    res['ip'] = r.read(64).decode().strip()
            except Exception:
                pass
            try:
                req = urllib.request.Request('https://www.youtube.com/?hl=en', headers={
                    'User-Agent': CHROME_UA, 'Cookie': 'SOCS=CAI', 'Accept-Language': 'en-US,en;q=0.9'})
                with op.open(req, timeout=15) as r:
                    page = r.read(1_500_000).decode('utf-8', 'ignore')
                m = (re.search(r'"INNERTUBE_CONTEXT_GL"\s*:\s*"([A-Z]{2})"', page)
                     or re.search(r'"GL"\s*:\s*"([A-Z]{2})"', page)
                     or re.search(r'"countryCode"\s*:\s*"([A-Z]{2})"', page))
                res['gl'] = m.group(1) if m else None
            except Exception:
                res['gl'] = None
        return res
    finally:
        proc.terminate()
        try:
            proc.wait(5)
        except Exception:
            proc.kill()
        logf.close()
        shutil.rmtree(d, ignore_errors=True)


def gl_text(gl):
    if not gl:
        return 'страну для Google определить не удалось'
    if gl in BAD_GL:
        return f'⚠️ Google считает сервер: {flag(gl)} {BAD_GL[gl]} — Gemini и часть сервисов Google могут не работать'
    return f'Google видит страну: {flag(gl)} {gl}'


def vs_link_host(text):
    return {p['server'] for p in map(vless_to_proxy, re.findall(r'vless://\S+', text or '')) if p}


def sub_for_host(host):
    """Подписка из ссылок vless, в которой есть сервер с этим адресом (например, добавленная вручную)."""
    for sb in subs():
        if sb.get('type') != 'file':
            continue
        try:
            txt = open(os.path.join(PROV_DIR, f'{sb["id"]}.yaml'), encoding='utf-8').read()
        except OSError:
            continue
        if re.search(r'"server":\s*"' + re.escape(host) + '"', txt):
            return sb['id']
    return None


def link_in_sub(pid, link):
    """Стоит ли в подписке шлюза именно эта ссылка: те же ключи, маска и порт."""
    p = vless_to_proxy(link) or {}
    try:
        cur = open(os.path.join(PROV_DIR, f'{pid}.yaml'), encoding='utf-8').read() if pid else ''
    except OSError:
        return False
    return (bool(p) and p.get('uuid', '-') in cur and (p.get('reality-opts') or {}).get('public-key', '-') in cur
            and f'"servername": {json.dumps(p.get("servername") or "-", ensure_ascii=False)}' in cur
            and re.search(r'"port":\s*' + str(p.get('port')) + r'\b', cur) is not None)


def anytls_in_sub(pid, link):
    """Стоит ли в подписке шлюза эта ссылка AnyTLS (тот же пароль, порт и отпечаток сертификата)."""
    p = link_to_proxy(link) or {}
    try:
        cur = open(os.path.join(PROV_DIR, f'{pid}.yaml'), encoding='utf-8').read() if pid else ''
    except OSError:
        return False
    return (p.get('type') == 'anytls' and json.dumps(p['password']) in cur
            and json.dumps(p.get('fingerprint', '-')) in cur and re.search(r'"port":\s*' + str(p['port']) + r'\b', cur) is not None)


def subs_with_host(host, skip=None):
    """Имена подписок шлюза со ссылками на этот сервер (кроме skip) — чтобы заметить дубли."""
    out = []
    for sb in subs():
        if sb['id'] == skip or sb.get('type') != 'file':
            continue
        try:
            txt = open(os.path.join(PROV_DIR, f'{sb["id"]}.yaml'), encoding='utf-8').read()
        except OSError:
            continue
        if re.search(r'"server":\s*"' + re.escape(host) + '"', txt):
            out.append(sb['name'])
    return out


def vs_attach(vid, link, gl=None):
    """Добавляет сервер в шлюз отдельной подпиской (или обновляет ссылку в существующей)."""
    x = vps_all()[vid]
    pid = x.get('sub') if sub_by_id(x.get('sub') or '') else sub_for_host(x['host'])
    at = (x.get('anytls') or {}).get('link') or ''
    same = link_in_sub(pid, link) and (not at or anytls_in_sub(pid, at))
    link = link + ('\n' + at if at else '')     # запасной протокол того же сервера — в ту же подписку
    if pid and same:
        pass                            # ссылка уже стоит в шлюзе — лишний раз VPN не перезапускаем
    elif pid:
        save_sub(pid, sub_by_id(pid)['name'], link, None)
    else:
        base = f'Свой {flag(gl)}'.strip() if gl and gl not in BAD_GL else 'Свой'
        name, i = base, 2
        while any(s['name'].lower() == name.lower() for s in subs()):
            name, i = f'{base} {i}', i + 1
        pid, _ = save_sub(None, name, link, None)
    with lock:
        x['sub'] = pid
        save_state()
    return pid


def delete_sub(pid, who):
    sb = sub_by_id(pid)
    if not sb or len(subs()) < 2:
        return 'нельзя удалить последнюю подписку'
    v = vpn()
    with lock:
        state['subs'] = [x for x in subs() if x['id'] != pid]
        v['svc'] = {k: x for k, x in (v.get('svc') or {}).items() if x != pid}
        pref = sb.get('prefix')
        if pref:
            for key in ('excluded', 'priority'):
                v[key] = [n for n in v.get(key, []) if not n.startswith(pref)]
        save_state()
    apply_vpn_config(v)
    try:
        os.remove(os.path.join(PROV_DIR, f'{pid}.yaml'))
    except OSError:
        pass
    add_event(f'{who} удалил подписку «{sb["name"]}»')
    return None


class Progress:
    def __init__(self, chat, mid, title, steps):
        self.chat, self.mid, self.title = chat, mid, title
        self.order = [k for k, _ in steps]
        self.label = dict(steps)
        self.st = {k: ['▫️', ''] for k in self.order}
        self.last = 0

    def text(self, tail=''):
        lines = [self.title, '']
        for k in self.order:
            icon, note = self.st[k]
            lines.append(f'{icon} {self.label[k]}' + (f' — {note}' if note else ''))
        return '\n'.join(lines) + (f'\n\n{tail}' if tail else '')

    def set(self, key, icon, note='', force=True):
        self.st[key] = [icon, note]
        if force or time.time() - self.last > 3:
            self.last = time.time()
            if self.mid:
                edit(self.chat, self.mid, self.text())


PROBE = ('echo "@@UID $(id -u)"; echo "@@ARCH $(uname -m)"; '
         '( . /etc/os-release 2>/dev/null; echo "@@OS $ID|$ID_LIKE|$PRETTY_NAME" ); '
         'echo "@@DISK $(df -Pk / | awk \'NR==2{print $4}\')"; '
         'command -v systemctl >/dev/null && echo "@@SYSTEMD 1"; command -v sudo >/dev/null && echo "@@SUDO 1"; '
         'echo "@@HOST $(hostname)"; echo "@@OK"')


def vs_deploy(uid, chat, mid, ctx):
    """Мастер: подключение → ключ бота → sudo → проверка системы → установка → проверки → подписка."""
    host, port, user = ctx['host'], int(ctx['port']), ctx['user']
    auth = ctx.pop('auth', None) or {}
    pw = auth.get('pw')
    vs = {'host': host, 'port': port, 'user': user}
    pr = Progress(chat, mid, f'🛰 <b>Развёртывание сервера {h(host)}</b>', VS_STEPS)
    vid = None
    busy_key = (host, port)
    back_kb = [[btn('🛰 Свои серверы', 'vs'), btn('🏠 Меню', 'menu')]]

    def fail(step, msg, extra=''):
        pr.set(step, '🔴', '', force=False)
        text = pr.text(f'🔴 <b>{h(msg)}</b>' + (f'\n\n{extra}' if extra else ''))
        kb = ([[btn('🛰 Открыть сервер', f'vs:v:{vid}')]] if vid else []) + back_kb
        add_event(f'Развёртывание {host}: ошибка — {msg[:120]}')
        return text, kb

    if busy_key in VS_BUSY:
        return '⏳ С этим сервером уже идёт операция, дождитесь её окончания.', back_kb
    VS_BUSY.add(busy_key)
    try:
        if ctx.get('hk'):
            kh_set(host, port, ctx['hk'])
        # 1. вход
        pr.set('ssh', '⏳')
        rc, out, err = ssh_exec(vs, PROBE, auth=auth, timeout=60)
        info = parse_marks(out)
        if rc != 0 or 'OK' not in info:
            return fail('ssh', 'Не удалось войти: ' + ssh_err(err))
        os_id, os_like, os_name = (info.get('OS', '') + '||').split('|')[:3]
        pr.set('ssh', '✅', f'{user}, {os_name or os_id or "?"}')
        # 2. ключ бота
        pr.set('key', '⏳')
        pub = ssh_ensure_key()
        body = pub.split()[1]
        cmd = ('umask 077; mkdir -p ~/.ssh && touch ~/.ssh/authorized_keys && '
               f'(grep -qF {shlex.quote(body)} ~/.ssh/authorized_keys || printf "%s\\n" {shlex.quote(pub)} '
               '>> ~/.ssh/authorized_keys) && chmod 700 ~/.ssh && chmod 600 ~/.ssh/authorized_keys && echo @@OK')
        rc, out, err = ssh_exec(vs, cmd, auth=auth, timeout=60)
        if '@@OK' not in out:
            return fail('key', 'Не удалось добавить ключ: ' + ssh_err(err))
        rc, out, err = ssh_exec(vs, 'echo @@OK', timeout=40)
        if '@@OK' not in out:
            return fail('key', 'Ключ добавлен, но вход по нему не работает: ' + ssh_err(err),
                        'Возможно, на сервере выключен вход по ключам (PubkeyAuthentication no).')
        with lock:
            vid = vps_by_host(host, port)
            if not vid:
                used = set(vps_all())
                vid = next(f'vps{i}' for i in range(1, 1000) if f'vps{i}' not in used)
                vps_all()[vid] = {'host': host, 'port': port, 'created': time.time()}
            x = vps_all()[vid]
            x.update(user=user, name=(info.get('HOST') or host)[:40], os=os_name[:60])
            save_state()
        pr.set('key', '✅', 'дальше бот входит по ключу, пароль не сохраняется')
        add_event(f'{admin_name(uid)}: бот получил доступ к серверу {host}')
        # 3. sudo
        if info.get('UID') == '0':
            pr.set('sudo', '✅', 'root')
        else:
            pr.set('sudo', '⏳')
            if not info.get('SUDO'):
                return fail('sudo', 'На сервере нет sudo, а пользователь не root',
                            'Разверните заново, войдя под root.')
            rc, out, _ = ssh_exec(vs, 'sudo -n true && echo @@OK', timeout=40)
            if '@@OK' not in out:
                if pw is None:
                    return fail('sudo', 'sudo требует пароль',
                                'Нажмите «➕ Развернуть сервер» ещё раз и войдите по паролю — бот один раз '
                                'настроит для себя sudo без пароля.')
                line = f'{user} ALL=(ALL) NOPASSWD:ALL'
                inner = (f"printf '%s\\n' {shlex.quote(line)} > {SUDOERS_FILE}.tmp && chmod 440 {SUDOERS_FILE}.tmp "
                         f"&& visudo -cf {SUDOERS_FILE}.tmp >/dev/null && mv -f {SUDOERS_FILE}.tmp {SUDOERS_FILE} "
                         f"&& echo @@OK")
                ssh_exec(vs, "sudo -S -p '' sh -c " + shlex.quote(inner), inp=pw + '\n', timeout=60)
                rc, out, _ = ssh_exec(vs, 'sudo -n true && echo @@OK', timeout=40)
                if '@@OK' not in out:
                    return fail('sudo', 'Не удалось настроить sudo: пароль не подошёл или у пользователя нет прав')
            pr.set('sudo', '✅', f'sudo для {user}')
        pw = None
        # 4. система
        pr.set('sys', '⏳')
        if os_id not in ('ubuntu', 'debian') and 'debian' not in os_like:
            return fail('sys', f'Система «{os_name or os_id}» не поддерживается',
                        'Скрипт рассчитан на Ubuntu и Debian.')
        if info.get('ARCH') not in ('x86_64', 'aarch64', 'armv7l'):
            return fail('sys', f'Архитектура {info.get("ARCH")} не поддерживается')
        if not info.get('SYSTEMD'):
            return fail('sys', 'На сервере нет systemd')
        try:
            free_mb = int(info.get('DISK', '0')) // 1024
        except ValueError:
            free_mb = 0
        if free_mb and free_mb < 300:
            return fail('sys', f'Мало места на диске: свободно {free_mb} МБ, нужно хотя бы 300 МБ')
        pr.set('sys', '✅', f'{info.get("ARCH")}, свободно {fmt_bytes(free_mb * 1024 * 1024)}')
        # 5. установка
        pr.set('xray', '⏳')
        env = {'ADDR': host, 'NAME': re.sub(r'[^A-Za-z0-9._-]+', '-', x['name'])[:40] or 'vpn'}
        if ctx.get('env'):
            env.update(ctx['env'])
        try:
            data = vs_call(vs, 'install', env, timeout=1500,
                           on_step=lambda s: pr.set('xray', '⏳', h(s), force=False))
        except VsError as e:
            if 'FOREIGN' in e.data:
                return fail('xray', 'На сервере уже есть Xray с другими настройками',
                            'Похоже, там стоит панель (например, 3x-ui) или ручная настройка. Бот не стал её '
                            'перезаписывать. Если она не нужна, удалите её на сервере и запустите установку '
                            'снова кнопкой «🚀 Установить VLESS».')
            return fail('xray', str(e))
        link = data.get('LINK', '')
        with lock:
            x['vless'] = {'port': int(data.get('PORT') or 0), 'sni': data.get('SNI', ''), 'ver': data.get('VER', ''),
                          'ts': time.time()}
            save_state()
        pr.set('xray', '✅', ('уже был установлен — подключаю, ' if 'EXISTING' in data else '')
               + f'порт {data.get("PORT")}, маскировка {h(data.get("SNI", ""))}')
        # 6. доступность из России
        pr.set('ru', '⏳')
        vport = int(data.get('PORT') or 0)
        if not tcp_open(host, vport):
            return fail('ru', f'С шлюза (из России) порт {vport} недоступен',
                        f'На сервере всё работает, значит порт закрыт снаружи. Откройте TCP {vport} во внешнем '
                        'файрволе в панели хостинга и нажмите «🔄 Проверить» на экране сервера. Если порт открыт, '
                        'его может блокировать провайдер — тогда помогут «🎭 Другая маскировка» или другой порт.')
        pr.set('ru', '✅', f'порт {vport} открыт')
        # 7. VLESS через ТСПУ и страна для Google
        pr.set('vless', '⏳')
        chk = vless_check(link)
        if not chk.get('ok'):
            return fail('vless', 'Порт открыт, но VLESS через него не работает: ' + h(chk.get('err', ''))[:150],
                        'Скорее всего, провайдер режет такую маскировку. Попробуйте «🎭 Другая маскировка» '
                        'на экране сервера.')
        with lock:
            x['last'] = dict(chk, ts=time.time(), xray='active')
            save_state()
        pr.set('vless', '✅', f'{chk["ms"]} мс, ' + gl_text(chk.get('gl')))
        if ctx.get('no_attach'):              # установщик шлюза: ссылку он сам впишет в подписку
            ctx['link'] = link
            pr.set('add', '✅', 'ссылку подключит установщик')
            add_event(f'Установщик развернул VLESS на {host}')
            return pr.text('🎉 <b>Сервер готов.</b>'), []
        # 8. подписка
        pr.set('add', '⏳')
        try:
            pid = vs_attach(vid, link, chk.get('gl'))
        except Exception as e:
            return fail('add', f'Не удалось добавить в шлюз: {e}')
        pr.set('add', '✅', f'подписка «{h(sub_by_id(pid)["name"])}»')
        add_event(f'{admin_name(uid)} развернул VLESS на {host}')
        notify('actions', f'👤 {h(admin_name(uid))} развернул свой сервер VLESS {h(host)}', exclude=uid)
        tail = ('🎉 <b>Готово!</b> Серверы этой подписки уже участвуют в автовыборе.\n'
                'Пароль бот не сохранил — дальше он заходит на сервер по своему ключу.')
        if chk.get('gl') in BAD_GL:
            tail += '\n\n' + gl_text(chk['gl'])
        kb = []
        v = vpn()
        if (v.get('svc') or {}).get('google') != pid and chk.get('gl') not in BAD_GL:
            kb.append([btn('🎯 Google и Gemini через этот сервер', f'vs:goo:{vid}')])
        kb.append([btn('🛰 Открыть сервер', f'vs:v:{vid}'), btn('⚡ Тест скорости', 'speed')])
        kb.append([btn('🏠 Меню', 'menu')])
        return pr.text(tail), kb
    except VsError as e:
        return fail(next((k for k in pr.order if pr.st[k][0] == '⏳'), 'ssh'), str(e))
    except Exception as e:
        log('vs_deploy:', traceback.format_exc())
        return fail(next((k for k in pr.order if pr.st[k][0] == '⏳'), 'ssh'), f'Ошибка: {e}')
    finally:
        VS_BUSY.discard(busy_key)
        if auth.get('key') and os.path.exists(auth['key']):
            os.remove(auth['key'])
        auth.clear()


def vs_deploy_cli():
    """Установщик шлюза: развернуть свой VLESS-сервер, пока VPN ещё нет. Параметры — JSON в stdin
    {host, port, user, pw}. Ход — в терминал (stderr), итог — «@@LINK ссылка» или «@@ERROR текст» в stdout."""
    global CLI_NO_TG
    CLI_NO_TG = True
    load_state()
    req = json.loads(sys.stdin.readline() or '{}')
    host, port, user = req.get('host', '').strip(), int(req.get('port') or 22), (req.get('user') or 'root').strip()
    last = ['']
    tty = sys.stderr.isatty()

    def writer(ev):
        if ev.get('t') != 'screen':
            return
        txt = plain(ev.get('text', '')).strip()
        if txt and txt != last[0]:
            last[0] = txt
            sys.stderr.write(('\033[2J\033[H' if tty else '\n') + txt + '\n')
            sys.stderr.flush()
    cli_sink['w'] = writer
    try:
        hk = ssh_scan(host, port)
    except Exception as e:
        print('@@ERROR', f'сервер {host}:{port} не отвечает по SSH: {plain(str(e))}')
        return 1
    sys.stderr.write('Ключ сервера ' + ', '.join(' '.join(ssh_fp(x)) for x in hk) + '\n')
    ctx = {'host': host, 'port': port, 'user': user, 'hk': hk, 'no_attach': True,
           'auth': {'pw': req['pw']} if req.get('pw') else None}
    text, _ = vs_deploy(OWNER, CLI_CHAT, 1, ctx)
    sys.stderr.write(('\033[2J\033[H' if tty else '\n') + plain(text).strip() + '\n')
    if ctx.get('link'):
        print('@@LINK', ctx['link'])
        return 0
    err = [ln for ln in plain(text).splitlines() if ln.strip()]
    print('@@ERROR', ' '.join(err[-2:])[:400] if err else 'не удалось')
    return 1


def fmt_ago(ts):
    if not ts:
        return 'никогда'
    s = time.time() - ts
    if s < 90:
        return 'только что'
    if s < 3600:
        return f'{int(s // 60)} мин назад'
    if s < 86400:
        return f'{int(s // 3600)} ч назад'
    return time.strftime('%d.%m %H:%M', time.localtime(ts))


def scr_vs(uid, note=''):
    lst = vps_all()
    lines = ['🛰 <b>Свои серверы</b>', '',
             'Бот сам развернёт VLESS Reality на вашем зарубежном сервере: подберёт порт и маскировку, '
             'проверит, что сервер работает из России и какой страной его видит Google, и добавит его в шлюз.', '']
    kb = []
    for vid, x in sorted(lst.items()):
        last = x.get('last') or {}
        icon = '⚪' if not last else ('🟢' if last.get('ok') else '🔴')
        if not x.get('vless'):
            icon = '⚪'
        sb = sub_by_id(x.get('sub') or '')
        lines.append(f'{icon} <b>{h(x.get("name") or x["host"])}</b> · <code>{h(x["host"])}</code>'
                     + (f' · {flag(last.get("gl"))}' if last.get('gl') else '')
                     + (f'\n      подписка «{h(sb["name"])}»' if sb else '\n      не добавлен в шлюз'))
        kb.append([btn(f'{icon} {x.get("name") or x["host"]}'[:40], f'vs:v:{vid}')])
    if not lst:
        lines.append('Пока нет ни одного сервера.')
    c = vpsm()
    old = []
    if lst:
        rel = c.get('rel') or {}
        old = xray_outdated(rel)
        lines += ['', f'⬆️ Последний Xray: <b>{h(rel["tag"])}</b>' + (
            ' — ⛔ не заработал с шлюзом, ставить не буду' if xray_bad(rel['tag']) else
            f', старее на {len(old)} из {len(lst)}' if old else ', у всех свежий')
                  if rel.get('tag') else '⬆️ Последний Xray: ещё не проверялся',
                  '🌙 Ночью с 03:00, по одному: ' + ('Xray — ' + dict(XRAY_MODES)[c['xray']]) + '; перезагрузка, '
                  + ('когда её просит система' if c.get('os') else 'выключена')]
    lines += ['', 'Понадобятся IP сервера и пароль (или SSH-ключ). Пароль бот использует один раз: '
                  'кладёт на сервер свой ключ и дальше входит по нему.']
    if note:
        lines += ['', note]
    if old:
        kb.append([btn(f'⬆️ Обновить Xray на всех ({len(old)})', 'vs:updall')])
    if lst:
        kb.append([btn('⬆️ Xray: ' + {'notify': 'сообщать', 'auto': 'ставить сам', 'off': 'не следить'}[c['xray']], 'vs:xm'),
                   btn('🌙 Перезагрузка ночью: ' + ('вкл' if c.get('os') else 'выкл'), 'vs:osn')])
    kb.append([btn('➕ Развернуть сервер', 'vs:new')])
    kb.append([btn('⬅️ Управление', 'manage'), btn('🏠 Меню', 'menu')])
    return '\n'.join(lines), kb


def scr_vs_one(uid, vid, note=''):
    x = vps_all().get(vid)
    if not x:
        return scr_vs(uid, '⚠️ Сервер не найден')
    last = x.get('last') or {}
    vl = x.get('vless') or {}
    sb = sub_by_id(x.get('sub') or '')
    lines = [f'🛰 <b>{h(x.get("name") or x["host"])}</b>', '',
             f'Адрес: <code>{h(x["host"])}</code>, SSH: {h(x["user"])}@…:{x["port"]}',
             f'Система: {h(x.get("os") or "?")}']
    if vl:
        lines.append(f'VLESS: порт {vl.get("port")}, маскировка {h(vl.get("sni", ""))}, Xray {h(vl.get("ver") or "?")}')
    else:
        lines.append('VLESS: не установлен')
    at = x.get('anytls') or {}
    if at:
        atr = last.get('anytls') or {}
        lines.append(f'🛟 Запасной протокол AnyTLS: порт {at.get("port") or "?"}, '
                     + (f'🟢 работает, {atr.get("ms")} мс' if atr.get('ok') else
                        f'🔴 {h(atr.get("err") or at.get("state") or "?")}' if atr else 'не проверен'))
    elif vl:
        lines.append('🛟 Запасной протокол: нет. Если VLESS заблокируют как протокол, этот сервер не поможет — '
                     'поставьте рядом AnyTLS (кнопка ниже).')
    lines.append(f'В шлюзе: подписка «{h(sb["name"])}»' if sb else 'В шлюзе: не добавлен')
    if last.get('ts'):
        lines.append('')
        lines.append(f'Проверка {fmt_ago(last.get("ts"))}: ' + (
            f'🟢 работает, {last.get("ms")} мс' if last.get('ok') else f'🔴 {h(last.get("err") or "не работает")}'))
        if last.get('ok'):
            lines.append(f'Выход в интернет: <code>{h(last.get("ip") or "?")}</code>; ' + gl_text(last.get('gl')))
        if last.get('xray') and last.get('xray') != 'active':
            lines.append(f'⚠️ Служба Xray: {h(last["xray"])}')
        st = last.get('sys')
        if st:
            lines.append(st)
    osl = vs_os_line(x)
    if osl:
        lines.append(osl)
    if last.get('stale') and sb:
        lines.append(f'⚠️ <b>В подписке «{h(sb["name"])}» устаревшая ссылка</b>: ключи, маска или порт на сервере '
                     'другие. Шлюз через этот сервер не пройдёт — нажмите «🔄 Обновить ссылку в шлюзе».')
    dup = subs_with_host(x['host'], skip=x.get('sub'))
    if dup:
        lines.append('ℹ️ Этот сервер есть и в других подписках: ' + h(', '.join(dup))
                     + '. Если это старая ссылка, лишнюю подписку можно удалить (📦 Подписки).')
    if x.get('snip') and time.time() - x['snip'].get('ts', 0) < SNI_TTL:
        lines.append(f'🎭 На пробе маска {h(x["snip"]["cur"]["dom"])} — ждёт подтверждения.')
    if x.get('pass_off'):
        lines.append('🔒 Вход на сервер по паролю выключен (только по ключу)')
    v = vpn()
    if sb and (v.get('svc') or {}).get('google') == sb['id']:
        lines.append('🎯 Google и Gemini идут через этот сервер')
    if note:
        lines += ['', note]
    kb = [[btn('🔄 Проверить', f'vs:chk:{vid}')]]
    if vl and (not last.get('ok') or last.get('stale') or not sb):
        kb.insert(0, [btn('🛠 Починить', f'vs:fix:{vid}')])
    if vl:
        kb[0 if len(kb) == 1 else 1].append(btn('🔑 Новые ключи', f'vs:rot:{vid}'))
        rel = (vpsm().get('rel') or {}).get('tag')
        newer = rel and vl.get('ver') and vtuple(rel) > vtuple(vl['ver'])
        kb.append([btn('🎭 Другая маскировка', f'vs:sni:{vid}'),
                   btn(f'⬆️ Xray {rel}' if newer else '⬆️ Обновить Xray', f'vs:upd:{vid}')])
        kb.append([btn('🛟 Удалить AnyTLS', f'vs:atdel:{vid}') if at else btn('🛟 Запасной протокол AnyTLS', f'vs:at:{vid}')])
        if sb and (v.get('svc') or {}).get('google') != sb['id']:
            kb.append([btn('🎯 Google и Gemini через него', f'vs:goo:{vid}')])
        if not sb:
            kb.append([btn('➕ Добавить в шлюз', f'vs:att:{vid}')])
        elif last.get('stale'):
            kb.insert(0, [btn('🔄 Обновить ссылку в шлюзе', f'vs:att:{vid}')])
    else:
        kb.append([btn('🚀 Установить VLESS', f'vs:ins:{vid}')])
    o = x.get('sysi') or {}
    kb.append([btn(f'📦 Обновить систему ({o["upd"]})' if o.get('upd') else '📦 Обновить систему', f'vs:osup:{vid}'),
               btn('🔁 Перезагрузить' + (' •' if o.get('reboot') else ''), f'vs:rb:{vid}')])
    kb.append([btn('🔓 Вернуть вход по паролю' if x.get('pass_off') else '🔒 Вход только по ключу', f'vs:pa:{vid}')])
    row = [btn('🔌 Отключить бота', f'vs:off:{vid}')]
    if vl:
        row.insert(0, btn('🗑 Удалить VLESS', f'vs:del:{vid}'))
    kb.append(row)
    kb.append([btn('⬅️ Свои серверы', 'vs')])
    return '\n'.join(lines), kb


def vs_check(vid):
    """Состояние сервера по SSH + проверка VLESS из России через временный mihomo."""
    x = vps_all()[vid]
    vs = {'host': x['host'], 'port': x['port'], 'user': x['user']}
    try:
        st = vs_call(vs, 'status', {'SELFTEST': 1}, timeout=120)
    except VsError as e:
        with lock:
            x['last'] = {'ok': False, 'err': f'нет доступа по SSH: {e}', 'ts': time.time()}
            save_state()
        return
    sysl = []
    try:
        up = int(st.get('UPTIME', '0'))
        la = st.get('LOAD', '').split()
        mt, mu = (int(z) for z in st.get('MEM', '0 0').split()[:2])
        dt, df = (int(z) for z in st.get('DISK', '0 0').split()[:2])
        # на своём сервере есть только средняя нагрузка — переводим в долю всех ядер
        pc = min(100, round(100 * float(la[0]) / max(int(la[3]), 1))) if len(la) > 3 else None
        sysl.append(f'Сервер: работает {fmt_dur(up)}'
                    + (f', процессор загружен примерно на {pc}%' if pc is not None else '')
                    + f', память {fmt_bytes(mu)} из {fmt_bytes(mt)}, диск свободно {fmt_bytes(df)} из {fmt_bytes(dt)}')
    except Exception:
        pass
    if st.get('HARD') == 'no':             # MPTCP и автообновления — один раз, дальше держится само
        try:
            hd = vs_call(vs, 'harden', timeout=300)
            st['HARD'] = hd.get('HARD', 'no')
            st['MPTCP'] = '0' if hd.get('HARD') == 'yes' else st.get('MPTCP')
            add_event(f'{x["host"]}: выключен MPTCP, включены автообновления безопасности и защита SSH (fail2ban)')
        except VsError as e:
            log('harden', x['host'], e)
    with lock:
        if 'PORT' in st:
            x['vless'] = dict(x.get('vless') or {}, port=int(st['PORT']), sni=st.get('SNI', ''), ver=st.get('VER', ''))
        else:
            x['vless'] = None          # Xray не установлен или настроен не этим ботом
        if st.get('PASSAUTH'):
            x['pass_off'] = st['PASSAUTH'] == 'no'
        if 'ANYTLS' in st:
            a = st['ANYTLS'].split()
            x['anytls'] = dict(x.get('anytls') or {}, state=a[0] if a else '?',
                               port=int(a[1]) if len(a) > 1 and a[1].isdigit() else 0)
            if st.get('ANYLINK', '').startswith('anytls://'):
                x['anytls']['link'] = st['ANYLINK']
        else:
            x.pop('anytls', None)
        if 'REBOOT' in st:
            x['sysi'] = vs_parse_os(st)
        save_state()
    res = {'ts': time.time(), 'xray': st.get('XRAY'), 'sys': '; '.join(sysl)}
    if not x.get('vless'):
        res.update(ok=False, err='VLESS не установлен' + (' (на сервере Xray с чужими настройками)'
                                                          if 'FOREIGN' in st else ''))
    elif st.get('SELFTEST') == 'fail':
        res.update(ok=False, err='самопроверка на сервере не прошла (Xray не отвечает)')
    elif not tcp_open(x['host'], x['vless']['port']):
        res.update(ok=False, err=f'порт {x["vless"]["port"]} недоступен из России')
    else:
        try:
            link = vs_call(vs, 'show', timeout=60).get('LINK', '')
        except VsError as e:
            link, res['err'] = '', str(e)
        if link:
            res.update(vless_check(link))
            res['link_host'] = list(vs_link_host(link))
            at = (x.get('anytls') or {}).get('link')
            if x.get('sub') and sub_by_id(x['sub']) and (not link_in_sub(x['sub'], link)
                                                         or (at and not anytls_in_sub(x['sub'], at))):
                res['stale'] = True     # на сервере другие ключи/маска/порт, чем в шлюзе
    at = x.get('anytls') or {}
    if at.get('link'):
        if at.get('state') != 'active':
            res['anytls'] = {'ok': False, 'err': f'служба AnyTLS: {at.get("state")}'}
        else:
            c = vless_check(at['link'], geo=False)
            res['anytls'] = {'ok': c.get('ok'), 'ms': c.get('ms'), 'err': c.get('err', '')}
    with lock:
        x['last'] = res
        save_state()


def vs_action(uid, vid, act, chat, mid):
    """Долгие действия с сервером: показывают «⏳…» и возвращают экран сервера."""
    x = vps_all().get(vid)
    if not x:
        return scr_vs(uid, '⚠️ Сервер не найден')
    vs = {'host': x['host'], 'port': x['port'], 'user': x['user']}
    who = admin_name(uid)
    key = (x['host'], int(x['port']))
    if key in VS_BUSY:
        return scr_vs_one(uid, vid, '⏳ С сервером уже идёт операция, подождите.')
    msgs = {'chk': '🔄 Проверяю сервер (до минуты)…', 'rot': '🔑 Меняю ключи и обновляю ссылку в шлюзе…',
            'upd': '⬆️ Обновляю Xray (до 2 минут)…', 'sni': '🎭 Ищу сайты для маскировки…',
            'snok': '🎭 Применяю маскировку…', 'fix': '🛠 Чиню сервер…', 'snnext': '🎭 Пробую следующую маскировку…',
            'snno': '🎭 Возвращаю прежнюю маскировку…',
            'ins': '🚀 Устанавливаю VLESS (1–3 минуты)…', 'del': '🗑 Удаляю VLESS с сервера…',
            'att': '➕ Проверяю сервер и добавляю в шлюз…', 'goo': '🎯 Направляю Google через сервер и применяю…',
            'paoff': '🔒 Выключаю вход по паролю…', 'paon': '🔓 Возвращаю вход по паролю…',
            'off': '🔌 Удаляю ключ бота с сервера…', 'osup': '📦 Обновляю систему на сервере…',
            'rb': '🔁 Перезагружаю сервер…', 'at': '🛟 Ставлю запасной протокол AnyTLS (1–2 минуты)…',
            'atdel': '🛟 Удаляю AnyTLS с сервера…'}
    edit(chat, mid, msgs.get(act, '⏳ Выполняю…'))
    VS_BUSY.add(key)
    try:
        if act == 'chk':
            vs_check(vid)
            return scr_vs_one(uid, vid)
        if act in ('sni', 'snnext'):
            return vs_sni_search(uid, vid, chat, mid, resume=act == 'snnext')
        if act == 'fix':
            return vs_fix(uid, vid, chat, mid)
        if act == 'snok':
            return vs_sni_apply(uid, vid)
        if act == 'snno':
            try:
                vs_call(vs, 'sni-revert', timeout=120)
            finally:
                with lock:
                    x.pop('snip', None)
                    save_state()
            return scr_vs_one(uid, vid, '↩️ Оставлена прежняя маскировка.')
        if act in ('rot', 'ins', 'att'):
            if act == 'rot':
                data = vs_call(vs, 'rotate', timeout=300)
            elif act == 'att':
                data = vs_call(vs, 'show', timeout=60)
            else:
                env = {'ADDR': x['host'], 'NAME': re.sub(r'[^A-Za-z0-9._-]+', '-', x.get('name') or 'vpn')[:40]}
                data = vs_call(vs, 'install', env, timeout=1500,
                               on_step=lambda s: edit(chat, mid, f'{msgs[act]}\n\n<i>{h(s)}</i>'))
            link = data.get('LINK', '')
            sb_was = bool(x.get('sub') and sub_by_id(x['sub']))
            with lock:
                x['vless'] = dict(x.get('vless') or {}, port=int(data.get('PORT') or 0), sni=data.get('SNI', ''),
                                  ts=time.time())
                if data.get('VER'):
                    x['vless']['ver'] = data['VER']
                save_state()
            chk = vless_check(link)
            with lock:
                x['last'] = dict(chk, ts=time.time(), xray='active')
                save_state()
            if not chk.get('ok') and act != 'rot':
                return scr_vs_one(uid, vid, f'⚠️ Установлено, но из России VLESS не отвечает: {h(chk.get("err", ""))}.'
                                            ' В шлюз не добавлял. Проверьте файрвол хостинга или смените маскировку.')
            vs_attach(vid, link, chk.get('gl'))
            what = {'rot': 'Ключи заменены, ссылка в шлюзе обновлена',
                    'ins': 'VLESS установлен и добавлен в шлюз',
                    'att': 'Ссылка в шлюзе совпадает с сервером' if sb_was else 'Сервер добавлен в шлюз'}[act]
            add_event(f'{who}: {x["host"]} — {what}')
            return scr_vs_one(uid, vid, f'✅ {h(what)}.' + ('' if chk.get('ok') else
                                                            f'\n⚠️ Проверка из России не прошла: {h(chk.get("err", ""))}'))
        if act == 'upd':
            rel = xray_release(force=True)
            ok, txt = vs_xray_update(vid, rel.get('tag'), say=lambda t: edit(chat, mid, f'{msgs[act]}\n\n<i>{h(t)}</i>'))
            add_event(f'{who}: {x["host"]} — {txt}')
            return scr_vs_one(uid, vid, ('✅ ' if ok else '⚠️ ') + h(txt))
        if act == 'osup':
            ok, txt = vs_os_upgrade(vid, say=lambda t: edit(chat, mid, f'{msgs[act]}\n\n<i>{h(t)}</i>'))
            add_event(f'{who}: {x["host"]} — {txt}')
            return scr_vs_one(uid, vid, ('✅ ' if ok else '⚠️ ') + h(txt))
        if act == 'rb':
            ok, txt = vs_reboot(vid, say=lambda t: edit(chat, mid, f'{msgs[act]}\n\n<i>{h(t)}</i>'))
            add_event(f'{who}: {x["host"]} — {txt}')
            return scr_vs_one(uid, vid, ('✅ ' if ok else '🔴 ') + h(txt))
        if act == 'del':
            vs_call(vs, 'uninstall', timeout=300)
            note = '🗑 VLESS удалён с сервера.'
            if x.get('sub') and sub_by_id(x['sub']):
                err = delete_sub(x['sub'], who)
                note += ' Подписка удалена из шлюза.' if not err else f' Подписку удалить не удалось: {h(err)}'
            with lock:
                x['vless'], x['sub'], x['last'] = None, None, {}
                save_state()
            add_event(f'{who} удалил VLESS с {x["host"]}')
            return scr_vs_one(uid, vid, note)
        if act == 'at':
            return vs_anytls_install(uid, vid, vs, chat, mid, msgs[act])
        if act == 'atdel':
            vs_call(vs, 'anytls-remove', timeout=120)
            with lock:
                x.pop('anytls', None)
                (x.get('last') or {}).pop('anytls', None)
                save_state()
            note = '🛟 AnyTLS удалён с сервера.'
            if x.get('vless') and sub_by_id(x.get('sub') or ''):
                link = vs_call(vs, 'show', timeout=60).get('LINK', '')
                if link:
                    save_sub(x['sub'], sub_by_id(x['sub'])['name'], link, None)
                    note += ' В шлюзе остался только VLESS.'
            add_event(f'{who}: {x["host"]} — удалён AnyTLS')
            return scr_vs_one(uid, vid, note)
        if act == 'goo':
            pid = x.get('sub')
            if not sub_by_id(pid or ''):
                return scr_vs_one(uid, vid, '⚠️ Сервер не добавлен в шлюз')
            v = vpn()
            with lock:
                v.setdefault('svc', {})['google'] = pid
                save_state()
            apply_vpn_config(v)
            add_event(f'{who}: Google через {x["host"]}')
            return scr_vs_one(uid, vid, '✅ Google, Gemini, Gmail и аккаунт Google теперь идут через этот сервер. '
                                        'Если он упадёт, Google временно пойдёт через общий автовыбор.')
        if act == 'paoff':
            vs_call(vs, 'passauth off', timeout=90)
            rc, out, err = ssh_exec(vs, as_root(vs, f'bash {REMOTE_SCRIPT} passauth confirm </dev/null'), timeout=60)
            if '@@OK' not in out:
                return scr_vs_one(uid, vid, '⚠️ После выключения бот не смог войти по ключу, поэтому через 3 минуты '
                                            'вход по паролю включится обратно сам. Ошибка: ' + h(ssh_err(err)))
            with lock:
                x['pass_off'] = True
                save_state()
            add_event(f'{who}: на {x["host"]} выключен вход по паролю')
            return scr_vs_one(uid, vid, '🔒 Вход по паролю выключен. Подобрать пароль к серверу теперь невозможно.')
        if act == 'paon':
            vs_call(vs, 'passauth on', timeout=90)
            with lock:
                x['pass_off'] = False
                save_state()
            add_event(f'{who}: на {x["host"]} включён вход по паролю')
            return scr_vs_one(uid, vid, '🔓 Вход по паролю снова включён.')
        if act == 'off':
            body = ssh_ensure_key().split()[1]
            cmd = (f'{"sudo -n rm -f " + SUDOERS_FILE + "; " if x["user"] != "root" else ""}'
                   f'f=~/.ssh/authorized_keys; grep -vF {shlex.quote(body)} "$f" > "$f.vpngw" ; '
                   f'cat "$f.vpngw" > "$f"; rm -f "$f.vpngw"; echo @@OK')
            rc, out, err = ssh_exec(vs, cmd, timeout=60)
            ok = '@@OK' in out
            with lock:
                vps_all().pop(vid, None)
                save_state()
            if not any(y['host'] == x['host'] and int(y['port']) == int(x['port']) for y in vps_all().values()):
                pat = kh_pattern(x['host'], x['port'])
                keep = [z for z in kh_lines() if z.split(' ', 1)[0] != pat]
                with open(SSH_KNOWN, 'w') as f:
                    f.write('\n'.join(keep) + ('\n' if keep else ''))
            add_event(f'{who} отключил бота от сервера {x["host"]}')
            return scr_vs(uid, '🔌 Бот отключён от сервера: его ключ удалён, сервер убран из списка. VLESS и '
                               'подписка в шлюзе остались.' if ok else
                          '🔌 Сервер убран из списка, но удалить ключ бота с сервера не удалось ('
                          + h(ssh_err(err)) + '). Удалите строку «vpn-gateway-bot» из ~/.ssh/authorized_keys вручную.')
    except VsError as e:
        return scr_vs_one(uid, vid, f'🔴 {h(str(e))[:400]}')
    except Exception as e:
        log('vs_action:', traceback.format_exc())
        return scr_vs_one(uid, vid, f'🔴 Ошибка: {h(str(e))[:300]}')
    finally:
        VS_BUSY.discard(key)
    return scr_vs_one(uid, vid)


VS_CONFIRM = {
    'atdel': '🛟 <b>Удалить запасной протокол AnyTLS с сервера?</b>\n\nVLESS останется.',
    'rot': ('🔑 <b>Новые ключи?</b>\n\nНа сервере будут созданы новые ключи, старая ссылка перестанет работать. '
            'Ссылка в шлюзе обновится сама (VPN прервётся на 5–10 секунд). Если эту ссылку вы давали '
            'кому-то ещё, им понадобится новая.'),
    'sni': ('🎭 <b>Подобрать другую маскировку?</b>\n\nПомогает, если провайдер начал резать подключение. Сервер '
            'поищет сайты-соседи в своей сети (тот же дата-центр — такую маску труднее заподозрить) и проверит '
            'запасной список. Бот будет пробовать их по одному и проверять из России, это 1–5 минут; VPN через '
            'этот сервер в это время может прерываться.\n\nКлючи останутся прежними. Новую маску бот применит '
            'только после вашего подтверждения, а без ответа за 10 минут сервер сам вернёт прежнюю.'),
    'upd': ('⬆️ <b>Обновить Xray на сервере?</b>\n\nVPN через этот сервер прервётся на несколько секунд. До и после '
            'обновления бот проверит сервер из России; если новая версия не заработает, вернётся прежняя.'),
    'fix': ('🛠 <b>Починить сервер?</b>\n\nБот будет перебирать варианты по очереди и каждый проверять из России:\n'
            '1) прежнюю версию Xray (если сервер сломался после обновления) и предыдущие стабильные;\n'
            '2) маски — соседей по сети и запасной список;\n3) другие свободные порты.\n\n'
            'Это может занять 5–20 минут, VPN через этот сервер в это время прерывается. Возврат версии Xray '
            'применяется сразу (это возврат к рабочему), смена маски или порта — только после вашего подтверждения; '
            'без ответа за 10 минут сервер вернёт прежние настройки сам. Ключи не меняются.'),
    'osup': ('📦 <b>Обновить систему на сервере?</b>\n\nПакеты Ubuntu/Debian обновятся в фоне (обычно 2–10 минут), '
             'VLESS при этом работает. Если после обновления понадобится перезагрузка, бот сделает её ночью '
             '(если ночная перезагрузка включена) или её можно сделать кнопкой.'),
    'rb': ('🔁 <b>Перезагрузить сервер?</b>\n\nVPN через этот сервер пропадёт на 1–3 минуты — шлюз на это время '
           'переключится на другие серверы. Бот дождётся возвращения сервера и проверит VLESS из России.'),
    'del': ('🗑 <b>Удалить VLESS с сервера?</b>\n\nXray и его настройки будут удалены, подписка этого сервера '
            'пропадёт из шлюза. Доступ бота к серверу останется — VLESS можно будет поставить заново.'),
    'off': ('🔌 <b>Отключить бота от сервера?</b>\n\nБот удалит свой SSH-ключ с сервера и забудет его. VLESS '
            'продолжит работать, подписка в шлюзе останется, но управлять сервером из бота будет нельзя.'),
    'paoff': ('🔒 <b>Вход только по ключу?</b>\n\nНа сервере выключится вход по паролю: подобрать пароль станет '
              'невозможно. ⚠️ Убедитесь, что у вас есть свой SSH-ключ или консоль в панели хостинга — иначе '
              'вы сами не сможете зайти на сервер (бот при этом доступ сохранит).\n\nЕсли что-то пойдёт не так, '
              'через 3 минуты вход по паролю вернётся сам.'),
    'paon': '🔓 <b>Вернуть вход по паролю на сервер?</b>',
}


def handle_vs(uid, data, chat, mid):
    parts = data.split(':')
    act = parts[1] if len(parts) > 1 else ''
    vid = parts[2] if len(parts) > 2 else ''
    if data == 'vs':
        return scr_vs(uid)
    if act == 'new':
        awaiting[uid] = ('vs_host', {})
        return ('🛰 <b>Новый сервер — шаг 1 из 3</b>\n\nОтправьте IP-адрес сервера. Если SSH не на стандартном '
                'порту или нужен другой пользователь, можно так: <code>ubuntu@203.0.113.5:2222</code>\n\n'
                'Подойдёт чистый VPS с Ubuntu или Debian. Уже работающие там SSTP, WireGuard и т.п. бот не тронет.'
                '\n\nОтмена: /cancel', [[btn('✖️ Отмена', 'vs')]])
    if act == 'xm':
        c = vpsm()
        modes = [m for m, _ in XRAY_MODES]
        with lock:
            c['xray'] = modes[(modes.index(c['xray']) + 1) % len(modes)]
            save_state()
        add_event(f'{admin_name(uid)}: Xray на своих серверах — {dict(XRAY_MODES)[c["xray"]]}')
        if c['xray'] != 'off':
            threading.Thread(target=xray_release, args=(True,), daemon=True).start()
        return scr_vs(uid, f'✅ Xray: {dict(XRAY_MODES)[c["xray"]]}')
    if act == 'osn':
        c = vpsm()
        with lock:
            c['os'] = not c.get('os')
            save_state()
        return scr_vs(uid, '✅ Ночная перезагрузка своих серверов ' + ('включена' if c['os'] else 'выключена'))
    if act == 'updall':
        return vs_update_all(uid, chat, mid)
    x = vps_all().get(vid)
    if act == 'v':
        return scr_vs_one(uid, vid)
    if not x:
        return scr_vs(uid, '⚠️ Сервер не найден')
    if act == 'atno':
        with lock:
            x['at_no'] = True
            save_state()
        return scr_vs_one(uid, vid, '🙅 Больше не предложу AnyTLS для этого сервера. Поставить можно кнопкой ниже.')
    if act == 'pa':
        act = 'paon' if x.get('pass_off') else 'paoff'
    if act in VS_CONFIRM:
        return VS_CONFIRM[act], [[btn('✅ Да', f'vs:{act}!:{vid}'), btn('✖️ Отмена', f'vs:v:{vid}')]]
    if act.endswith('!'):
        act = act[:-1]
    if act in ('chk', 'rot', 'sni', 'upd', 'ins', 'del', 'att', 'goo', 'paoff', 'paon', 'off', 'osup', 'rb',
               'snok', 'snnext', 'snno', 'fix', 'at', 'atdel'):
        return vs_action(uid, vid, act, chat, mid)
    return scr_vs_one(uid, vid)


def vs_anytls_install(uid, vid, vs, chat, mid, title):
    """Ставит AnyTLS рядом с VLESS, проверяет из России и добавляет в ту же подписку шлюза."""
    x = vps_all()[vid]
    env = {'ADDR': x['host'], 'NAME': re.sub(r'[^A-Za-z0-9._-]+', '-', x.get('name') or 'vpn')[:34]}
    data = vs_call(vs, 'anytls', env, timeout=600, on_step=lambda t: edit(chat, mid, f'{title}\n\n<i>{h(t)}</i>'))
    link = data.get('ANYLINK', '')
    if not link.startswith('anytls://'):
        return scr_vs_one(uid, vid, '🔴 Сервер не вернул ссылку AnyTLS.')
    port = int(data.get('ANYPORT') or 0)
    with lock:
        x['anytls'] = {'state': 'active', 'port': port, 'link': link, 'ts': time.time()}
        save_state()
    edit(chat, mid, f'{title}\n\n<i>Проверяю AnyTLS из России…</i>')
    chk = vless_check(link, geo=False)
    with lock:
        x.setdefault('last', {})['anytls'] = {'ok': chk.get('ok'), 'ms': chk.get('ms'), 'err': chk.get('err', '')}
        save_state()
    if not chk.get('ok'):
        return scr_vs_one(uid, vid, f'⚠️ AnyTLS установлен (порт {port}), но из России не отвечает: '
                                    f'{h(chk.get("err", ""))}. Проверьте файрвол хостинга для TCP {port}. В шлюз не добавлял.')
    note = f'✅ AnyTLS установлен (порт {port}, {chk.get("ms")} мс из России).'
    if x.get('vless') and sub_by_id(x.get('sub') or ''):
        vlink = vs_call(vs, 'show', timeout=60).get('LINK', '')
        if vlink:
            vs_attach(vid, vlink)
            note += (' Добавлен в шлюз рядом с VLESS: если VLESS перестанет проходить, шлюз сам перейдёт '
                     'на AnyTLS этого сервера.')
    add_event(f'{admin_name(uid)}: {x["host"]} — поставлен запасной протокол AnyTLS')
    return scr_vs_one(uid, vid, note)


def vs_ask_user(ctx):
    return (f'🛰 <b>Новый сервер {h(ctx["host"])}</b>\n\nПод каким пользователем входить по SSH? '
            'Нажмите кнопку или отправьте имя.\n\nОтмена: /cancel',
            [[btn('root', 'vsw:u:root'), btn('ubuntu', 'vsw:u:ubuntu'), btn('debian', 'vsw:u:debian')],
             [btn('✖️ Отмена', 'vs')]])


def vs_scan_screen(uid, ctx):
    """Шаг 2: показывает отпечаток ключа сервера для подтверждения."""
    try:
        lines = ssh_scan(ctx['host'], ctx['port'])
    except Exception as e:
        awaiting.pop(uid, None)
        return (f'🔴 Не удалось подключиться к {h(ctx["host"])}:{ctx["port"]}: {h(str(e))}\n\n'
                'Проверьте адрес и что сервер включён.', [[btn('🔁 Ещё раз', 'vs:new'), btn('⬅️ Назад', 'vs')]])
    ctx['hk'] = lines
    typ, fp = ssh_fp(lines[0])
    old = kh_known(ctx['host'], ctx['port'])
    note = ''
    if old:
        same = {ssh_fp(z)[1] for z in old} & {ssh_fp(z)[1] for z in lines}
        note = ('\n\n✅ Совпадает с сохранённым ранее.' if same else
                '\n\n⚠️ <b>Отличается от сохранённого ранее!</b> Так бывает после переустановки системы. '
                'Если вы её не переустанавливали — не продолжайте.')
    awaiting[uid] = ('vs_fp', ctx)
    return (f'🛰 <b>Новый сервер — шаг 2 из 3</b>\n\nСервер <code>{h(ctx["host"])}:{ctx["port"]}</code> ответил. '
            f'Отпечаток его ключа ({h(typ)}):\n<code>{h(fp)}</code>{note}\n\nЭто защита от подмены сервера. '
            'Сверить можно в консоли сервера командой\n<code>ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub</code>\n'
            'Если не уверены — просто продолжайте, для нового сервера это обычная ситуация.',
            [[btn('✅ Да, это мой сервер', 'vsw:fp')], [btn('✖️ Отмена', 'vs')]])


def vs_ask_auth(ctx):
    return (f'🛰 <b>Новый сервер — шаг 3 из 3</b>\n\nОтправьте <b>пароль</b> пользователя '
            f'<code>{h(ctx["user"])}</code> или <b>приватный SSH-ключ</b> (текстом или файлом).\n\n'
            'Сообщение я сразу удалю из чата. Пароль нужен один раз: бот положит на сервер свой ключ и дальше '
            'будет входить по нему, а пароль нигде не сохранится.\n\nОтмена: /cancel', [[btn('✖️ Отмена', 'vs')]])


def handle_vsw(uid, data, chat, mid):
    kind, ctx = awaiting.get(uid, (None, None))
    if not ctx or not kind or not kind.startswith('vs_'):
        return scr_vs(uid, '⚠️ Мастер устарел, начните заново.')
    if data.startswith('vsw:u:'):
        ctx['user'] = data[6:]
        edit(chat, mid, f'⏳ Подключаюсь к {h(ctx["host"])}…')
        return vs_scan_screen(uid, ctx)
    if data == 'vsw:fp' and kind == 'vs_fp':
        awaiting[uid] = ('vs_auth', ctx)
        return vs_ask_auth(ctx)
    return scr_vs(uid)


VS_HOST_RE = re.compile(r'^(?:([a-z_][a-z0-9_.-]{0,31})@)?([A-Za-z0-9][A-Za-z0-9.-]*[A-Za-z0-9])(?::(\d{1,5}))?$')


def tg_download(file_id, limit=64 * 1024):
    if LINK_MODE:
        r = link_call({'t': 'dl', 'file_id': file_id, 'limit': limit}, 90)
        return base64.b64decode(r) if r else None
    info = tg('getFile', file_id=file_id)
    if not info or not info.get('file_path') or (info.get('file_size') or 0) > limit:
        return None
    url = f'https://api.telegram.org/file/bot{TOKEN}/{info["file_path"]}'
    for opener in (proxy_opener, direct_opener):
        try:
            with opener.open(url, timeout=30) as r:
                return r.read(limit + 1)
        except Exception:
            continue
    return None


def handle_vs_input(uid, chat, m, kind, ctx, text):
    if kind == 'vs_host':
        mm = VS_HOST_RE.match(text.strip())
        if not mm or (mm.group(3) and not 0 < int(mm.group(3)) < 65536):
            send(chat, 'Нужен IP или имя сервера, например <code>203.0.113.5</code> или '
                       '<code>root@203.0.113.5:22</code>. Ещё раз или /cancel.')
            return
        ctx.update(host=mm.group(2), port=int(mm.group(3) or 22))
        if mm.group(1):
            ctx['user'] = mm.group(1)
        else:
            awaiting[uid] = ('vs_user', ctx)
            t, kb = vs_ask_user(ctx)
            send(chat, t, kb)
            return
    elif kind == 'vs_user':
        name = text.strip()
        if not re.match(r'^[a-z_][a-z0-9_.-]{0,31}$', name):
            send(chat, 'Имя пользователя: латиница, цифры, «_», «-», например <code>root</code>. Ещё раз или /cancel.')
            return
        ctx['user'] = name
    elif kind == 'vs_auth':
        raw = m.get('text') or ''
        tg('deleteMessage', chat_id=chat, message_id=m['message_id'])
        if m.get('document'):
            blob = tg_download(m['document']['file_id'])
            raw = blob.decode('utf-8', 'ignore') if blob else ''
            if not raw:
                send(chat, 'Не удалось прочитать файл ключа (он должен быть небольшим текстовым файлом). '
                           'Ещё раз или /cancel.')
                return
        if not raw.strip():
            send(chat, 'Пустое сообщение. Отправьте пароль или ключ, или /cancel.')
            return
        auth = {}
        if '-----BEGIN' in raw and 'PRIVATE KEY-----' in raw:
            body = raw.strip() + '\n'
            enc = 'ENCRYPTED' in body
            try:
                b64 = ''.join(body.split('-----')[2].split())
                enc = enc or b'bcrypt' in base64.b64decode(b64 + '=' * (-len(b64) % 4))[:200]
            except Exception:
                pass
            if enc:
                send(chat, '🔐 Этот ключ защищён паролем (passphrase) — такие бот не принимает. Отправьте пароль '
                           'от сервера или ключ без passphrase. Ещё раз или /cancel.')
                return
            ssh_ensure_key()
            path = os.path.join(SSH_DIR, f'owner-{uuid.uuid4().hex}')
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, 'w') as f:
                f.write(body)
            auth['key'] = path
        else:
            auth['pw'] = raw.rstrip('\r\n')
        awaiting.pop(uid, None)
        ctx['auth'] = auth
        r = send(chat, f'🛰 <b>Развёртывание сервера {h(ctx["host"])}</b>\n\n⏳ Начинаю…')
        t, kb = vs_deploy(uid, chat, r['message_id'] if r else None, ctx)
        if r:
            edit(chat, r['message_id'], t, kb)
        else:
            send(chat, t, kb)
        return
    # хост и пользователь известны — показываем отпечаток ключа
    r = send(chat, f'⏳ Подключаюсь к {h(ctx["host"])}…')
    t, kb = vs_scan_screen(uid, ctx)
    if r:
        edit(chat, r['message_id'], t, kb)
    else:
        send(chat, t, kb)


# ---------------- резервные копии ----------------
BK_DIR = '/var/lib/vpnbot/backups'
BK_KEY = '/etc/vpngw/backup.key'              # пароль автобэкапа, только root
BK_SECRETS = '/etc/vpngw/backup-secrets.json'  # пароли SFTP и Яндекс.Диска, только root
BK_KEEP = 5
BK_EVERY = [7, 14, 30]
BK_PATHS = ['/etc/vpnbot.env', '/etc/vpnnotify.env', '/etc/vpngw', '/etc/wireguard', '/etc/mihomo/config.yaml',
            '/etc/mihomo/providers', STATE_FILE, '/var/lib/vpnbot/ssh', '/root/wg-clients']
BK_PATHS.append('/var/lib/vpnbot/link')       # главный: ключ для входа на ведомые шлюзы и их ключи серверов
BK_FORMAT = 1
BK_DEST = [('tg', '✈️ Telegram'), ('mail', '📧 Почта'), ('sftp', '📁 SFTP'), ('yd', '☁️ Яндекс.Диск')]
BK_LOCK = threading.Lock()
YD_DAV = 'https://webdav.yandex.ru'


def bk_cfg():
    b = state.get('backup')
    if not isinstance(b, dict):
        b = state['backup'] = {}
    b.setdefault('auto', False)
    b.setdefault('every', 14)
    b.setdefault('hour', 3)
    b.setdefault('dest', ['tg'])
    b.setdefault('sftp', {})
    b.setdefault('yd', {})
    return b


def root_file_write(path, text):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = path + '.tmp'
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, 'w', encoding='utf-8') as f:
        f.write(text)
    os.chmod(tmp, 0o600)
    os.replace(tmp, path)


def bk_secrets():
    try:
        with open(BK_SECRETS, encoding='utf-8') as f:
            return json.load(f)
    except Exception:
        return {}


def bk_secret_set(key, value):
    d = bk_secrets()
    if value is None:
        d.pop(key, None)
    else:
        d[key] = value
    root_file_write(BK_SECRETS, json.dumps(d))


def bk_auto_pw():
    try:
        return open(BK_KEY, encoding='utf-8').read().rstrip('\n') or None
    except Exception:
        return None


def hwid_info():
    """HWID и модель для подписки. /etc/vpngw/hwid — сохранённые при переезде, чтобы подписка не считала
    новый сервер ещё одним устройством."""
    hw, model = '', ''
    try:
        for line in open('/etc/vpngw/hwid', encoding='utf-8'):
            k, _, v = line.strip().partition('=')
            if k == 'HWID':
                hw = v.strip()
            elif k == 'MODEL':
                model = v.strip()
    except Exception:
        pass
    if not hw:
        try:
            hw = open('/etc/machine-id').read().strip()
        except Exception:
            hw = ''
    return hw, model or 'Ubuntu-Gateway-' + platform.node()


def lan_ip():
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(('192.0.2.1', 9))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except Exception:
        return ''


def bk_files():
    out = []
    for base in BK_PATHS:
        if os.path.isfile(base):
            out.append(base)
        elif os.path.isdir(base):
            for root, dirs, files in os.walk(base):
                dirs.sort()
                for fn in sorted(files):
                    p = os.path.join(root, fn)
                    if os.path.isfile(p) and not os.path.islink(p) and not fn.endswith('.tmp'):
                        out.append(p)
    return out


def openssl_enc(data, pw, decrypt=False):
    argv = ['openssl', 'enc', '-aes-256-cbc', '-pbkdf2', '-iter', '200000', '-md', 'sha256', '-pass', 'env:VPNGW_BK_PW']
    argv += ['-d'] if decrypt else ['-salt']
    env = dict(os.environ, VPNGW_BK_PW=pw)
    r = subprocess.run(argv, input=data, capture_output=True, timeout=120, env=env)
    if r.returncode != 0:
        raise RuntimeError('неверный пароль или файл повреждён' if decrypt else
                           'openssl: ' + r.stderr.decode(errors='ignore')[-200:])
    return r.stdout


BK_MAC_TAG = b'\nVPNGW-MAC1:'           # хвост файла: HMAC-SHA256 от зашифрованного (encrypt-then-MAC)


def bk_mac(ct, pw):
    import hmac
    key = hashlib.pbkdf2_hmac('sha256', pw.encode(), ct[8:16] + b'vpngw-mac', 200000)
    return hmac.new(key, ct, hashlib.sha256).hexdigest().encode()


def bk_seal(ct, pw):
    return ct + BK_MAC_TAG + bk_mac(ct, pw) + b'\n'


def bk_open(data, pw):
    """Файл копии → (шифротекст, есть ли подпись). Подпись не сошлась — копию изменили или пароль не тот."""
    import hmac
    i = data.rfind(BK_MAC_TAG)
    if i < 0 or len(data) - i != len(BK_MAC_TAG) + 65:
        return data, False                  # копия до 2.6.1 — без подписи
    ct, mac = data[:i], data[i + len(BK_MAC_TAG):-1]
    if not hmac.compare_digest(mac, bk_mac(ct, pw)):
        raise RuntimeError('неверный пароль или копия изменена (подпись не сходится)')
    return ct, True


def bk_manifest():
    w = wg_state()
    hw, model = hwid_info()
    e = wg_eps()
    return {'format': BK_FORMAT, 'version': BOT_VERSION, 'created': time.time(),
            'created_text': time.strftime('%d.%m.%Y %H:%M'), 'host': platform.node(), 'gw_name': GW_NAME,
            'hwid': hw, 'model': model, 'lan_ip': lan_ip(), 'ep_domain': e.get('domain', ''),
            'ep_ip': e.get('ip', ''), 'wg_port': wg_port(), 'wg_net': WG_NET,
            'peers': len(w['peers']), 'subs': len(state.get('subs') or []),
            'vps': len(state.get('vps') or []), 'admins': len(state['admins']),
            'email': bool(email_cfg()['to']), 'owner': OWNER,
            'vps_list': [x.get('name') or x.get('host') for x in (state.get('vps') or {}).values()],
            'nodes': [n.get('name') for n in (state.get('nodes') or {}).values()]}


def bk_make(pw, why='вручную'):
    """Собрать, зашифровать и проверить копию. → (путь, manifest)"""
    import io
    import tarfile
    if len(pw) < 8:
        raise RuntimeError('пароль короче 8 символов')
    save_state()                       # в копию — актуальное состояние, а не то, что было на диске
    man = bk_manifest()
    man['why'] = why
    buf = io.BytesIO()
    files = bk_files()
    with tarfile.open(fileobj=buf, mode='w:gz') as tar:
        body = json.dumps(man, ensure_ascii=False, indent=1).encode()
        ti = tarfile.TarInfo('manifest.json')
        ti.size, ti.mtime, ti.mode = len(body), int(time.time()), 0o600
        tar.addfile(ti, io.BytesIO(body))
        for p in files:
            tar.add(p, arcname='files' + p, recursive=False)
    enc = bk_seal(openssl_enc(buf.getvalue(), pw), pw)
    # проверка: подпись, расшифровка тем же паролем и чтение архива
    dec = openssl_enc(bk_open(enc, pw)[0], pw, decrypt=True)
    with tarfile.open(fileobj=io.BytesIO(dec), mode='r:gz') as tar:
        names = tar.getnames()
        m2 = json.load(tar.extractfile('manifest.json'))
    if m2.get('created') != man['created'] or len(names) != len(files) + 1:
        raise RuntimeError('проверка копии не прошла: архив не совпадает')
    os.makedirs(BK_DIR, mode=0o700, exist_ok=True)
    os.chmod(BK_DIR, 0o700)
    host = re.sub(r'[^A-Za-z0-9-]+', '-', platform.node())[:30] or 'gw'
    name = f'vpngw-backup-{host}-{time.strftime("%Y-%m-%d_%H%M%S")}.vpngw'
    path = os.path.join(BK_DIR, name)
    n = 1
    while os.path.exists(path):
        n += 1
        path = os.path.join(BK_DIR, name.replace('.vpngw', f'-{n}.vpngw'))
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, 'wb') as f:
        f.write(enc)
    for old in bk_list()[BK_KEEP:]:
        try:
            os.remove(os.path.join(BK_DIR, old['name']))
        except Exception:
            pass
    man['size'] = len(enc)
    man['files'] = len(files)
    return path, man


def bk_list():
    try:
        names = [n for n in os.listdir(BK_DIR) if n.endswith('.vpngw')]
    except FileNotFoundError:
        return []
    out = []
    for n in names:
        try:
            st = os.stat(os.path.join(BK_DIR, n))
            out.append({'name': n, 'size': st.st_size, 'ts': st.st_mtime})
        except Exception:
            pass
    return sorted(out, key=lambda x: -x['ts'])


def bk_caption(man, name):
    return (f'💾 <b>Резервная копия шлюза</b> · {h(man.get("created_text", ""))}\n'
            f'Версия {h(man.get("version", "?"))}, клиентов WireGuard: {man.get("peers", 0)}, '
            f'подписок: {man.get("subs", 0)}\n<code>{h(name)}</code>\n\n'
            'Восстановление: установщик → «Восстановить из бэкапа». Нужен пароль этой копии.')


def sftp_target():
    s = bk_cfg()['sftp']
    return {'host': s.get('host'), 'port': s.get('port') or 22, 'user': s.get('user')}


def sftp_run(batch, timeout=180):
    s = bk_cfg()['sftp']
    if not s.get('host'):
        raise RuntimeError('SFTP не настроен')
    ssh_ensure_key()
    auth = {'pw': bk_secrets().get('sftp_pw', '')} if s.get('auth') == 'pw' else None
    argv, env = ssh_argv(sftp_target(), auth, strict='accept-new')
    target = argv.pop()
    argv[0] = 'sftp'
    i = argv.index('-p')
    argv[i] = '-P'
    if auth:
        argv += ['-o', 'BatchMode=no']      # sftp -b сам включает BatchMode и не спросит пароль
    argv += ['-b', '-', target]
    try:
        r = subprocess.run(argv, input=batch, capture_output=True, text=True, timeout=timeout, env=env,
                           start_new_session=True)
    except subprocess.TimeoutExpired:
        raise RuntimeError('SFTP: сервер не ответил вовремя')
    except FileNotFoundError:
        raise RuntimeError('нет программы sftp — sudo apt install -y openssh-client')
    if r.returncode != 0:
        raise RuntimeError('SFTP: ' + ssh_err(r.stderr or r.stdout))
    return r.stdout


def sftp_q(p):
    return '"' + p.replace('\\', '\\\\').replace('"', '\\"') + '"'


def sftp_put(path):
    d = (bk_cfg()['sftp'].get('path') or '').rstrip('/')
    cmds = []
    if d:
        acc = ''
        for part in [x for x in d.split('/') if x]:
            acc = (acc + '/' + part) if (acc or d.startswith('/')) else part
            cmds.append(f'-mkdir {sftp_q(acc)}')
    dest = (d + '/' if d else '') + os.path.basename(path)
    cmds.append(f'put {sftp_q(path)} {sftp_q(dest + ".part")}')
    cmds.append(f'rename {sftp_q(dest + ".part")} {sftp_q(dest)}')
    sftp_run('\n'.join(cmds) + '\n')
    return dest


def yd_auth():
    y = bk_cfg()['yd']
    pw = bk_secrets().get('yd_pw', '')
    if not y.get('login') or not pw:
        raise RuntimeError('Яндекс.Диск не настроен')
    return 'Basic ' + base64.b64encode(f'{y["login"]}:{pw}'.encode()).decode()


def yd_req(method, path, data=None, headers=None, timeout=60):
    req = urllib.request.Request(YD_DAV + urllib.parse.quote(path), data=data, method=method,
                                 headers=dict({'Authorization': yd_auth(), 'User-Agent': 'vpn-gateway'}, **(headers or {})))
    try:
        with direct_opener.open(req, timeout=timeout) as r:
            return r.status
    except urllib.error.HTTPError as e:
        if e.code == 401:
            raise RuntimeError('Яндекс.Диск: неверный логин или пароль приложения')
        return e.code


def yd_dir():
    return '/' + (bk_cfg()['yd'].get('path') or 'vpngw-backups').strip('/')


def yd_put(path):
    d = yd_dir()
    acc = ''
    for part in [x for x in d.split('/') if x]:
        acc += '/' + part
        code = yd_req('MKCOL', acc)
        if code not in (201, 405, 409):
            raise RuntimeError(f'Яндекс.Диск: не удалось создать папку {acc} (код {code})')
    data = open(path, 'rb').read()
    dest = f'{d}/{os.path.basename(path)}'
    code = yd_req('PUT', dest, data, {'Content-Type': 'application/octet-stream',
                                      'Sha256': hashlib.sha256(data).hexdigest(),
                                      'Etag': hashlib.md5(data).hexdigest()}, timeout=300)
    if code not in (200, 201, 204):
        raise RuntimeError(f'Яндекс.Диск: загрузка не удалась (код {code})')
    return dest


def bk_send(dest, path, man, chat=None):
    """Отправить копию в одно место. → текст результата"""
    name = os.path.basename(path)
    if dest == 'tg':
        r = tg_file('sendDocument', chat or OWNER, 'document', name, open(path, 'rb').read(),
                    bk_caption(man, name), ttl_kind='backup')
        if not r:
            raise RuntimeError('Telegram не принял файл')
        return 'в этот чат'
    if dest == 'mail':
        e = email_cfg()
        if not (e['smtp'].get('host') and e['to']):
            raise RuntimeError('почта не настроена')
        send_mail(f'{GW_NAME}: резервная копия {man.get("created_text", "")}',
                  plain(bk_caption(man, name)) + '\n\nФайл зашифрован паролем — без пароля его не открыть.',
                  attachments=[(name, open(path, 'rb').read(), 'application', 'octet-stream')])
        return ', '.join(e['to'])
    if dest == 'sftp':
        return sftp_put(path)
    if dest == 'yd':
        return 'Яндекс.Диск ' + yd_put(path)
    raise RuntimeError('неизвестное место')


def bk_dest_ready(dest):
    b = bk_cfg()
    if dest == 'tg':
        return True
    if dest == 'mail':
        e = email_cfg()
        return bool(e['smtp'].get('host') and e['to'])
    if dest == 'sftp':
        return bool(b['sftp'].get('host'))
    if dest == 'yd':
        return bool(b['yd'].get('login') and bk_secrets().get('yd_pw'))
    return False


def bk_next_run(after=None, days=0):
    b = bk_cfg()
    base = datetime.fromtimestamp(after or time.time())
    t = base.replace(hour=int(b.get('hour', 3)), minute=0, second=0, microsecond=0) + timedelta(days=days)
    if t.timestamp() <= (after or time.time()):
        t += timedelta(days=1)
    return t.timestamp()


def bk_run_auto():
    b = bk_cfg()
    pw = bk_auto_pw()
    res, errs = [], []
    try:
        if not pw:
            raise RuntimeError('не задан пароль автобэкапа')
        path, man = bk_make(pw, 'автоматически')
    except Exception as ex:
        log('backup:', ex)
        with lock:
            b.update(last=time.time(), last_ok=False, last_err=str(ex)[:300], next=bk_next_run(days=1))
            save_state()
        notify('backup', f'🔴 <b>Автобэкап не создан</b>\n\n{h(str(ex))[:300]}\nСледующая попытка завтра в '
                         f'{b.get("hour", 3)}:00.', keep=True)
        add_event(f'Автобэкап не создан: {ex}')
        return
    for dest in b['dest']:
        label = dict(BK_DEST).get(dest, dest)
        try:
            res.append(f'{label}: ✅ {h(bk_send(dest, path, man))}')
        except Exception as ex:
            errs.append(f'{label}: 🔴 {h(str(ex))[:200]}')
    with lock:
        b.update(last=time.time(), last_ok=not errs, last_err='; '.join(plain(x).replace('🔴 ', '') for x in errs)[:300],
                 last_name=os.path.basename(path), next=bk_next_run(days=int(b['every'])))
        save_state()
    add_event('Автобэкап создан' + (' (не все места получили копию)' if errs else ''))
    text = ('💾 <b>Автобэкап создан и проверен</b>' if not errs else '⚠️ <b>Автобэкап создан, но не везде отправлен</b>')
    text += f'\n\n<code>{h(os.path.basename(path))}</code>, {fmt_bytes(man["size"])}\n' + '\n'.join(res + errs)
    if not b['dest']:
        text += '\nКопия лежит только на сервере (места отправки не выбраны).'
    text += f'\n\nСледующий: {time.strftime("%d.%m.%Y %H:%M", time.localtime(b["next"]))}'
    notify('backup', text, keep=bool(errs), auto=not errs and bool(b['dest']))


def backup_tick():
    b = bk_cfg()
    if not b['auto']:
        return
    if not b.get('next'):
        with lock:
            b['next'] = bk_next_run()
            save_state()
        return
    if time.time() >= b['next'] and BK_LOCK.acquire(blocking=False):
        def job():
            try:
                bk_run_auto()
            except Exception:
                log('backup:', traceback.format_exc())
            finally:
                BK_LOCK.release()
        threading.Thread(target=job, daemon=True).start()


def scr_bk(uid, note=''):
    b = bk_cfg()
    copies = bk_list()
    pw = bool(bk_auto_pw())
    lines = ['💾 <b>Резервные копии</b>', '',
             'В копию входят настройки шлюза, подписки, ключи и клиенты WireGuard, серверы VLESS, '
             'почта, бот и админы. Файл шифруется паролем (AES-256): без пароля его не открыть и не восстановить.', '']
    if b['auto']:
        lines.append(f'🔁 Автобэкап: <b>включён</b>, раз в {b["every"]} дн. в {b.get("hour", 3)}:00')
        if b.get('next'):
            lines.append(f'    следующий: {time.strftime("%d.%m.%Y %H:%M", time.localtime(b["next"]))}')
    else:
        lines.append('🔁 Автобэкап: <b>выключен</b>')
    lines.append('🔑 Пароль автобэкапа: ' + ('задан' if pw else '<i>не задан</i>'))
    dests = [dict(BK_DEST)[d] for d in b['dest'] if d in dict(BK_DEST)]
    lines.append('📤 Куда отправлять: ' + (', '.join(dests) if dests else 'только на сервер'))
    if b.get('last'):
        lines.append(f'🕓 Последний автобэкап: {fmt_date(b["last"])} {time.strftime("%H:%M", time.localtime(b["last"]))} '
                     + ('✅' if b.get('last_ok') else f'🔴 {h(b.get("last_err", ""))[:200]}'))
    lines.append(f'🗂 На сервере: {len(copies)} из {BK_KEEP} последних')
    if note:
        lines += ['', note]
    kb = [[btn('💾 Сделать бэкап сейчас', 'bk:now')],
          [btn('⏸ Выключить автобэкап' if b['auto'] else '▶️ Включить автобэкап', 'bk:auto')],
          [btn(('• ' if b['every'] == d else '') + f'раз в {d} дн.', f'bk:ev:{d}') for d in BK_EVERY],
          [btn('🔑 Пароль автобэкапа', 'bk:pw'), btn('📤 Куда отправлять', 'bk:dst')]]
    if copies:
        kb.append([btn(f'🗂 Копии на сервере ({len(copies)})', 'bk:list')])
    kb.append([btn('⬅️ Настройки', 'set'), btn('🏠 Меню', 'menu')])
    return '\n'.join(lines), kb


def scr_bk_dst(uid, note=''):
    b = bk_cfg()
    s, y = b['sftp'], b['yd']
    lines = ['📤 <b>Куда отправлять автобэкап</b>', '',
             'Отметьте места. Копия в любом случае хранится на сервере (последние 5).', '',
             '✈️ Telegram — файл придёт в этот чат и удалится через '
             + dict(CLEAN_TTLS).get(clean_cfg(uid)['backup'], '?').replace('не удалять', '— никогда')
             + ' (🧹 Чистый чат). Сохраните его к себе.',
             '📧 Почта — вложением на адреса уведомлений: ' + (h(', '.join(email_cfg()['to'])) or '<i>не настроена</i>'),
             '📁 SFTP — ' + (f'<code>{h(s["user"])}@{h(s["host"])}:{s.get("port") or 22}{h(s.get("path") or "")}</code>, '
                            + ('пароль' if s.get('auth') == 'pw' else 'ключ бота') if s.get('host') else '<i>не настроен</i>'),
             '☁️ Яндекс.Диск — ' + (f'{h(y["login"])}, папка <code>{h(yd_dir())}</code>' if y.get('login')
                                   else '<i>не настроен</i>')]
    if note:
        lines += ['', note]
    kb = []
    for d, label in BK_DEST:
        on = d in b['dest']
        kb.append([btn(('✅ ' if on else '⬜ ') + label, f'bk:dt:{d}')])
    kb.append([btn('📁 Настроить SFTP', 'bk:sftp'), btn('☁️ Настроить Я.Диск', 'bk:yd')])
    row = []
    if s.get('host'):
        row.append(btn('🔎 Проверить SFTP', 'bk:sftpt'))
    if y.get('login'):
        row.append(btn('🔎 Проверить Я.Диск', 'bk:ydt'))
    if row:
        kb.append(row)
    kb.append([btn('⬅️ Резервные копии', 'bk')])
    return '\n'.join(lines), kb


def scr_bk_list(uid, note=''):
    copies = bk_list()
    lines = ['🗂 <b>Копии на сервере</b>', '', f'Хранятся последние {BK_KEEP} в <code>{BK_DIR}</code>.', '']
    kb = []
    for i, c in enumerate(copies):
        when = time.strftime('%d.%m.%Y %H:%M', time.localtime(c['ts']))
        lines.append(f'{i + 1}. {when} · {fmt_bytes(c["size"])}')
        kb.append([btn(f'📥 {when}', f'bk:get:{c["name"][-30:]}')])
    if note:
        lines += ['', note]
    kb.append([btn('⬅️ Резервные копии', 'bk')])
    return '\n'.join(lines), kb


def bk_by_suffix(sfx):
    for c in bk_list():
        if c['name'].endswith(sfx):
            return os.path.join(BK_DIR, c['name'])
    return None


def bk_result_screen(uid, path, man, sent):
    name = os.path.basename(path)
    note = (f'✅ <b>Копия создана и проверена</b> (расшифрована и прочитана)\n<code>{h(name)}</code>, '
            f'{fmt_bytes(man["size"])}, файлов: {man["files"]}\n' + sent)
    t, kb = scr_bk(uid, note)
    extra = [btn(f'📤 {label}', f'bk:to:{d}:{name[-30:]}') for d, label in BK_DEST[1:] if bk_dest_ready(d)]
    if extra:
        kb[:0] = [extra[i:i + 3] for i in range(0, len(extra), 3)]
    return t, kb


def handle_bk(uid, data, chat, mid):
    b = bk_cfg()
    who = admin_name(uid)
    parts = data.split(':')
    act = parts[1] if len(parts) > 1 else ''
    if act == 'now':
        kb = []
        if bk_auto_pw():
            kb.append([btn('🔑 С паролем автобэкапа', 'bk:nowa')])
        kb.append([btn('✖️ Отмена', 'bk')])
        awaiting[uid] = ('bk_pw1', {'mode': 'now'})
        return ('💾 <b>Новая резервная копия</b>\n\nПридумайте пароль для этой копии и отправьте его сообщением '
                '(не короче 8 символов). Сообщение с паролем сразу удалится из чата, а сам пароль нигде не сохраняется.'
                '\n\n⚠️ Запишите пароль: без него копию не восстановить.\n\nОтмена: /cancel', kb)
    if act == 'nowa':
        pw = bk_auto_pw()
        if not pw:
            return scr_bk(uid, '⚠️ Пароль автобэкапа не задан.')
        return bk_now(uid, chat, mid, pw)
    if act == 'pw':
        awaiting[uid] = ('bk_pw1', {'mode': 'auto'})
        return ('🔑 <b>Пароль автобэкапа</b>\n\nОтправьте пароль (не короче 8 символов). Он хранится на сервере '
                f'в файле, доступном только root (<code>{BK_KEY}</code>), и нужен для восстановления любой '
                'автоматической копии. Сообщение с паролем сразу удалится из чата.\n\n⚠️ Запишите пароль.'
                + ('\n\nℹ️ Пароль уже задан. Новый будет у следующих копий, а уже сделанные останутся с прежним.'
                   if bk_auto_pw() else '')
                + '\n\nОтмена: /cancel', [[btn('✖️ Отмена', 'bk')]])
    if act == 'auto':
        if not b['auto'] and not bk_auto_pw():
            awaiting[uid] = ('bk_pw1', {'mode': 'auto', 'enable': True})
            return ('🔑 <b>Сначала пароль</b>\n\nДля автобэкапа нужен постоянный пароль. Отправьте его '
                    '(не короче 8 символов). Сообщение удалится из чата.\n\n⚠️ Запишите пароль.\n\nОтмена: /cancel',
                    [[btn('✖️ Отмена', 'bk')]])
        with lock:
            b['auto'] = not b['auto']
            b['next'] = bk_next_run() if b['auto'] else None
            save_state()
        add_event(f'{who}: автобэкап ' + ('включён' if b['auto'] else 'выключен'))
        return scr_bk(uid, '✅ Автобэкап включён' if b['auto'] else '⏸ Автобэкап выключен')
    if act == 'ev' and len(parts) > 2 and int(parts[2]) in BK_EVERY:
        with lock:
            b['every'] = int(parts[2])
            if b['auto'] and b.get('last'):
                b['next'] = max(bk_next_run(b['last'], days=b['every']), bk_next_run())
            save_state()
        return scr_bk(uid, f'✅ Раз в {b["every"]} дн.')
    if act == 'dst':
        return scr_bk_dst(uid)
    if act == 'dt' and len(parts) > 2:
        d = parts[2]
        if d in b['dest']:
            b['dest'].remove(d)
            note = ''
        elif not bk_dest_ready(d):
            return scr_bk_dst(uid, '⚠️ Сначала настройте это место' + (' (⚙️ Настройки → 📧 Почта)' if d == 'mail' else '') + '.')
        else:
            b['dest'].append(d)
            note = ''
        with lock:
            save_state()
        return scr_bk_dst(uid, note)
    if act == 'sftp':
        awaiting[uid] = ('bk_sftp', None)
        return ('📁 <b>SFTP для резервных копий</b>\n\nОтправьте адрес в виде\n<code>пользователь@сервер:порт/папка</code>\n'
                'Например: <code>backup@nas.example.ru:22/backups/vpngw</code> или <code>root@192.168.1.20/srv/backup</code>.\n'
                'Порт можно не указывать (22). Папка создастся сама.\n\nОтмена: /cancel', [[btn('✖️ Отмена', 'bk:dst')]])
    if act == 'sfa' and len(parts) > 2:      # способ входа SFTP
        if parts[2] == 'key':
            with lock:
                b['sftp']['auth'] = 'key'
                save_state()
            bk_secret_set('sftp_pw', None)
            pub = ssh_ensure_key()
            return (f'🔑 <b>Вход по ключу бота</b>\n\nДобавьте эту строку в файл <code>~/.ssh/authorized_keys</code> '
                    f'пользователя на сервере SFTP:\n\n<code>{h(pub)}</code>\n\nЗатем нажмите «Проверить».',
                    [[btn('🔎 Проверить SFTP', 'bk:sftpt')], [btn('⬅️ Куда отправлять', 'bk:dst')]])
        awaiting[uid] = ('bk_sftp_pw', None)
        return ('🔒 Отправьте пароль пользователя SFTP. Он сохранится на сервере в файле только для root, '
                'сообщение удалится из чата.\n\nОтмена: /cancel', [[btn('✖️ Отмена', 'bk:dst')]])
    if act == 'sftpt':
        edit(chat, mid, '🔎 Проверяю SFTP…')
        try:
            d = b['sftp'].get('path') or '.'
            sftp_run(f'-mkdir {sftp_q(d)}\ncd {sftp_q(d)}\npwd\n', 60)
            note = '✅ SFTP работает, папка доступна.'
        except Exception as ex:
            note = f'🔴 {h(str(ex))[:300]}'
        return scr_bk_dst(uid, note)
    if act == 'yd':
        awaiting[uid] = ('bk_yd_login', None)
        return ('☁️ <b>Яндекс.Диск</b>\n\nКопии загружаются по WebDAV. Нужен <b>пароль приложения</b> '
                '(обычный пароль не подойдёт):\nid.yandex.ru → Безопасность → Пароли приложений → '
                '«Файлы (WebDAV)».\n\nСначала отправьте логин Яндекса, например <code>ivanov@yandex.ru</code>.'
                '\n\nОтмена: /cancel', [[btn('✖️ Отмена', 'bk:dst')]])
    if act == 'ydt':
        edit(chat, mid, '🔎 Проверяю Яндекс.Диск…')
        try:
            code = yd_req('PROPFIND', '/', headers={'Depth': '0'}, timeout=30)
            note = '✅ Яндекс.Диск: вход выполнен.' if code in (200, 207) else f'🔴 Яндекс.Диск ответил кодом {code}'
        except Exception as ex:
            note = f'🔴 {h(str(ex))[:300]}'
        return scr_bk_dst(uid, note)
    if act == 'list':
        return scr_bk_list(uid)
    if act == 'get' and len(parts) > 2:
        path = bk_by_suffix(parts[2])
        if not path:
            return scr_bk_list(uid, '⚠️ Копия не найдена')
        man = {'created_text': time.strftime('%d.%m.%Y %H:%M', time.localtime(os.path.getmtime(path))),
               'version': '?'}
        tg_file('sendDocument', chat, 'document', os.path.basename(path), open(path, 'rb').read(),
                f'💾 <b>Резервная копия</b> · {h(man["created_text"])}\n<code>{h(os.path.basename(path))}</code>\n'
                'Пароль — тот, с которым её создавали.', ttl_kind='backup')
        t, kb = scr_bk_list(uid, '📥 Файл отправлен выше.')
        send(chat, t, kb)
        return None
    if act == 'to' and len(parts) > 3:
        path = bk_by_suffix(parts[3])
        if not path:
            return scr_bk(uid, '⚠️ Копия не найдена (могла удалиться как старая)')
        edit(chat, mid, '📤 Отправляю…')
        try:
            where = bk_send(parts[2], path, {'created_text': time.strftime('%d.%m.%Y %H:%M',
                                                                           time.localtime(os.path.getmtime(path)))})
            note = f'✅ Отправлено: {h(where)}'
        except Exception as ex:
            note = f'🔴 {h(str(ex))[:300]}'
        return scr_bk(uid, note)
    return scr_bk(uid)


def bk_now(uid, chat, mid, pw):
    if not BK_LOCK.acquire(blocking=False):
        return scr_bk(uid, '⏳ Копия уже создаётся, подождите.')
    try:
        if mid:
            edit(chat, mid, '💾 Создаю копию и проверяю её…')
        else:
            send(chat, '💾 Создаю копию и проверяю её…')
        try:
            path, man = bk_make(pw)
        except Exception as ex:
            log('backup:', traceback.format_exc())
            return scr_bk(uid, f'🔴 Копия не создана: {h(str(ex))[:300]}')
        add_event(f'{admin_name(uid)} создал резервную копию')
        try:
            bk_send('tg', path, man, chat)
            sent = '📥 Файл — ниже. Сохраните его в надёжное место.'
        except Exception as ex:
            sent = f'🔴 В Telegram не отправилась: {h(str(ex))[:200]}. Копия лежит на сервере.'
    finally:
        BK_LOCK.release()
    t, kb = bk_result_screen(uid, path, man, sent)
    send(chat, t, kb)
    return None


def handle_bk_input(uid, chat, kind, wdata, text):
    b = bk_cfg()
    if kind in ('bk_pw1', 'bk_pw2'):
        pw = text
        if kind == 'bk_pw1':
            if len(pw) < 8:
                send(chat, '⚠️ Пароль короче 8 символов. Придумайте подлиннее и отправьте ещё раз, или /cancel.')
                return
            awaiting[uid] = ('bk_pw2', dict(wdata, pw=pw))
            send(chat, '🔁 Отправьте этот же пароль ещё раз — для проверки.\n\nОтмена: /cancel')
            return
        if pw != wdata['pw']:
            awaiting[uid] = ('bk_pw1', {k: v for k, v in wdata.items() if k != 'pw'})
            send(chat, '⚠️ Пароли не совпали. Отправьте новый пароль ещё раз, или /cancel.')
            return
        awaiting.pop(uid, None)
        if wdata['mode'] == 'now':
            res = bk_now(uid, chat, None, pw)
            if res:
                send(chat, *res)
            return
        root_file_write(BK_KEY, pw + '\n')
        with lock:
            if wdata.get('enable'):
                b['auto'] = True
                b['next'] = bk_next_run()
            save_state()
        add_event(f'{admin_name(uid)} задал пароль автобэкапа')
        t, kb = scr_bk(uid, '✅ Пароль сохранён' + (', автобэкап включён' if wdata.get('enable') else ''))
        send(chat, t, kb)
        return
    if kind == 'bk_sftp':
        m = re.match(r'^([A-Za-z0-9_.-]{1,32})@([A-Za-z0-9.-]+)(?::(\d{1,5}))?(/.*)?$', text.strip())
        if not m:
            send(chat, 'Нужно в виде <code>user@host:22/папка</code>. Ещё раз или /cancel.')
            return
        awaiting.pop(uid, None)
        with lock:
            b['sftp'] = {'user': m.group(1), 'host': m.group(2), 'port': int(m.group(3) or 22),
                         'path': (m.group(4) or '').rstrip('/') or '', 'auth': b['sftp'].get('auth', 'key')}
            save_state()
        send(chat, f'📁 SFTP: <code>{h(text.strip())}</code>\n\nКак входить на сервер?',
             [[btn('🔑 Ключом бота', 'bk:sfa:key'), btn('🔒 Паролем', 'bk:sfa:pw')], [btn('⬅️ Куда отправлять', 'bk:dst')]])
        return
    if kind == 'bk_sftp_pw':
        awaiting.pop(uid, None)
        bk_secret_set('sftp_pw', text)
        with lock:
            b['sftp']['auth'] = 'pw'
            save_state()
        send(chat, '🔎 Проверяю SFTP…')
        try:
            d = b['sftp'].get('path') or '.'
            sftp_run(f'-mkdir {sftp_q(d)}\ncd {sftp_q(d)}\npwd\n', 60)
            note = '✅ Пароль сохранён, SFTP работает.'
        except Exception as ex:
            note = f'⚠️ Пароль сохранён, но проверка не прошла: {h(str(ex))[:300]}'
        t, kb = scr_bk_dst(uid, note)
        send(chat, t, kb)
        return
    if kind == 'bk_yd_login':
        login = text.strip()
        if not re.match(r'^[A-Za-z0-9_.@+-]{2,64}$', login):
            send(chat, 'Это не похоже на логин Яндекса. Ещё раз или /cancel.')
            return
        awaiting[uid] = ('bk_yd_pw', login)
        send(chat, '🔒 Теперь отправьте <b>пароль приложения</b> «Файлы (WebDAV)». Сообщение удалится из чата.'
                   '\n\nОтмена: /cancel')
        return
    if kind == 'bk_yd_pw':
        awaiting.pop(uid, None)
        bk_secret_set('yd_pw', text.strip())
        with lock:
            b['yd'] = {'login': wdata, 'path': b['yd'].get('path') or 'vpngw-backups'}
            save_state()
        send(chat, '🔎 Проверяю Яндекс.Диск…')
        try:
            code = yd_req('PROPFIND', '/', headers={'Depth': '0'}, timeout=30)
            note = ('✅ Яндекс.Диск подключён. Копии будут в папке ' + f'<code>{h(yd_dir())}</code>.'
                    if code in (200, 207) else f'⚠️ Яндекс.Диск ответил кодом {code}')
        except Exception as ex:
            note = f'⚠️ {h(str(ex))[:300]}'
        if note.startswith('✅') and 'yd' not in b['dest']:
            b['dest'].append('yd')
            with lock:
                save_state()
            note += ' Отправка туда включена.'
        t, kb = scr_bk_dst(uid, note)
        send(chat, t, kb)
        return


# ---------------- чистый чат: настройки ----------------
def scr_clean(uid, note=''):
    c = clean_cfg(uid)
    names = dict(CLEAN_TTLS)
    lines = ['🧹 <b>Чистый чат</b>', '',
             'В чате всегда одно меню: новые экраны заменяют старое, ваши сообщения и команды удаляются '
             'после обработки. Ниже — когда удалять остальное.', '',
             f'🔳 QR-коды и конфиги: <b>{names.get(c["files"], "?")}</b>',
             f'💾 Файлы резервных копий: <b>{names.get(c["backup"], "?")}</b>',
             f'🔔 Обычные уведомления: <b>{names.get(c["notif"], "?")}</b>',
             '<i>Важные (VPN упал, нет связи, диск, ошибки бэкапа) висят, пока не нажмёте «✔️ Понятно».</i>', '',
             '<i>Telegram разрешает удалять сообщения только в первые 48 часов.</i>']
    if note:
        lines += ['', note]
    kb = []
    for key, title in (('files', '🔳'), ('backup', '💾'), ('notif', '🔔')):
        opts = CLEAN_TTLS if key != 'notif' else [(86400, '24 часа'), (0, 'не удалять')]
        kb.append([btn(('• ' if c[key] == v else '') + f'{title} {n}', f'cl:{key}:{v}') for v, n in opts])
    kb.append([btn('🧹 Очистить чат сейчас', 'clean')])
    kb.append([btn('⬅️ Настройки', 'set'), btn('🏠 Меню', 'menu')])
    return '\n'.join(lines), kb


# ---------------- MikroTik: проверка роутера, порт, что пускать в VPN ----------------

MT_CHECK_CMD = ('/ip address print terse proplist=address,interface; '
                '/interface wireguard print terse proplist=name,listen-port; '
                '/ip route print terse proplist=dst-address,routing-table,immediate-gw where dst-address=0.0.0.0/0')
MT_PROBE = '1.0.0.1'                 # netwatch проверяет туннель настоящим соединением к этому адресу
MT_PORT = 13240
MT_IFACE = 'wg-vpn-gw'
PRIVATE = [ipaddress.ip_network(x) for x in ('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16')]
MT_ROUTE = {'none': '🔒 Только туннель', 'lan': '🏢 Локальная сеть', 'dst': '🎯 Выбранные адреса'}
NET_CANDIDATES = ['10.10.10', '10.10.20', '10.20.30', '10.66.66', '10.99.10', '172.29.29']


def mt_parse(text):
    """Разбор вывода MT_CHECK_CMD (терс или обычный вид). Ключей и паролей там нет."""
    addrs, ports, wan = [], {}, None
    for line in (text or '').splitlines():
        g = re.search(r'immediate-gw=("([^"]*)"|\S+)', line)
        if 'dst-address=0.0.0.0/0' in line and g and not re.search(r'routing-table=(?!main\b)', line):
            v = g.group(2) or g.group(1)
            iface = v.split('%', 1)[1] if '%' in v else (v if not re.match(r'^[\d.]+$', v) else None)
            if iface and not wan and not iface.startswith(MT_IFACE):
                wan = iface
            continue
        m = re.search(r'(?<![\w-])address=(\d{1,3}(?:\.\d{1,3}){3}/\d{1,2})', line)
        if m:
            i = re.search(r'(?<![\w-])interface=("([^"]*)"|\S+)', line)
            try:
                addrs.append((ipaddress.ip_interface(m.group(1)), (i.group(2) or i.group(1)) if i else ''))
            except ValueError:
                pass
            continue
        m = re.search(r'listen-port=(\d{1,5})', line)
        if m:
            n = re.search(r'(?<![\w-])name=("([^"]*)"|\S+)', line)
            ports[int(m.group(1))] = (n.group(2) or n.group(1)) if n else '?'
    if not addrs:      # вставили обычную таблицу (print без terse): берём все адреса вида x.x.x.x/nn
        for m in re.finditer(r'(?<![\d.])(\d{1,3}(?:\.\d{1,3}){3}/\d{1,2})(?![\d.])', text or ''):
            try:
                if m.group(1) != '0.0.0.0/0':
                    addrs.append((ipaddress.ip_interface(m.group(1)), ''))
            except ValueError:
                pass
    return {'addrs': addrs, 'ports': ports, 'wan': wan}


def gw_ext_port():
    try:
        return int(wg_port())
    except Exception:
        return 51820


def gw_listen_port():
    try:
        return int(wg_live()['port'])
    except Exception:
        return gw_ext_port()


def mt_analyze(text, wg_net=None, gw_ip=None):
    """→ что нашли на роутере и чем это грозит туннелю"""
    info = mt_parse(text)
    tunnel = ipaddress.ip_network(f'{wg_net or WG_NET}.0/24')
    gw = ipaddress.ip_address(gw_ip) if gw_ip else None
    conflicts = [(str(a), i) for a, i in info['addrs'] if a.network.overlaps(tunnel)]
    local = bool(gw and any(gw in a.network for a, _ in info['addrs']))
    lans = []
    for a, i in info['addrs']:
        n = a.network
        if n.prefixlen < 32 and any(n.subnet_of(pn) for pn in PRIVATE) and not n.overlaps(tunnel) \
                and str(n) not in lans:
            lans.append(str(n))
    names = set(info['ports'].values())
    iface = MT_IFACE
    k = 2
    while iface in names:
        iface = f'{MT_IFACE}{k}'
        k += 1
    return {'addrs': [(str(a), i) for a, i in info['addrs']], 'ports': info['ports'], 'conflicts': conflicts,
            'local': local, 'lans': lans, 'iface': iface, 'had_iface': MT_IFACE in names, 'wan': info['wan']}


def resolve4(host):
    try:
        return sorted({a[4][0] for a in socket.getaddrinfo(host, None, socket.AF_INET)})
    except Exception:
        return []


def mt_free_port(used, avoid=()):
    p = MT_PORT
    while p in used or p in avoid:
        p += 1
    return p


def free_wg_net(nets, avoid_ips=()):
    """Первая подсеть туннеля, не пересекающаяся с сетями роутера и сервера."""
    busy = [ipaddress.ip_network(n, strict=False) for n in nets]
    for c in NET_CANDIDATES:
        t = ipaddress.ip_network(f'{c}.0/24')
        if not any(t.overlaps(b) for b in busy) and not any(ipaddress.ip_address(x) in t for x in avoid_ips if x):
            return c
    return None


def mt_defaults(name, pub=None):
    """Начальные настройки мастера (новый MikroTik или правка существующего)."""
    if pub:
        p = wg_state()['peers'][pub]
        mt = dict(p.get('mt') or {})
        ctx = {'name': p['name'], 'pub': pub, 'port': mt.get('port', MT_PORT), 'route': mt.get('route', 'none'),
               'nets': list(mt.get('nets', [])), 'dst': list(mt.get('dst', [])), 'local': mt.get('local', False),
               'via': mt.get('via'), 'iface': mt.get('iface', MT_IFACE), 'gw_ip': mt.get('gw_ip') or lan_ip(),
               'wan': mt.get('wan')}
    else:
        ctx = {'name': name, 'pub': None, 'port': MT_PORT, 'route': 'none', 'nets': [], 'dst': [], 'local': False,
               'via': None, 'iface': MT_IFACE, 'gw_ip': lan_ip(), 'wan': None}
    ctx.update(raw='', info=None, step='paste')
    return ctx


def mt_apply_info(ctx):
    """Применить результаты проверки: порт, имя интерфейса, «в той же сети», подсеть по умолчанию."""
    a = mt_analyze(ctx['raw'], gw_ip=ctx['gw_ip'])
    ctx['info'] = a
    if a.get('wan'):
        ctx['wan'] = a['wan']
    if not ctx.get('pub'):
        ctx['iface'] = a['iface']
    used = {pt for pt, n in a['ports'].items() if n != ctx['iface']}   # свой же интерфейс (при правке) не считаем
    avoid = {gw_ext_port()} if a['local'] else set()
    if int(ctx['port']) in used or int(ctx['port']) in avoid:
        ctx['port'] = mt_free_port(used, avoid)
    if not ctx.get('pub'):
        ctx['local'] = a['local']
        if a['local'] and a['lans'] and not ctx['nets']:
            gwnet = [n for n in a['lans'] if ctx['gw_ip'] and ipaddress.ip_address(ctx['gw_ip']) in ipaddress.ip_network(n)]
            ctx['nets'] = gwnet[:1] or a['lans'][:1]
        elif a['lans'] and not ctx['nets']:
            ctx['nets'] = a['lans'][:1]


def mt_warnings(ctx):
    w = []
    a = ctx.get('info')
    tunnel = ipaddress.ip_network(f'{WG_NET}.0/24')
    if a:
        for addr, i in a['conflicts']:
            w.append(f'🔴 На роутере уже есть адрес <code>{addr}</code>' + (f' ({h(i)})' if i else '')
                     + f' — он пересекается с туннелем <code>{tunnel}</code>. Туннель на этом роутере работать '
                     'не будет: смените ту сеть на роутере (подсеть туннеля шлюза менять нельзя — отвалятся все клиенты).')
        used = a['ports'].get(int(ctx['port']))
        if used and used != ctx['iface']:
            w.append(f'🔴 Порт {ctx["port"]} на роутере уже занят интерфейсом «{h(used)}».')
        if a['had_iface'] and not ctx.get('pub') and ctx['iface'] != MT_IFACE:
            w.append(f'ℹ️ Интерфейс {MT_IFACE} на роутере уже есть — новый будет называться {ctx["iface"]}.')
    else:
        w.append('ℹ️ Роутер не проверялся: порт и адреса не сверены с его настройками.')
    if ctx['local'] and int(ctx['port']) == gw_ext_port():
        w.append(f'🔴 Порт {ctx["port"]} пробрасывается на шлюз — MikroTik не сможет слушать его сам. Выберите другой.')
    for n in ctx['nets'] if ctx['route'] == 'lan' else []:
        if ipaddress.ip_network(n).overlaps(tunnel):
            w.append(f'🔴 Сеть {n} пересекается с туннелем {tunnel}.')
    if ctx['route'] == 'lan' and ctx['local']:
        w.append(f'⚠️ Весь интернет сети {", ".join(ctx["nets"]) or "?"} пойдёт через шлюз Ubuntu. Сам шлюз '
                 f'(<code>{h(ctx["gw_ip"])}</code>) и локальные адреса в правилах исключены — петли не будет.')
    if ctx['route'] in ('lan', 'dst'):
        w.append('🛟 Если шлюз или VPN перестанут пропускать трафик, роутер сам переключит сеть напрямую '
                 '(проверка соединением раз в 10 с), а когда всё оживёт — обратно.')
    if ctx['route'] == 'lan':
        w.append(('🚪 Проброшенные снаружи порты отвечают как раньше, через провайдера (внешний интерфейс '
                  f'<b>{h(ctx["wan"])}</b>).') if ctx.get('wan') else
                 '⚠️ Внешний интерфейс роутера не определён — для проброшенных портов используется список '
                 'интерфейсов <b>WAN</b>. Если его на роутере нет, проверьте роутер (вывод команды покажет интерфейс).')
    if ctx['route'] == 'lan' and not ctx['nets']:
        w.append('🔴 Не выбрана сеть, которую пускать в VPN.')
    if ctx['route'] == 'dst' and not ctx['dst']:
        w.append('🔴 Не заданы адреса, которые пускать в VPN.')
    return w


def mt_blocking(ctx):
    return any(x.startswith('🔴') for x in mt_warnings(ctx))


def mt_gw_ip(mt):
    # текущий адрес Ubuntu: после переезда на другой сервер он новый, а не тот, что был при создании
    return lan_ip() or mt.get('gw_ip') or ''


def mt_endpoint(ctx_or_mt, via=None):
    mt = ctx_or_mt
    if mt.get('local'):
        return mt_gw_ip(mt), gw_listen_port()
    host, port = wg_endpoint(via or mt.get('via')).rsplit(':', 1)
    return host, int(port)


def scr_mt(uid, ctx, note=''):
    if ctx['step'] == 'paste':
        got = ''
        if ctx['raw']:
            a = mt_analyze(ctx['raw'], gw_ip=ctx['gw_ip'])
            got = (f'\n\n📥 Получено: адресов {len(a["addrs"])}, интерфейсов WireGuard {len(a["ports"])}. '
                   'Если вывод длинный и пришёл несколькими сообщениями — дошлите остальное, затем «Дальше».')
        text = (f'📡 <b>MikroTik «{h(ctx["name"])}»: проверка роутера</b>\n\n'
                'Чтобы бот подобрал свободный порт и проверил, что подсеть туннеля не занята, выполните в терминале '
                'MikroTik (Winbox → New Terminal) и пришлите сюда весь вывод:\n\n'
                f'<code>{h(MT_CHECK_CMD)}</code>\n\n'
                'Команда ничего не меняет, только показывает адреса и порты. Ключей и паролей в выводе нет.'
                f'{got}\n\nОтмена: /cancel')
        kb = [[btn('✅ Дальше', 'mtw:next')] if ctx['raw'] else [btn('⏭ Пропустить проверку', 'mtw:next')]]
        if ctx['raw']:
            kb.append([btn('🔁 Вставить заново', 'mtw:reset')])
        kb.append([btn('✖️ Отмена', 'mtw:cancel')])
        return text, kb
    a = ctx.get('info')
    host, port = mt_endpoint(ctx)
    lines = [f'📡 <b>MikroTik «{h(ctx["name"])}»</b>' + (' — изменение' if ctx.get('pub') else ''), '',
             '📍 Где роутер: ' + ('<b>в одной сети со шлюзом</b>' if ctx['local'] else '<b>в другом месте</b> (через интернет)'),
             f'    подключается к <code>{h(host)}:{port}</code>',
             f'🔌 Порт WireGuard на роутере: <b>{ctx["port"]}</b>, интерфейс {h(ctx["iface"])}',
             f'🧭 Через VPN: <b>{MT_ROUTE[ctx["route"]]}</b>'
             + (f' — {h(", ".join(ctx["nets"]))}' if ctx['route'] == 'lan' and ctx['nets'] else '')
             + (f' — {len(ctx["dst"])} шт.: {h(", ".join(ctx["dst"][:6]))}' + ('…' if len(ctx['dst']) > 6 else '')
                if ctx['route'] == 'dst' and ctx['dst'] else '')]
    if a:
        lines.append(f'🔎 Роутер проверен: адресов {len(a["addrs"])}, интерфейсов WireGuard {len(a["ports"])}'
                     + (f' (порты {", ".join(map(str, sorted(a["ports"])))})' if a['ports'] else ''))
    lines += ['', '<i>«Только туннель» — роутер подключится к шлюзу, но сам трафик в VPN не отправит (можно '
              'направить позже). «Локальная сеть» — весь интернет выбранной сети через VPN. «Выбранные адреса» — '
              'только трафик к указанным IP и подсетям.</i>']
    warns = mt_warnings(ctx)
    if warns:
        lines += [''] + warns
    if note:
        lines += ['', note]
    kb = [[btn(('• ' if ctx['local'] else '') + '🏠 В этой сети', 'mtw:loc:1'),
           btn(('• ' if not ctx['local'] else '') + '🌍 Удалённо', 'mtw:loc:0')],
          [btn(f'🔌 Порт: {ctx["port"]}', 'mtw:port')],
          [btn(('• ' if ctx['route'] == k else '') + v, f'mtw:rt:{k}') for k, v in MT_ROUTE.items()]]
    if ctx['route'] == 'lan':
        lans = (a or {}).get('lans') or []
        row = [btn(('✅ ' if n in ctx['nets'] else '⬜ ') + n, f'mtw:net:{i}') for i, n in enumerate(lans[:6])]
        for i in range(0, len(row), 2):
            kb.append(row[i:i + 2])
        kb.append([btn('✏️ Указать сеть вручную', 'mtw:netset')])
    if ctx['route'] == 'dst':
        kb.append([btn('✏️ Адреса для VPN', 'mtw:dstset')])
    if not ctx['local'] and both_eps():
        v = ctx.get('via') or 'd'
        kb.append([btn(('• ' if v == 'd' else '') + '🌐 По домену', 'mtw:via:d'),
                   btn(('• ' if v == 'i' else '') + '🔢 По IP', 'mtw:via:i')])
    if not a:
        kb.append([btn('🔎 Проверить роутер', 'mtw:check')])
    kb.append([btn('✅ Сохранить и выдать команды' if ctx.get('pub') else '✅ Создать', 'mtw:go'),
               btn('✖️ Отмена', 'mtw:cancel')])
    return '\n'.join(lines), kb


def mt_save(uid, ctx):
    """Создать пир MikroTik (или сохранить изменения) → pub"""
    mt = {k: ctx.get(k) for k in ('port', 'route', 'nets', 'dst', 'local', 'via', 'iface', 'gw_ip', 'wan')}
    if ctx.get('pub'):
        with lock:
            wg_state()['peers'][ctx['pub']]['mt'] = mt
            save_state()
        add_event(f'{admin_name(uid)} изменил настройки MikroTik «{ctx["name"]}»')
        return ctx['pub']
    pub = wg_new_peer(ctx['name'], 'mikrotik')
    with lock:
        wg_state()['peers'][pub]['mt'] = mt
        save_state()
    add_event(f'{admin_name(uid)} добавил MikroTik «{ctx["name"]}»')
    notify('actions', f'👤 {h(admin_name(uid))} добавил MikroTik «{h(ctx["name"])}»', exclude=uid)
    return pub


def handle_mtw(uid, data, chat, mid):
    kind, ctx = awaiting.get(uid, (None, None))
    if kind != 'mt' or not isinstance(ctx, dict):
        return scr_wg(uid, '⚠️ Мастер MikroTik устарел (бот перезапускался?). Начните заново.')
    act = data.split(':')
    a = act[1] if len(act) > 1 else ''
    arg = act[2] if len(act) > 2 else ''
    if a == 'cancel':
        awaiting.pop(uid, None)
        return scr_wg_peer(uid, ctx['pub']) if ctx.get('pub') and ctx['pub'] in wg_state()['peers'] else scr_wg(uid, '✖️ Отменено')
    if a == 'reset':
        ctx['raw'] = ''
        return scr_mt(uid, ctx)
    if a == 'check':
        ctx['step'] = 'paste'
        return scr_mt(uid, ctx)
    if a == 'next':
        if ctx['raw']:
            mt_apply_info(ctx)
        ctx['step'] = None
        return scr_mt(uid, ctx)
    if a == 'loc':
        ctx['local'] = arg == '1'
        return scr_mt(uid, ctx)
    if a == 'via' and arg in ('d', 'i'):
        ctx['via'] = arg
        return scr_mt(uid, ctx)
    if a == 'rt' and arg in MT_ROUTE:
        ctx['route'] = arg
        return scr_mt(uid, ctx)
    if a == 'net' and arg.isdigit():
        lans = (ctx.get('info') or {}).get('lans') or []
        if int(arg) < len(lans):
            n = lans[int(arg)]
            ctx['nets'] = [x for x in ctx['nets'] if x != n] if n in ctx['nets'] else ctx['nets'] + [n]
        return scr_mt(uid, ctx)
    if a in ('port', 'netset', 'dstset'):
        ctx['step'] = a
        txt = {'port': f'🔌 Отправьте UDP-порт для WireGuard на роутере (1024–65535). Сейчас: {ctx["port"]}.',
               'netset': '🏢 Отправьте сеть роутера, которую пускать в VPN, например <code>192.168.88.0/24</code>. '
                         'Можно несколько через пробел.',
               'dstset': '🎯 Отправьте IP-адреса или подсети через пробел или с новой строки, например '
                         '<code>8.8.8.8 149.154.160.0/20</code>. Доменные имена роутер в маршрутах не понимает — '
                         'только IP.'}[a]
        return txt + '\n\nОтмена: /cancel', [[btn('⬅️ Назад', 'mtw:back')]]
    if a == 'back':
        ctx['step'] = None
        return scr_mt(uid, ctx)
    if a == 'go':
        if mt_blocking(ctx):
            return scr_mt(uid, ctx, '⛔ Сначала исправьте отмеченное 🔴.')
        awaiting.pop(uid, None)
        try:
            pub = mt_save(uid, ctx)
        except Exception as ex:
            return scr_wg(uid, f'🔴 Не удалось создать: <code>{h(str(ex))[:250]}</code>')
        wg_send_conf(chat, pub)
        t, kb = scr_wg_peer(uid, pub, '✅ ' + ('Сохранено. ' if ctx.get('pub') else 'MikroTik добавлен. ')
                            + 'Вставьте команды из файла в терминал MikroTik — лучше в Safe Mode (Ctrl+X), '
                              f'затем проверьте: <code>/ping {WG_NET}.1</code>.')
        send(chat, t, kb)
        return None
    return scr_mt(uid, ctx)


def handle_mt_input(uid, chat, ctx, text, m):
    step = ctx.get('step')
    if step == 'paste':
        if m.get('document'):
            raw = tg_download(m['document']['file_id'], 256 * 1024)
            text = raw.decode('utf-8', 'ignore') if raw else ''
        ctx['raw'] = (ctx['raw'] + '\n' + text)[-200000:]
        t, kb = scr_mt(uid, ctx)
        send(chat, t, kb)
        return
    if step == 'port':
        if not text.strip().isdigit() or not 1024 <= int(text.strip()) <= 65535:
            send(chat, 'Нужен номер порта от 1024 до 65535. Ещё раз или /cancel.')
            return
        ctx['port'] = int(text.strip())
    elif step in ('netset', 'dstset'):
        items, bad = [], []
        for x in re.split(r'[\s,;]+', text.strip()):
            if not x:
                continue
            try:
                n = ipaddress.ip_network(x, strict=False)
                if n.version != 4:
                    raise ValueError
                items.append(str(n))
            except ValueError:
                bad.append(x)
        if bad or not items:
            send(chat, f'Не понял: {h(" ".join(bad[:5]) or text[:50])}. Нужны IP или подсети, например '
                       '<code>192.168.88.0/24</code>. Ещё раз или /cancel.')
            return
        if step == 'netset':
            if not all(any(ipaddress.ip_network(n).subnet_of(p) for p in PRIVATE) for n in items):
                send(chat, 'Локальная сеть должна быть из частных диапазонов (10.x, 172.16–31.x, 192.168.x). '
                           'Для внешних адресов выберите «🎯 Выбранные адреса». Ещё раз или /cancel.')
                return
            ctx['nets'] = list(dict.fromkeys(items))
        else:
            ctx['dst'] = list(dict.fromkeys(items))[:100]
    ctx['step'] = None
    t, kb = scr_mt(uid, ctx)
    send(chat, t, kb)


def mt_conf(p, via=None):
    """Команды RouterOS для MikroTik-клиента. Сеть или адреса — через туннель, а если шлюз или VPN не пропускают
    трафик (netwatch: настоящее соединение через туннель), маршрут выключается и всё идёт напрямую, потом обратно.
    Проброшенные снаружи порты отвечают через провайдера. Скрипт можно выполнять повторно: сначала убирает своё."""
    mt = p.get('mt') or {}
    iface = mt.get('iface') or MT_IFACE
    table = 'via-vpn-gw' if iface == MT_IFACE else f'via-{iface}'
    lport = int(mt.get('port') or MT_PORT)
    host, port = mt_endpoint(mt, via)
    route = mt.get('route', 'none')
    tagc = f'vpn-gateway:{iface}'          # своя метка у каждого интерфейса: удаление не заденет чужие правила
    c = f'comment="{tagc}"'
    srv = f'{WG_NET}.1'
    cmark = f'{iface}-vpn'
    lst = f'{iface}-local'
    find = f'[find comment~"{tagc}"]'
    out = ['# Команды для MikroTik (RouterOS 7.4+). Вставьте в New Terminal целиком, лучше в Safe Mode (Ctrl+X).',
           f'# Подключение «{p["name"]}» к VPN-шлюзу, адрес в туннеле {p["ip"]}, шлюз {host}:{port}',
           '# Сначала убираем то, что добавляли эти команды раньше (на чистом роутере ничего не произойдёт)',
           f'/tool netwatch remove {find}', f'/ip firewall filter remove {find}', f'/ip firewall mangle remove {find}',
           f'/ip firewall nat remove {find}', f'/ip firewall address-list remove {find}', f'/routing rule remove {find}',
           f'/ip route remove {find}', f'/routing table remove [find name={table}]', f'/ip address remove {find}',
           f'/interface wireguard peers remove {find}', f'/interface wireguard remove {find}',
           '# Туннель',
           f'/interface wireguard add name="{iface}" listen-port={lport} mtu=1420 private-key="{p["priv"]}" {c}',
           f'/interface wireguard peers add interface="{iface}" public-key="{wg_server_pub()}" '
           f'preshared-key="{p["psk"]}" endpoint-address={host} endpoint-port={port} '
           f'allowed-address=0.0.0.0/0 persistent-keepalive=25s {c}',
           f'/ip address add address={p["ip"]}/24 interface="{iface}" {c}',
           f'/ip firewall nat add chain=srcnat out-interface="{iface}" action=masquerade {c}',
           f'/ip firewall mangle add chain=forward protocol=tcp tcp-flags=syn out-interface="{iface}" '
           f'action=change-mss new-mss=clamp-to-pmtu passthrough=yes {c}',
           f'/routing table add name={table} fib {c}',
           f'/ip route add dst-address=0.0.0.0/0 gateway={srv}%{iface} routing-table={table} check-gateway=ping {c}',
           f'/routing rule add routing-mark={table} action=lookup table={table} {c}']
    if route in ('lan', 'dst'):
        out.append('# Мимо туннеля: локальные сети' + (' и сам шлюз' if mt.get('local') else ''))
        out += [f'/ip firewall address-list add list={lst} address={n} {c}' for n in PRIVATE + ['100.64.0.0/10']]
        if route == 'dst':
            out += [f'/ip firewall address-list add list={iface}-dst address={n} {c}' for n in mt.get('dst', [])]
        if route == 'lan':
            wan = mt.get('wan')
            out.append('# Соединения, пришедшие снаружи (проброшенные порты), отвечают как раньше — через провайдера')
            out.append(f'/ip firewall mangle add chain=prerouting {f"in-interface={wan}" if wan else "in-interface-list=WAN"} '
                       f'connection-state=new action=mark-connection new-connection-mark={iface}-wan passthrough=yes {c}')
        if mt.get('local') and mt_gw_ip(mt):
            out.append(f'/ip firewall mangle add chain=prerouting src-address={mt_gw_ip(mt)} action=accept '
                       f'comment="{tagc} сам шлюз напрямую"')
        if route == 'lan':
            out.append('# Через VPN: весь интернет этих сетей')
            sel = [f'src-address={n} dst-address-list=!{lst} dst-address-type=!local' for n in mt.get('nets', [])]
        else:
            out.append('# Через VPN: только эти адреса')
            sel = [f'dst-address-list={iface}-dst']
        out += [f'/ip firewall mangle add chain=prerouting {x} in-interface=!{iface} connection-state=new '
                f'connection-mark=no-mark action=mark-connection new-connection-mark={cmark} passthrough=yes {c}'
                for x in sel]
        out += [f'/ip firewall mangle add chain=prerouting connection-mark={cmark} in-interface=!{iface} '
                f'action=mark-routing new-routing-mark={table} passthrough=no {c}',
                '# fasttrack обходит mangle — соединения через туннель пропускаем до него',
                f':do {{ /ip firewall filter add chain=forward connection-mark={cmark} action=accept {c} '
                f'place-before=([/ip firewall filter find action=fasttrack-connection]->0) }} on-error={{}}',
                '# Шлюз жив, но VPN завис: ping проходит, а трафик нет — проверяем настоящим соединением через туннель',
                f'/ip route add dst-address={MT_PROBE}/32 gateway={srv}%{iface} comment="{tagc} проверка"',
                f'/tool netwatch add host={MT_PROBE} type=tcp-conn port=443 interval=10s timeout=3s {c} '
                f'down-script="/ip route disable [find comment=\\"{tagc}\\" and dst-address=0.0.0.0/0]" '
                f'up-script="/ip route enable [find comment=\\"{tagc}\\" and dst-address=0.0.0.0/0]"']
    else:
        out += ['# Трафик сам в VPN не идёт. Направить сеть или адреса: в боте «⚙️ Настройки MikroTik» →',
                '# «Локальная сеть» или «Выбранные адреса», и выполнить новые команды (старые уберутся сами).']
    out += [f'# Проверка: /ping {srv}' + (f' и /tool netwatch print where comment~"{tagc}"' if route != 'none' else ''),
            '# Убрать всё, что добавили эти команды: первые строки этого файла (до «Туннель»).', '']
    return '\n'.join(out)


KIND_ICON = {'mikrotik': '📡', 'device': '📱', 'phone': '📱', 'pc': '💻'}
KIND_RU = {'mikrotik': 'MikroTik / роутер', 'device': 'устройство', 'phone': 'телефон / планшет', 'pc': 'компьютер'}


def peer_by_tag(t):
    return next((pub for pub in wg_state()['peers'] if tag(pub) == t), None)


def month_key(d=None):
    return (d or date.today()).strftime('%Y-%m')


def peer_usage(p):
    st = p.get('stats') or {}
    today = date.today().isoformat()
    mk = month_key()
    t = st.get(today, [0, 0])
    m = [sum(v[i] for k, v in st.items() if k.startswith(mk)) for i in (0, 1)]
    a = [sum(v[i] for v in st.values()) for i in (0, 1)]
    return {'today': t, 'month': m, 'total': a}


def bar(frac, n=10):
    frac = max(0.0, min(1.0, frac))
    full = round(frac * n)
    return '▓' * full + '░' * (n - full)


def fmt_date(ts):
    return time.strftime('%d.%m.%Y', time.localtime(ts))


def days_word(n):
    n = abs(int(n))
    if n % 10 == 1 and n % 100 != 11:
        return f'{n} день'
    if 2 <= n % 10 <= 4 and not 12 <= n % 100 <= 14:
        return f'{n} дня'
    return f'{n} дней'


def days_left(ts):
    return int((ts - time.time()) // 86400) + (1 if (ts - time.time()) % 86400 else 0)


def end_of_day(d):
    return time.mktime(datetime(d.year, d.month, d.day, 23, 59, 59).timetuple())


def peer_badges(p):
    out = []
    if p.get('expires'):
        out.append(f'⏳ до {time.strftime("%d.%m", time.localtime(p["expires"]))}')
    if p.get('limit'):
        u = peer_usage(p)['month']
        out.append(f'📊 {fmt_bytes(u[0] + u[1])}/{fmt_bytes(p["limit"])}')
    if shared_line(p):
        out.append('👥 ключ у нескольких?')
    return (' · ' + ' · '.join(out)) if out else ''


def peer_status(p, lv):
    if not p['enabled']:
        if p.get('off_reason') == 'expired':
            return '⌛', 'срок истёк'
        if p.get('off_reason') == 'limit':
            return '🚫', 'лимит трафика исчерпан'
        if p.get('off_reason') == 'idle':
            return '💤', 'выключен: долго не подключался'
        return '⏸', 'выключен'
    if not lv or lv['age'] is None:
        return '⚪', 'ещё не подключался'
    if lv['age'] < WG_STALE:
        return '🟢', f'на связи, {fmt_dur(lv["age"])} назад'
    return '🔴', f'был {fmt_dur(lv["age"])} назад'


def scr_wg(uid, note='', page=0):
    w = wg_state()
    try:
        live = wg_live()
    except Exception:
        live = {'peers': {}, 'port': '?'}
    live['peers'] = peers_live()
    peers = list(w['peers'].items())
    pages = max((len(peers) - 1) // PEERS_PAGE + 1, 1)
    page = min(max(page, 0), pages - 1)
    lines = ['👥 <b>Клиенты VPN</b>', '',
             f'🔐 WireGuard: <code>{WG_NET}.1</code>, порт {live["port"]}',
             f'Адрес для подключения: <code>{h(wg_endpoint())}</code>']
    if awg_on() or vless_on():
        lines.append('🧩 ' + ' · '.join(f'{PROTO_ICON[k]} {PROTO_RU[k]} {st[0]}' for k, st in
                                        (('awg', awg_status()), ('vless', vless_status())) if st[0] != '⚪'))
    lines += ['', f'<b>Клиенты ({len(peers)}):</b>']
    kb, row, rows = [], [], []
    online = sum(1 for pub, p in peers if peer_status(p, live['peers'].get(pub))[0] == '🟢')
    for pub, p in peers[page * PEERS_PAGE:(page + 1) * PEERS_PAGE]:
        lv = live['peers'].get(pub)
        icon, st = peer_status(p, lv)
        mu = peer_usage(p)['month']
        traffic = f' · за месяц {fmt_bytes(mu[0] + mu[1])}' if mu[0] + mu[1] else ''
        pr = ''.join(PROTO_ICON[k] for k in peer_protos(p) if k != 'wg')
        lines.append(f'{icon} {KIND_ICON[p["kind"]]}{pr} <b>{h(p["name"])}</b> · {p["ip"]} · {st}{traffic}{peer_badges(p)}')
        rows.append([p['name'], st.replace('на связи, ', ''), 'ok' if icon == '🟢' else 'bad' if icon == '🔴' else ''])
        row.append(btn(f'{icon} {p["name"]}'[:40], f'wgp:{tag(pub)}'))
        if len(row) == 2:
            kb.append(row)
            row = []
    if row:
        kb.append(row)
    if pages > 1:
        kb.append([btn('◀️', f'wg:{page - 1}') if page else btn('·', 'noop'),
                   btn(f'{page + 1}/{pages}', 'noop'),
                   btn('▶️', f'wg:{page + 1}') if page < pages - 1 else btn('·', 'noop')])
    if note:
        lines += ['', note]
    kb.append([btn('➕ 📱 Телефон', 'wgadd:phone'), btn('➕ 💻 Компьютер', 'wgadd:pc')])
    if SHOW_MIKROTIK:
        kb.append([btn('➕ 📡 MikroTik', 'wgadd:mikrotik')])
    if is_owner(uid):
        kb.append([btn('🌐 Адрес для подключения', 'wgep'), btn('🧩 Протоколы', 'prt')])
    kb.append([btn('📊 Статистика клиентов', 'wgstat'), btn('📶 По операторам', 'wgops')])
    n_idle = len(idle_peers())
    kb.append([btn('🔎 Найти', 'wgfind'), btn('💤 Неактивные' + (f' ({n_idle})' if n_idle else ''), 'wgidle')])
    if is_owner(uid):
        n, letters, _ = mass_count()
        if n:
            kb.append([btn(f'📧 Разослать конфиги всем ({n})', 'wgmm')])
    kb.append([btn('🔄 Обновить', 'wg'), btn('🏠 Меню', 'menu')])
    total = sum(1 for _, p in peers if p['enabled'])
    doc = mkdoc('WireGuard', f'На связи {online} из {total}', 'ok' if online or not total else 'warn',
                f'Адрес для подключения {wg_endpoint()}.' + (f' Страница {page + 1} из {pages}.' if pages > 1 else ''),
                rows, plain(note) if note else '')
    return styled('\n'.join(lines), doc), kb


def scr_wg_peer(uid, pub, note=''):
    p = wg_state()['peers'][pub]
    lv = peers_live().get(pub)
    icon, st = peer_status(p, lv)
    lines = [f'{KIND_ICON[p["kind"]]} <b>{h(p["name"])}</b>', '',
             f'Тип: {KIND_RU.get(p["kind"], p["kind"])}',
             f'Адрес в туннеле: <code>{p["ip"]}</code>',
             f'Состояние: {icon} {st}' + (f' ({PROTO_RU[lv["proto"]]})' if lv and lv.get('proto') and
                                         len(peer_protos(p)) > 1 else '')]
    if lv and lv['endpoint']:
        op = ip_operator(lv['endpoint'].rsplit(':', 1)[0], fetch=False)
        lines.append(f'Подключён с: <code>{h(lv["endpoint"])}</code>' + (f' · {h(op)}' if op else ''))
    if len(peer_protos(p)) > 1 or p.get('wg_off'):
        lines.append('Протоколы: ' + ' · '.join(f'{PROTO_ICON[k]} {PROTO_RU[k]}' for k in peer_protos(p)))
    if shared_line(p):
        lines.append(shared_line(p))
    u = peer_usage(p)
    lines.append('')
    lines.append(f'📊 Трафик: сегодня {fmt_bytes(sum(u["today"]))}, за месяц {fmt_bytes(sum(u["month"]))}, '
                 f'всего {fmt_bytes(sum(u["total"]))}')
    lines.append(f'      (скачал ↓ {fmt_bytes(u["month"][0])}, отправил ↑ {fmt_bytes(u["month"][1])} за месяц)')
    if p.get('limit'):
        used = sum(u['month'])
        lines.append(f'🚦 Лимит: {bar(used / p["limit"])} {fmt_bytes(used)} из {fmt_bytes(p["limit"])} в месяц')
    else:
        lines.append('🚦 Лимит трафика: нет')
    if p.get('expires'):
        dl = days_left(p['expires'])
        lines.append(f'⏳ Доступ до {fmt_date(p["expires"])} ' + (f'(осталось {days_word(dl)})' if dl > 0 else '(истёк)'))
    else:
        lines.append('⏳ Срок доступа: бессрочно')
    lines.append('')
    lines.append(f'Следить за связью: {"✅ да" if p.get("monitor") else "⬜ нет"}')
    lines.append(f'Создан: {time.strftime("%d.%m.%Y", time.localtime(p.get("created", 0)))}')
    if not p.get('priv'):
        lines.append('<i>Пир добавлен вручную, его конфиг бот выдать не может.</i>')
    if note:
        lines += ['', note]
    t = tag(pub)
    kb = []
    if is_admin(uid):
        if p.get('priv'):
            if p['kind'] == 'mikrotik':
                kb.append([btn('📄 Команды MikroTik', f'wgc:{t}'), btn('📧 На почту', f'wge:{t}')])
                kb.append([btn('⚙️ Настройки MikroTik', f'wgmt:{t}')])
            elif not p.get('wg_off'):
                kb.append([btn('🔳 QR-код', f'wgq:{t}'), btn('📄 Файл .conf', f'wgf:{t}')])
                kb.append([btn('📧 Отправить на почту', f'wge:{t}')])
            kb += proto_row(p, t)
        kb.append([btn('🩺 Проверить клиента', f'wgk:{t}')])
        if p['kind'] != 'mikrotik':
            kb.append([btn('⏳ Срок доступа', f'wgx:{t}'), btn('🚦 Лимит трафика', f'wgl:{t}')])
        kb.append([btn('✏️ Переименовать', f'wgr:{t}'),
                   btn('⏸ Выключить' if p['enabled'] else '▶️ Включить', f'wgt:{t}')])
        kb.append([btn(('🔕 Не следить' if p.get('monitor') else '🔔 Следить за связью'), f'wgm:{t}'),
                   btn('🗑 Удалить', f'wgd:{t}')])
    kb.append([btn('🔄 Обновить', f'wgp:{t}'), btn('⬅️ Клиенты', 'wg')])
    return '\n'.join(lines), kb


def scr_wg_exp(uid, pub, note=''):
    p = wg_state()['peers'][pub]
    t = tag(pub)
    cur = f'до {fmt_date(p["expires"])}' if p.get('expires') else 'бессрочно'
    text = (f'⏳ <b>Срок доступа: {h(p["name"])}</b>\n\nСейчас: {cur}\n\n'
            'Продление считается от текущей даты окончания (если она в будущем) или от сегодня. '
            'Когда срок закончится, клиент отключится сам, а вам придёт уведомление. '
            'За 3 дня бот предупредит заранее.')
    if note:
        text += '\n\n' + note
    kb = [[btn('+7 дней', f'wgxs:{t}:7'), btn('+1 месяц', f'wgxs:{t}:30'), btn('+3 месяца', f'wgxs:{t}:90')],
          [btn('+1 год', f'wgxs:{t}:365'), btn('📅 До даты…', f'wgxd:{t}')],
          [btn('♾ Бессрочно', f'wgxs:{t}:0')], [btn('⬅️ Назад', f'wgp:{t}')]]
    return text, kb


def scr_wg_lim(uid, pub, note=''):
    p = wg_state()['peers'][pub]
    t = tag(pub)
    u = sum(peer_usage(p)['month'])
    cur = f'{fmt_bytes(p["limit"])} в месяц' if p.get('limit') else 'без лимита'
    text = (f'🚦 <b>Лимит трафика: {h(p["name"])}</b>\n\nСейчас: {cur}\nИспользовано в этом месяце: {fmt_bytes(u)}\n\n'
            'Считается весь трафик клиента (скачал + отправил) с 1-го числа. При исчерпании клиент '
            'отключается до начала следующего месяца, при 80% бот предупредит.')
    if note:
        text += '\n\n' + note
    kb = [[btn(f'{g} ГБ', f'wgls:{t}:{g}') for g in (10, 30, 50)],
          [btn(f'{g} ГБ', f'wgls:{t}:{g}') for g in (100, 300, 1000)],
          [btn('✏️ Своё значение', f'wglc:{t}'), btn('♾ Без лимита', f'wgls:{t}:0')],
          [btn('⬅️ Назад', f'wgp:{t}')]]
    return text, kb


def scr_wg_stat(uid):
    w = wg_state()
    rows = []
    for pub, p in w['peers'].items():
        u = peer_usage(p)
        rows.append((sum(u['month']), p, u))
    rows.sort(key=lambda x: -x[0])
    top = max([r[0] for r in rows] or [1]) or 1
    lines = [f'📊 <b>Статистика клиентов</b> · {datetime.now().strftime("%m.%Y")}', '']
    if not rows:
        lines.append('Клиентов пока нет.')
    total = [0, 0]
    for used, p, u in rows:
        icon = KIND_ICON.get(p['kind'], '📱')
        lim = f' / {fmt_bytes(p["limit"])}' if p.get('limit') else ''
        frac = used / p['limit'] if p.get('limit') else used / top
        lines.append(f'{icon} <b>{h(p["name"])}</b>{"" if p["enabled"] else " ⏸"}')
        lines.append(f'<code>{bar(frac)}</code> {fmt_bytes(used)}{lim} · сегодня {fmt_bytes(sum(u["today"]))}')
        total[0] += u['month'][0]
        total[1] += u['month'][1]
    if rows:
        lines += ['', f'Всего за месяц: ↓ {fmt_bytes(total[0])}  ↑ {fmt_bytes(total[1])}']
    lines.append('<i>Полоса: доля от лимита, а без лимита — от самого активного клиента.</i>')
    return '\n'.join(lines), [[btn('🔄 Обновить', 'wgstat'), btn('⬅️ Клиенты', 'wg')]]


def scr_wg_ep(uid, note=''):
    e = wg_eps()
    port = wg_port()
    dom, ip = e.get('domain'), e.get('ip')
    mails = sum(1 for p in wg_state()['peers'].values() if mass_target(p))
    lines = ['🌐 <b>Адрес для подключения</b>', '',
             f'🌐 Домен: ' + (f'<code>{h(dom)}</code> — основной' if dom else '<i>не задан</i>'),
             f'🔢 IP: ' + (f'<code>{h(ip)}</code>' + (' — запасной' if dom else ' — основной') if ip else '<i>не задан</i>'),
             f'🔌 Порт: <code>{port}</code>', '',
             'Эти адреса вписываются в конфиги клиентов. Домен лучше: если провайдер сменит IP или '
             'сработает резервный канал, достаточно поправить запись DNS — конфиги менять не придётся.',
             'Если заданы оба адреса, при выдаче конфига бот спросит, какой вписать.', '',
             '• Клиенты <b>в локальной сети</b>: локальный адрес Ubuntu, например <code>192.168.1.10</code>.',
             '• Клиенты <b>из интернета</b>: внешний IP или домен MikroTik, а на нём проброс UDP-порта на Ubuntu:',
             f'<code>/ip firewall nat add chain=dstnat in-interface-list=WAN protocol=udp dst-port={port} '
             f'action=dst-nat to-addresses={lan_ip() or "IP-шлюза"} to-ports={gw_listen_port()} comment="vpn-gateway wg"</code>',
             '',
             'Уже выданные конфиги сами не меняются: после смены адреса разошлите их заново.']
    old, by_ip, unknown = ep_stale()
    if old or by_ip or unknown:
        lines += ['', '<b>Что вписано в выданные конфиги:</b>']
        if old:
            lines.append(f'⚠️ Старый адрес (не совпадает с нынешними): {len(old)} — '
                         + h(', '.join(wg_state()['peers'][x]['name'] for x in old[:8])) + ('…' if len(old) > 8 else ''))
        if by_ip:
            lines.append(f'🔢 IP вместо домена: {len(by_ip)} — при смене IP у них перестанет работать')
        if unknown:
            lines.append(f'❔ Неизвестно (выданы до версии 2.10): {len(unknown)}')
    if note:
        lines += ['', note]
    kb = [[btn('✏️ Домен', 'wgepd'), btn('✏️ IP', 'wgepi')]]
    fix = [x for x in old + by_ip if mass_target(wg_state()['peers'][x])]
    if fix:
        kb.append([btn(f'📧 Разослать им новые конфиги ({len(fix)})', 'wgepmo')])
    if dom:
        kb.append([btn('🔎 Проверить домен', 'wgepc')] + ([btn('🗑 Убрать домен', 'wgepx:d')] if ip else []))
    if ip and dom:
        kb.append([btn('🗑 Убрать IP', 'wgepx:i')])
    if mails:
        kb.append([btn(f'📧 Разослать конфиги ({mails})', 'wgepm')])
    kb.append([btn('⬅️ Клиенты', 'wg')])
    return '\n'.join(lines), kb


def via_choice(title, cb, back):
    """Экран выбора адреса для конфига. cb — начало callback, к нему добавится :d или :i."""
    e = wg_eps()
    return (f'{title}\n\nКаким адресом клиент будет подключаться?\n\n'
            f'🌐 <b>По домену</b> <code>{h(e["domain"])}</code> — рекомендуется: переживёт смену IP и '
            'переключение на резервного провайдера.\n'
            f'🔢 <b>По IP</b> <code>{h(e["ip"])}</code> — если у клиента не работает DNS или домен ещё не настроен.',
            [[btn('🌐 По домену', f'{cb}:d'), btn('🔢 По IP', f'{cb}:i')], [btn('✖️ Отмена', back)]])


def admin_note(uid, text):
    """Владельцу — о действиях других админов с клиентами."""
    add_event(f'{admin_name(uid)}: {text}')
    if not is_owner(uid):
        notify('actions', f'👤 {h(admin_name(uid))}: {h(text)}', exclude=uid)


def wg_issue(uid, chat, mid, pub, only, t, via=None):
    """Отправить QR/файл в чат, а под ним — свежее меню клиента."""
    wg_send_conf(chat, pub, only, via)
    p = wg_state()['peers'][pub]
    admin_note(uid, f'выдал {"QR-код" if only == "qr" else "конфиг"} клиента «{p["name"]}»')
    note = f'📤 Конфиг выдан с адресом <code>{h(wg_endpoint(via))}</code>.' if both_eps() else ''
    text, kb = scr_wg_peer(uid, pub, note)
    send(chat, text, kb)
    return None


def mass_protos(p):
    """Какие конфиги клиента рассылать по почте: все его протоколы (выключенные на шлюзе — нет).
    MikroTik в локальной сети подключается по адресу Ubuntu — ему смена внешнего адреса не нужна."""
    if not (p.get('mail') and p.get('priv')) or not p['enabled']:
        return []
    if p['kind'] == 'mikrotik' and (p.get('mt') or {}).get('local'):
        return []
    return [k for k in peer_protos(p) if (k != 'awg' or awg_on()) and (k != 'vless' or vless_on())]


def mass_target(p):
    return bool(mass_protos(p))


def mass_count():
    """(клиентов, писем, {протокол: писем})"""
    by = {}
    n = 0
    for p in wg_state()['peers'].values():
        ks = mass_protos(p)
        n += bool(ks)
        for k in ks:
            by[k] = by.get(k, 0) + 1
    return n, sum(by.values()), by


def wg_mass(uid, chat, mid, via, only=None):
    """Разослать клиентам с почтой новые конфиги (only — только этим)."""
    todo = [(pub, p, k) for pub, p in wg_state()['peers'].items() for k in mass_protos(p) if only is None or pub in only]
    ok, bad = [], []
    for i, (pub, p, k) in enumerate(todo, 1):
        edit(chat, mid, f'📧 Рассылаю конфиги: {i} из {len(todo)}…\n{PROTO_ICON[k]} {h(p["name"])} → {h(p["mail"])}')
        try:
            if k == 'wg':
                wg_mail(pub, p['mail'], via)
            else:
                proto_mail(pub, p['mail'], k, via)
            ok.append(p['name'])
        except Exception as ex:
            bad.append(f'{p["name"]} ({PROTO_RU[k]}): {ex}')
        time.sleep(1)                        # почтовые серверы не любят пачку писем подряд
    add_event(f'{admin_name(uid)} разослал конфиги ({len(ok)} писем из {len(todo)}), адрес {wg_endpoint(via)}')
    note = f'📧 Отправлено писем: {len(ok)} из {len(todo)}, адрес <code>{h(wg_endpoint(via))}</code>.'
    if bad:
        note += '\n🔴 Не ушло: ' + h('; '.join(bad))[:600]
    back = proto_rt.pop(('mass_back', uid), 'wgep')
    return scr_wg(uid, note) if back == 'wg' else scr_wg_ep(uid, note)


# ---------------- экраны протоколов ----------------
def proto_send(chat, pub, proto, only=None, via=None):
    """Выдать клиенту AmneziaWG (.conf/QR) или VLESS (ссылка/QR) в чат."""
    p = wg_state()['peers'][pub]
    safe = peer_file_name(p)
    if proto == 'awg':
        conf = awg_client_conf(pub, via)
        if only in (None, 'qr'):
            png = wg_qr(conf)
            if png:
                tg_file('sendPhoto', chat, 'photo', 'qr.png', png,
                        f'🛡 <b>{h(p["name"])}</b>: QR-код AmneziaWG\n\n'
                        f'1. Установите AmneziaWG: <a href="{AWG_IOS}">iPhone/Mac</a> · '
                        f'<a href="{AWG_ANDROID}">Android</a> · <a href="{AWG_WIN}">Windows</a>\n'
                        '2. «+» → «Сканировать QR-код»\n3. Включите подключение\n\n'
                        'Обычный WireGuard и старые версии AmneziaWG (1.x) этот конфиг не поймут.\n'
                        '⚠️ QR — это ключ доступа, не показывайте его посторонним.')
            elif only == 'qr':
                raw_send(chat, 'ℹ️ QR-код не создан: на сервере нет программы qrencode.', ttl_kind='files')
        if only in (None, 'file'):
            tg_file('sendDocument', chat, 'document', f'{safe}-awg.conf', conf.encode(),
                    f'🛡 AmneziaWG «{h(p["name"])}»\n\nУстановите AmneziaWG: <a href="{AWG_IOS}">iPhone/Mac</a> · '
                    f'<a href="{AWG_ANDROID}">Android</a> · <a href="{AWG_WIN}">Windows</a>\n'
                    'Телефон: «+» → «Импорт из файла». Компьютер: «Импорт туннелей из файла» → «Подключить».\n'
                    'Обычный WireGuard этот файл не откроет.\n\n⚠️ Внутри приватный ключ, не пересылайте посторонним.')
        return
    link = vless_link(pub, via)
    if only in (None, 'file'):
        raw_send(chat, f'🕶 <b>VLESS «{h(p["name"])}»</b>\n\n1. Установите Happ: <a href="{HAPP_IOS_RU}">iPhone</a> · '
                       f'<a href="{HAPP_ANDROID}">Android</a> · <a href="{HAPP_WIN}">Windows</a> · '
                       f'<a href="{HAPP_MAC_RU}">Mac</a>\n2. Скопируйте ссылку целиком (нажмите на неё):\n\n'
                       f'<code>{h(link)}</code>\n\n3. В Happ: «+» → «Вставить из буфера» → подключиться.\n\n'
                       '⚠️ Ссылка — это ключ доступа, не пересылайте посторонним.',
                 ttl_kind='files')
    if only in (None, 'qr'):
        png = wg_qr(link)
        if png:
            tg_file('sendPhoto', chat, 'photo', 'qr.png', png,
                    f'🕶 <b>{h(p["name"])}</b>: QR-код VLESS\n\n1. Установите Happ: <a href="{HAPP_IOS_RU}">iPhone</a> · '
                    f'<a href="{HAPP_ANDROID}">Android</a>\n2. «+» → «Сканировать QR-код» → подключиться.\n\n'
                    '⚠️ QR — это ключ доступа.')


def proto_guide(proto, safe):
    """Инструкция для пользователя по платформам: [(платформа, приложение, [(подпись, ссылка)], [шаги])]."""
    if proto == 'awg':
        phone = ['Откройте AmneziaWG → «+» → «Сканировать QR-код» и наведите камеру на QR-код из этого письма '
                 '(откройте письмо на компьютере). Или «+» → «Импорт из файла» и выберите вложенный файл '
                 f'{safe}-awg.conf.',
                 'Разрешите приложению добавить конфигурацию VPN.',
                 'Включите переключатель у подключения.']
        desk = [f'Сохраните вложенный файл {safe}-awg.conf.',
                'В AmneziaWG нажмите «Импорт туннелей из файла» (Import tunnel(s) from file) и выберите этот файл.',
                'Нажмите «Подключить» (Activate).']
        return [('📱 iPhone и iPad', 'AmneziaWG', [('App Store', AWG_IOS)], phone),
                ('🤖 Android', 'AmneziaWG', [('Google Play', AWG_ANDROID)], phone),
                ('💻 Windows', 'AmneziaWG', [('скачать с GitHub', AWG_WIN)],
                 ['На странице загрузки в разделе Assets скачайте файл amneziawg-amd64-….msi и запустите его.'] + desk),
                ('🍏 Mac', 'AmneziaWG', [('Mac App Store', AWG_IOS)], desk)]
    phone = ['Скопируйте ссылку из письма целиком (она начинается с vless://). Или отсканируйте QR-код из письма.',
             'Откройте Happ → «+» вверху → «Вставить из буфера» (или «Сканировать QR-код»).',
             'Нажмите большую кнопку подключения и разрешите приложению добавить VPN.']
    desk = ['Скопируйте ссылку из письма целиком (она начинается с vless://).',
            'Откройте Happ → «+» → «Вставить из буфера обмена».',
            'Нажмите кнопку подключения.']
    return [('📱 iPhone и iPad', 'Happ', [('App Store (Россия)', HAPP_IOS_RU), ('App Store (другие страны)', HAPP_IOS)],
             phone),
            ('🤖 Android', 'Happ', [('Google Play', HAPP_ANDROID), ('файл APK', HAPP_APK)], phone),
            ('💻 Windows', 'Happ', [('скачать установщик', HAPP_WIN)], desk),
            ('🍏 Mac', 'Happ', [('App Store (Россия)', HAPP_MAC_RU), ('файл DMG', HAPP_DMG)], desk)]


def proto_mail(pub, to, proto, via=None):
    """Письмо пользователю: по шагам для каждого устройства, со ссылками на приложения."""
    p = wg_state()['peers'][pub]
    safe = peer_file_name(p)
    name = p['name']
    title = PROTO_RU[proto]
    warn = 'В письме — личный ключ доступа. Не пересылайте его другим людям.'
    att, inline, link = [], [], ''
    if proto == 'awg':
        conf = awg_client_conf(pub, via)
        att.append((f'{safe}-awg.conf', conf.encode(), 'application', 'octet-stream'))
        png = wg_qr(conf)
        what = (f'Подключение через приложение AmneziaWG — это WireGuard с защитой от блокировок, оно работает и '
                f'через мобильный интернет. В письме — файл {safe}-awg.conf и QR-код.')
        note = ('Обычное приложение WireGuard этот файл не откроет — нужно именно AmneziaWG. Если AmneziaWG уже '
                'стоит, обновите его до последней версии.')
    else:
        link = vless_link(pub, via)
        png = wg_qr(link)
        what = ('Подключение через приложение Happ (протокол VLESS) — работает там, где другие VPN блокируют, в том '
                'числе через мобильный интернет. Ниже — ваша ссылка и QR-код.')
        note = 'Подойдёт и другое приложение для VLESS (v2RayTun, v2rayNG, Hiddify, Streisand) — ссылка та же.'
    if png:
        att.append((f'{safe}-qr.png', png, 'image', 'png'))
        inline.append(('qr', png, 'image', 'png'))
    extra = []
    if p.get('expires'):
        extra.append(f'Доступ действует до {fmt_date(p["expires"])}.')
    if p.get('limit'):
        extra.append(f'Лимит трафика: {fmt_bytes(p["limit"])} в месяц.')
    trouble = ['Проверьте, что интернет работает без VPN.',
               'Выключите другие VPN и прокси на устройстве — одновременно может работать только один.',
               'Обновите приложение до последней версии.',
               'Не помогло — напишите администратору, который прислал это письмо.']
    guide = proto_guide(proto, safe)
    # текст
    t = ['Здравствуйте!', '', f'Это доступ к VPN «{GW_NAME}» для «{name}».', what, '']
    if link:
        t += ['Ваша ссылка (копируйте целиком):', link, '']
    for plat, app, links, steps in guide:
        t.append(f'{plat}:')
        t.append(f'  1. Установите {app}: ' + ' · '.join(f'{lbl} {url}' for lbl, url in links))
        t += [f'  {i}. {s}' for i, s in enumerate(steps, 2)]
        t.append('')
    t += [note, '', 'Если не подключается:'] + [f'  • {x}' for x in trouble] + ['']
    t += extra + ([''] if extra else []) + [warn]
    # HTML
    e = html.escape
    hb = ['<div style="font-family:Arial,sans-serif;font-size:15px;line-height:1.5;color:#222;max-width:640px">',
          f'<p>Здравствуйте!</p><p>Это доступ к VPN <b>{e(GW_NAME)}</b> для <b>«{e(name)}»</b>.<br>{e(what)}</p>']
    if link:
        hb.append('<p style="margin-bottom:4px"><b>Ваша ссылка</b> (копируйте целиком):</p>'
                  f'<p style="margin-top:0;padding:10px;background:#f3f4f6;border-radius:8px;font-family:monospace;'
                  f'font-size:13px;word-break:break-all">{e(link)}</p>')
    if png:
        hb.append(f'<p><img src="cid:qr" alt="QR-код {e(title)}" width="260" height="260" '
                  'style="border:1px solid #ddd;border-radius:8px"><br><span style="color:#666;font-size:13px">'
                  'QR-код удобно сканировать телефоном, открыв письмо на компьютере.</span></p>')
    for plat, app, links, steps in guide:
        btns = ' '.join(f'<a href="{e(url)}" style="display:inline-block;margin:2px 6px 2px 0;padding:6px 12px;'
                        f'background:#2563eb;color:#fff;border-radius:6px;text-decoration:none">{e(lbl)}</a>'
                        for lbl, url in links)
        hb.append(f'<h3 style="margin:22px 0 6px">{e(plat)}</h3><ol style="margin-top:0;padding-left:22px">'
                  f'<li>Установите <b>{e(app)}</b>:<br>{btns}</li>'
                  + ''.join(f'<li>{e(s)}</li>' for s in steps) + '</ol>')
    hb.append(f'<p style="color:#555">{e(note)}</p>')
    hb.append('<h3 style="margin:22px 0 6px">Если не подключается</h3><ul style="margin-top:0">'
              + ''.join(f'<li>{e(x)}</li>' for x in trouble) + '</ul>')
    hb += [f'<p>{e(x)}</p>' for x in extra]
    hb.append(f'<p style="color:#a33">⚠️ {e(warn)}</p></div>')
    send_mail(f'{GW_NAME}: доступ к VPN ({title}) для «{name}»', '\n'.join(t), to=[to], html_body=''.join(hb),
              attachments=att, inline=inline)

def scr_peer_proto(uid, pub, proto, note=''):
    p = wg_state()['peers'][pub]
    t = tag(pub)
    pl = peers_live().get(pub) or {}
    by = pl.get('by') or {}
    lines = [f'{PROTO_ICON[proto]} <b>{h(p["name"])}: {PROTO_RU[proto]}</b>', '']
    kb = []
    has = proto in peer_protos(p)
    if proto == 'wg':
        lines.append('Обычный WireGuard. Мобильные операторы часто его режут — тогда помогут AmneziaWG или VLESS.')
        lines.append('')
        lines.append('Состояние: ' + ('✅ включён у клиента' if has else '⏸ выключен у клиента'))
        others = [x for x in peer_protos(p) if x != 'wg']
        if has and others:
            kb.append([btn('⏸ Выключить WireGuard у клиента', f'wgo:{t}:wg:off')])
        elif not has:
            kb.append([btn('▶️ Включить WireGuard у клиента', f'wgo:{t}:wg:on')])
        if has and others == [] and p['kind'] != 'mikrotik':
            lines.append('<i>Выключить можно, когда у клиента есть другой протокол.</i>')
    elif proto == 'awg':
        icon, st = awg_status()
        lines += ['AmneziaWG 2.0 — WireGuard с маскировкой: пакеты не похожи на WireGuard, операторы его '
                  'пропускают. Нужно приложение ' + AWG_APPS + '.', '',
                  f'На шлюзе: {icon} {st}']
        if has:
            lv = by.get('awg')
            lines.append(f'Адрес в туннеле: <code>{awg_ip(p)}</code>')
            if lv and lv.get('age') is not None:
                lines.append(f'Последнее рукопожатие: {fmt_dur(lv["age"])} назад'
                             + (f' · с <code>{h(lv["endpoint"])}</code>' if lv.get('endpoint') else ''))
            else:
                lines.append('Ещё не подключался.')
            kb += [[btn('🔳 QR-код', f'wgo:{t}:awg:q'), btn('📄 Файл .conf', f'wgo:{t}:awg:f')],
                   [btn('📧 На почту', f'wgo:{t}:awg:m'), btn('🗑 Убрать AmneziaWG', f'wgo:{t}:awg:x')]]
        elif awg_on():
            kb.append([btn('➕ Подключить AmneziaWG', f'wgo:{t}:awg:a')])
        else:
            lines.append('Сначала включите AmneziaWG на шлюзе: 👥 Клиенты → 🧩 Протоколы.')
    else:
        icon, st = vless_status()
        lines += ['VLESS Reality — соединение выглядит как обычный HTTPS к сайту '
                  f'<code>{h(vless_sni())}</code>. Работает там, где режут любой VPN по UDP.',
                  f'Приложения: {h(VLESS_APPS)}.', '', f'На шлюзе: {icon} {st}']
        if has:
            lv = by.get('vless')
            if lv and lv.get('conns'):
                lines.append(f'Сейчас подключён: {lv["conns"]} соедин.' +
                             (f' с <code>{h(lv["endpoint"])}</code>' if lv.get('endpoint') else ''))
                if vl_rate_line(pub):
                    lines.append(vl_rate_line(pub))
            elif lv and lv.get('age') is not None:
                lines.append(f'Был активен {fmt_dur(lv["age"])} назад')
            else:
                lines.append('Ещё не подключался.')
            g1, s1 = vlq_stats('peer', pub, 3600)
            g24, s24 = vlq_stats('peer', pub, 86400)
            if g24 + s24:
                lines.append(f'Качество: за час {vlq_line(g1, s1, True)} · за сутки {vlq_line(g24, s24, True)}')
            kb += [[btn('🔗 Ссылка', f'wgo:{t}:vless:f'), btn('🔳 QR-код', f'wgo:{t}:vless:q')],
                   [btn('📧 На почту', f'wgo:{t}:vless:m'), btn('🗑 Убрать VLESS', f'wgo:{t}:vless:x')]]
        elif vless_on():
            kb.append([btn('➕ Подключить VLESS', f'wgo:{t}:vless:a')])
        else:
            lines.append('Сначала включите VLESS на шлюзе: 👥 Клиенты → 🧩 Протоколы.')
    if not p['enabled']:
        lines += ['', '⏸ Клиент выключен — не работает ни один протокол.']
    if note:
        lines += ['', note]
    kb.append([btn('⬅️ Назад', f'wgp:{t}')])
    return '\n'.join(lines), kb


def scr_new_proto(uid, pub, note=''):
    p = wg_state()['peers'][pub]
    t = tag(pub)
    lines = [f'✅ <b>Клиент «{h(p["name"])}» создан.</b> Какой протокол выдать?', '',
             '🔐 <b>WireGuard</b> — самый быстрый. Часто не работает через мобильных операторов.']
    row = [btn('🔐 WireGuard', f'wgo:{t}:wg:new')]
    if awg_on():
        lines.append('🛡 <b>AmneziaWG</b> — WireGuard с маскировкой, для мобильного интернета. '
                     f'Нужно приложение {AWG_APPS}.')
        row.append(btn('🛡 AmneziaWG', f'wgo:{t}:awg:new'))
    if vless_on():
        lines.append('🕶 <b>VLESS</b> — похож на обычный HTTPS, проходит почти везде. Приложение Happ.')
        row.append(btn('🕶 VLESS', f'wgo:{t}:vless:new'))
    lines += ['', 'Остальные протоколы можно добавить позже на экране клиента.']
    if note:
        lines += ['', note]
    return '\n'.join(lines), [row, [btn('⬅️ К клиенту', f'wgp:{t}')]]


def proto_row(p, t):
    """Кнопки протоколов на экране клиента (AmneziaWG/VLESS — если включены на шлюзе или уже есть у клиента)."""
    if p['kind'] == 'mikrotik' or not p.get('priv'):
        return []
    have = peer_protos(p)
    row = []
    for k, on in (('wg', True), ('awg', awg_on() or 'awg' in have), ('vless', vless_on() or 'vless' in have)):
        if on:
            row.append(btn(f'{PROTO_ICON[k]} {PROTO_RU[k]} ' + ('✓' if k in have else '➕'), f'wgo:{t}:{k}'))
    return [row] if len(row) > 1 else []


def handle_proto(uid, chat, mid, pub, rest):
    """wgo:<tag>:<proto>[:<действие>[:<адрес>]]"""
    p = wg_state()['peers'][pub]
    who = admin_name(uid)
    a = rest.split(':')
    proto = a[0] if a and a[0] in PROTO_RU else 'wg'
    act = a[1] if len(a) > 1 else ''
    via = a[2] if len(a) > 2 and a[2] in ('d', 'i') else None
    t = tag(pub)
    if not act:
        return scr_peer_proto(uid, pub, proto)
    if act == 'new':                       # выбор протокола сразу после создания клиента
        if proto != 'wg':
            edit(chat, mid, f'⏳ Подключаю {PROTO_RU[proto]}…')
            try:
                if proto not in peer_protos(p):
                    (awg_add if proto == 'awg' else vless_add)(pub)
                with lock:
                    p['wg_off'] = True
                    save_state()
                wg_write()
            except Exception as e:
                return scr_new_proto(uid, pub, f'🔴 {h(str(e))[:300]}')
            proto_send(chat, pub, proto)
            note = f'✅ Клиент создан, протокол {PROTO_RU[proto]}. Другие протоколы — кнопками ниже.'
        else:
            wg_send_conf(chat, pub)
            note = '✅ Клиент создан, протокол WireGuard.'
        send(chat, *scr_wg_peer(uid, pub, note))
        return None
    if proto == 'wg' and act in ('on', 'off'):
        if act == 'off' and not [x for x in peer_protos(p) if x != 'wg']:
            return scr_peer_proto(uid, pub, 'wg', '⚠️ У клиента нет другого протокола.')
        with lock:
            p['wg_off'] = act == 'off'
            save_state()
        wg_write()
        admin_note(uid, f'WireGuard у клиента «{p["name"]}» ' + ('выключен' if act == 'off' else 'включён'))
        return scr_peer_proto(uid, pub, 'wg', '✅ Готово')
    if act == 'a':
        edit(chat, mid, f'⏳ Подключаю {PROTO_RU[proto]}…')
        try:
            (awg_add if proto == 'awg' else vless_add)(pub)
        except Exception as e:
            return scr_peer_proto(uid, pub, proto, f'🔴 {h(str(e))[:300]}')
        admin_note(uid, f'подключил {PROTO_RU[proto]} клиенту «{p["name"]}»')
        return scr_peer_proto(uid, pub, proto, '✅ Подключено. Выдайте клиенту QR-код или файл кнопками ниже.')
    if proto not in peer_protos(p):
        return scr_peer_proto(uid, pub, proto)
    if act == 'x':
        return (f'🗑 Убрать {PROTO_RU[proto]} у «{h(p["name"])}»? Выданный конфиг перестанет работать.',
                [[btn('✅ Убрать', f'wgo:{t}:{proto}:xx'), btn('✖️ Отмена', f'wgo:{t}:{proto}')]])
    if act == 'xx':
        with lock:
            p.pop(proto, None)
            if not peer_protos(p):
                p['wg_off'] = False            # клиент без протоколов — возвращаем WireGuard
            save_state()
        errs = peers_apply()
        admin_note(uid, f'убрал {PROTO_RU[proto]} у клиента «{p["name"]}»')
        return scr_peer_proto(uid, pub, proto, '🗑 Убрано' + (' · ⚠️ ' + h('; '.join(errs)) if errs else ''))
    if act in ('q', 'f', 'm') and len(a) < 3 and both_eps():
        what = {'q': 'QR-код', 'f': 'ссылка' if proto == 'vless' else 'файл .conf', 'm': 'письмо'}[act]
        return via_choice(f'{PROTO_ICON[proto]} <b>{h(p["name"])}</b>: {what} {PROTO_RU[proto]}',
                          f'wgo:{t}:{proto}:{act}', f'wgo:{t}:{proto}')
    if act in ('q', 'f'):
        proto_send(chat, pub, proto, 'qr' if act == 'q' else 'file', via)
        admin_note(uid, f'выдал {PROTO_RU[proto]} клиента «{p["name"]}»')
        send(chat, *scr_peer_proto(uid, pub, proto))
        return None
    if act == 'm':
        if not email_cfg()['smtp'].get('host'):
            return scr_peer_proto(uid, pub, proto, '📧 Почта для отправки не настроена (⚙️ Настройки → 📧 Почта).')
        if len(a) > 3 and a[3] == 's' and p.get('mail'):
            edit(chat, mid, f'📧 Отправляю на {h(p["mail"])}…')
            return scr_peer_proto(uid, pub, proto, proto_mail_send(uid, pub, p['mail'], proto, via))
        awaiting[uid] = ('wg_mail', (pub, via, proto))
        kb = [[btn(f'📨 {p["mail"]}'[:40], f'wgo:{t}:{proto}:m:{via or "-"}:s')]] if p.get('mail') else []
        kb.append([btn('✖️ Отмена', f'wgo:{t}:{proto}')])
        return (f'📧 <b>{PROTO_RU[proto]} «{h(p["name"])}» на почту</b>\n\nОтправьте адрес почты получателя.'
                + ('\n\nИли нажмите, чтобы отправить на прежний адрес.' if p.get('mail') else '')
                + '\n\nОтмена: /cancel', kb)
    return scr_peer_proto(uid, pub, proto)


def proto_mail_send(uid, pub, addr, proto, via=None):
    p = wg_state()['peers'][pub]
    try:
        proto_mail(pub, addr, proto, via)
    except Exception as ex:
        log('proto_mail:', ex)
        return f'🔴 Письмо не отправлено: <code>{h(str(ex))[:250]}</code>'
    with lock:
        p['mail'] = addr
        save_state()
    admin_note(uid, f'отправил {PROTO_RU[proto]} «{p["name"]}» на {addr}')
    return f'📧 Отправлено на {h(addr)}'


# --- настройки протоколов шлюза (владелец) ---
def awg_port_default():
    for port in [wg_port_int() + 1] + list(range(51840, 51900)):
        if not port_busy(port, 'udp') and port != wg_port_int():
            return port
    return 51821


def wg_port_int():
    try:
        return int(wg_port())
    except Exception:
        return 51820


def fwd_hint(proto, ext, port, name):
    """Как клиентам из интернета достучаться до порта. Шлюз за роутером (серый адрес) — команда проброса
    для MikroTik; у шлюза белый адрес (VPS, «в разрыв») — проброс не нужен, только открыть порт у хостера."""
    lan = lan_ip()
    try:
        private = not ipaddress.ip_address(lan).is_global
    except ValueError:
        private = True
    if not private:
        return (f'<i>У шлюза свой внешний адрес {h(lan)} — проброс на роутере не нужен. Если у хостера есть '
                f'внешний фаервол, откройте в нём {port}/{proto}.</i>')
    return (f'<i>Шлюз за роутером: чтобы клиенты из интернета дошли до порта, на MikroTik нужен проброс '
            f'{ext}/{proto} → {h(lan)}:{port}. Если интерфейс провайдера не в списке WAN — замените '
            f'<code>in-interface-list=WAN</code> на <code>in-interface=имя</code>:</i>\n'
            f'<code>/ip firewall nat add chain=dstnat in-interface-list=WAN protocol={proto} dst-port={ext} '
            f'action=dst-nat to-addresses={h(lan)} to-ports={port} comment="vpn-gateway {name}"</code>')


def scr_proto(uid, note=''):
    ai, ast = awg_status()
    vi, vst = vless_status()
    peers = wg_state()['peers'].values()
    n_awg = sum(1 for p in peers if p.get('awg'))
    n_vl = sum(1 for p in peers if p.get('vless'))
    lines = ['🧩 <b>Протоколы</b>', '',
             'Каждому клиенту можно выдать один или несколько протоколов. Срок, лимит и выключение действуют на все сразу.',
             '', f'🔐 <b>WireGuard</b>: 🟢 как раньше (MikroTik и старые клиенты работают только на нём)', '',
             f'🛡 <b>AmneziaWG 2.0</b>: {ai} {h(ast)}' + (f' · клиентов {n_awg}' if n_awg else ''),
             '<i>WireGuard с маскировкой от блокировок мобильных операторов. Отдельный интерфейс awg0 — wg0 не трогается.</i>']
    a = awg_cfg()
    if a.get('on'):
        lines.append(fwd_hint('udp', awg_port_ext(), a['port'], 'awg'))
    if proto_rt.get('job'):
        lines.append(f'⏳ {h(proto_rt["job"])}')
    lines += ['', f'🕶 <b>VLESS Reality</b>: {vi} {h(vst)}' + (f' · клиентов {n_vl}' if n_vl else ''),
              '<i>Выглядит как HTTPS к обычному сайту. Вход в mihomo на шлюзе, TCP.</i>']
    v = vless_cfg()
    if v.get('on'):
        lines.append(fwd_hint('tcp', vless_port_ext(), v['port'], 'vless'))
        mq = vlq_mask_note()
        if mq:
            lines.append(mq)
        if not v.get('near'):
            lines.append(f'⚠️ <i>Маскировка под {h(vless_sni())} — не сосед по сети шлюза. Через мобильных операторов '
                         'может работать плохо: 🎭 Сайт маскировки → 🔎 Найти соседей по сети.</i>')
    if note:
        lines += ['', note]
    kb = []
    if a.get('on'):
        if ai == '🔴':
            kb.append([btn('🔧 Починить AmneziaWG', 'prt:awg:fix')])
        kb.append([btn('🔢 Порт AmneziaWG', 'prt:awg:port'), btn('⏹ Выключить AmneziaWG', 'prt:awg:off')])
    elif not proto_rt.get('job'):
        kb.append([btn('▶️ Включить AmneziaWG' + ('' if awg_installed() else ' (установка)'), 'prt:awg:on')])
    if v.get('on'):
        kb.append([btn('🔢 Порт VLESS', 'prt:vl:port'), btn('🎭 Сайт маскировки', 'prt:vl:dest')])
        kb.append([btn('⏹ Выключить VLESS', 'prt:vl:off')])
    else:
        kb.append([btn('▶️ Включить VLESS', 'prt:vl:on')])
    kb.append([btn('🔄 Обновить', 'prt'), btn('⬅️ Клиенты', 'wg')])
    return '\n'.join(lines), kb


def awg_job(uid, chat, port):
    def report(text):
        proto_rt['job'] = plain(text).lstrip('⏳ ')
    try:
        awg_setup_job(port, report)
        res = f'✅ AmneziaWG включён, порт {port}/udp. Подключайте его клиентам: 👥 Клиенты → клиент → 🛡 AmneziaWG.'
        add_event(f'{admin_name(uid)} включил AmneziaWG (порт {port})')
    except Exception as e:
        log('awg setup:', traceback.format_exc())
        res = f'🔴 AmneziaWG не включён: {h(str(e))[:500]}\nWireGuard и остальное работают как раньше.'
    proto_rt['job'] = None
    send(chat, *scr_proto(uid, res))


def handle_prt(uid, data, chat, mid):
    a = data.split(':')
    if len(a) < 3:
        return scr_proto(uid)
    what, act = a[1], a[2]
    who = admin_name(uid)
    if what == 'awg':
        if act == 'fix':
            if proto_rt.get('job'):
                return scr_proto(uid)
            threading.Thread(target=awg_heal, args=(True,), daemon=True).start()
            time.sleep(0.3)
            return scr_proto(uid, '⏳ Чиню AmneziaWG (установка или сборка модуля — до 10 минут). Сообщу результат.')
        if act == 'on':
            if proto_rt.get('job'):
                return scr_proto(uid)
            port = awg_cfg().get('port') or awg_port_default()
            if len(a) < 4:
                inst = '' if awg_installed() else ('\n\nAmneziaWG ещё не установлен: бот поставит его из PPA amnezia '
                                                   '(модуль ядра, 3–10 минут). Если установка не удастся — ничего не сломается.')
                return (f'🛡 <b>Включить AmneziaWG?</b>\n\nИнтерфейс awg0, порт <code>{port}/udp</code>, подсеть '
                        f'<code>{awg_net()}.0/24</code>. WireGuard (wg0) и MikroTik не затрагиваются.{inst}\n\n'
                        'Для клиентов из интернета понадобится проброс этого UDP-порта на роутере.',
                        [[btn('✅ Включить', 'prt:awg:on:go'), btn('✖️ Отмена', 'prt')]])
            proto_rt['job'] = 'Готовлю AmneziaWG…'
            threading.Thread(target=awg_job, args=(uid, chat, port), daemon=True).start()
            return scr_proto(uid, '⏳ Запустил. Сообщу, когда закончу.')
        if act == 'off':
            if len(a) < 4:
                n = sum(1 for p in wg_state()['peers'].values() if p.get('awg'))
                return (f'⏹ Выключить AmneziaWG? {n} клиентов потеряют этот протокол (ключи сохранятся — '
                        'после включения всё заработает снова).',
                        [[btn('✅ Выключить', 'prt:awg:off:go'), btn('✖️ Отмена', 'prt')]])
            awg_disable()
            add_event(f'{who} выключил AmneziaWG')
            return scr_proto(uid, '⏹ AmneziaWG выключен')
        if act == 'port':
            awaiting[uid] = ('prt_port', 'awg')
            return ('🔢 Порт AmneziaWG (UDP) на шлюзе. Можно через двоеточие указать внешний порт на роутере, если '
                    'он другой: <code>51821</code> или <code>51821:443</code>.\n\nПосле смены разошлите клиентам новые '
                    'конфиги.\n\nОтмена: /cancel', [[btn('✖️ Отмена', 'prt')]])
    if what == 'vl':
        if act == 'on':
            v = vless_cfg()
            port = int(a[3]) if len(a) > 3 and a[3].isdigit() else (v.get('port') or 443)
            busy = port_busy(port)
            if busy and busy != 'mihomo':
                alt = next((x for x in (8443, 2053, 2083, 2087, 9443) if not port_busy(x)), 8443)
                return (f'🕶 Порт {port}/tcp на шлюзе занят ({h(busy)}).\n\nВозьмём {alt}? На роутере внешний '
                        f'порт всё равно можно сделать 443 (проброс 443 → {alt}).',
                        [[btn(f'✅ Порт {alt}', f'prt:vl:on:{alt}'), btn('✏️ Другой', 'prt:vl:port')],
                         [btn('✖️ Отмена', 'prt')]])
            if len(a) < 5:
                mask = (f'под <code>{h(vless_sni())}</code>' if v.get('dest') else
                        'бот подберёт сам: найдёт сайт-сосед по сети шлюза (до 2 минут)')
                return (f'🕶 <b>Включить VLESS Reality?</b>\n\nВход в mihomo на порту <code>{port}/tcp</code>, маскировка — '
                        f'{mask}. Вход откроется, когда появится первый клиент с VLESS. mihomo применит настройки без '
                        'перезапуска.',
                        [[btn('✅ Включить', f'prt:vl:on:{port}:go'), btn('✖️ Отмена', 'prt')]])
            pick = None
            if not v.get('dest'):
                edit(chat, mid, '🔎 Ищу сайт-сосед по сети шлюза для маскировки… (до 2 минут)')
                try:
                    found = vless_scan()
                except Exception as e:
                    log('vless_scan:', e)
                    found = []
                pick = found[0] if found else None
            edit(chat, mid, '⏳ Включаю VLESS…')
            try:
                vless_enable(port, pick)
                with lock:
                    state['vless']['rt200'] = router_table()
                    save_state()
            except Exception as e:
                return scr_proto(uid, f'🔴 VLESS не включён: {h(str(e))[:400]}')
            add_event(f'{who} включил VLESS (порт {port})')
            return scr_proto(uid, '✅ VLESS включён, маскировка под ' + h(vless_sni()) +
                             (' (сосед по сети)' if pick else ' (соседей по сети не нашлось — из запасного списка)') +
                             '. Подключайте его клиентам: 👥 Клиенты → клиент → 🕶 VLESS.')
        if act == 'off':
            if len(a) < 4:
                return ('⏹ Выключить VLESS? Клиенты потеряют этот протокол (ключи сохранятся).',
                        [[btn('✅ Выключить', 'prt:vl:off:go'), btn('✖️ Отмена', 'prt')]])
            try:
                vless_disable()
            except Exception as e:
                return scr_proto(uid, f'🔴 {h(str(e))[:300]}')
            add_event(f'{who} выключил VLESS')
            return scr_proto(uid, '⏹ VLESS выключен')
        if act == 'port':
            awaiting[uid] = ('prt_port', 'vl')
            return ('🔢 Порт VLESS (TCP) на шлюзе. Можно указать внешний порт на роутере через двоеточие: '
                    '<code>8443:443</code> — шлюз слушает 8443, клиенты подключаются к 443.\n\nОтмена: /cancel',
                    [[btn('✖️ Отмена', 'prt')]])
        if act == 'scan':
            edit(chat, mid, '🔎 Ищу сайты-соседи по сети шлюза… (до 2 минут)')
            try:
                proto_rt['scan'] = vless_scan()
            except Exception as e:
                log('vless_scan:', e)
                proto_rt['scan'] = []
            a = ['prt', 'vl', 'dest']
            act = 'dest'
        if act == 'pick' and len(a) > 3 and a[3].isdigit():
            sc = proto_rt.get('scan') or []
            if int(a[3]) < len(sc):
                return proto_set_vl(uid, dest=sc[int(a[3])])
            act = 'dest'
        if act == 'dest':
            if len(a) > 3:
                d = VLESS_DESTS[int(a[3])] if a[3].isdigit() and int(a[3]) < len(VLESS_DESTS) else None
                if d:
                    return proto_set_vl(uid, dest=d)
            awaiting[uid] = ('prt_dest', None)
            sc = proto_rt.get('scan')
            lines = ['🎭 <b>Сайт маскировки</b>', '',
                     'VLESS Reality выдаёт себя за HTTPS к этому сайту. Лучше всего — <b>сосед по сети</b>: настоящий '
                     'сайт у того же хостера, что и шлюз. Тогда имя сайта и адрес сервера правдоподобно совпадают, '
                     'и мобильные операторы такое соединение не трогают. Сайт другой сети (например, ya.ru на чужом '
                     'адресе) выглядит подозрительно.', '', f'Сейчас: <code>{h(vless_sni())}</code>'
                     + (' (сосед по сети)' if vless_cfg().get('near') else '')]
            kb = []
            if sc:
                lines += ['', '<b>Найдены соседи</b> (✅ — имя сайта и правда в этой сети, лучший выбор):']
                for i, c in enumerate(sc):
                    kb.append([btn(f'{"✅" if c["same"] else "▫️"} {c["dom"]} · {c["ms"]} мс'[:60], f'prt:vl:pick:{i}')])
            elif sc is not None:
                lines += ['', 'Соседей по сети не нашлось — выберите из запасного списка.']
            lines += ['', 'Или отправьте свой (<code>host:443</code>). После смены разошлите клиентам новые ссылки.',
                      '', 'Отмена: /cancel']
            kb.append([btn('🔎 Найти соседей по сети', 'prt:vl:scan')])
            kb += [[btn(d.rsplit(':', 1)[0], f'prt:vl:dest:{i}') for i, d in enumerate(VLESS_DESTS)][j:j + 3]
                   for j in range(0, len(VLESS_DESTS), 3)]
            kb.append([btn('✖️ Отмена', 'prt')])
            return '\n'.join(lines), kb
    return scr_proto(uid)


def proto_set_vl(uid, port=None, ext=None, dest=None):
    with lock:
        v = state['vless']
        old = dict(v)
        if port:
            v['port'] = port
        if ext is not None:
            v['ext_port'] = ext
        if isinstance(dest, dict):
            v.update(dest=dest['dest'] + ':443', sni=dest['dom'], near=True, mask_ts=time.time())
        elif dest:
            v.update(dest=dest, sni='', near=dest_near(dest), mask_ts=time.time())
        save_state()
    try:
        vless_reload()
        if port:
            ufw_allow(f'allow {port}/tcp')
    except Exception as e:
        with lock:
            state['vless'] = old
            save_state()
        return scr_proto(uid, f'🔴 Не применилось: {h(str(e))[:300]}')
    add_event(f'{admin_name(uid)} изменил настройки VLESS')
    return scr_proto(uid, '✅ Сохранено. Разошлите клиентам новые ссылки.')


def handle_prt_input(uid, chat, kind, wdata, text):
    awaiting.pop(uid, None)
    if kind == 'prt_dest':
        d = text.strip().lower()
        if ':' not in d:
            d += ':443'
        if not re.fullmatch(r'[a-z0-9.-]+\.[a-z]{2,}:\d{1,5}', d):
            send(chat, *scr_proto(uid, '⚠️ Нужно имя сайта, например <code>ya.ru:443</code>.'))
            return
        send(chat, *proto_set_vl(uid, dest=d))
        return
    m = re.fullmatch(r'\s*(\d{2,5})(?:\s*:\s*(\d{2,5}))?\s*', text)
    if not m or not all(0 < int(x) < 65536 for x in m.groups() if x):
        send(chat, *scr_proto(uid, '⚠️ Нужен номер порта, например <code>8443</code> или <code>8443:443</code>.'))
        return
    port, ext = int(m.group(1)), m.group(2) or ''
    if wdata == 'vl':
        busy = port_busy(port)
        if busy and busy != 'mihomo':
            send(chat, *scr_proto(uid, f'⚠️ Порт {port}/tcp занят: {h(busy)}.'))
            return
        send(chat, *proto_set_vl(uid, port=port, ext=ext))
        return
    if port == wg_port_int() or (port != awg_cfg().get('port') and port_busy(port, 'udp')):
        send(chat, *scr_proto(uid, f'⚠️ Порт {port}/udp занят.'))
        return
    with lock:
        state['awg'].update(port=port, ext_port=ext)
        save_state()
    try:
        ufw_allow(f'allow {port}/udp')
        awg_write(restart=True)
        note = f'✅ Порт AmneziaWG: {port}. Разошлите клиентам новые конфиги.'
    except Exception as e:
        note = f'🔴 {h(str(e))[:300]}'
    add_event(f'{admin_name(uid)}: порт AmneziaWG {port}')
    send(chat, *scr_proto(uid, note))


# ---------------- диагностика клиентов: оператор, проверка клиента, сводка по операторам ----------------
ASN_RU = {8359: 'МТС', 31133: 'МегаФон', 25159: 'МегаФон', 31163: 'МегаФон', 3216: 'Билайн', 16345: 'Билайн',
          8402: 'Билайн', 15378: 'T2 (Tele2)', 12958: 'T2 (Tele2)', 48190: 'T2 (Tele2)', 12389: 'Ростелеком',
          25513: 'МГТС', 20485: 'ТрансТелеКом', 51547: 'Таттелеком', 42610: 'Ростелеком', 47395: 'Yota',
          39374: 'Yota', 197207: 'MCS (МТС)', 13335: 'Cloudflare WARP', 9049: 'ЭР-Телеком (Дом.ру)',
          57378: 'Ростелеком', 21479: 'МТС', 29226: 'Mastertel', 35807: 'SkyNet', 41733: 'ЗАО Тура'}
ops_rt = {'busy': set()}


def ip_operator(ip, fetch=True):
    """Оператор по IP: «МТС», «Ростелеком (AS12389)»… Справочник RIPEstat, запоминается на 30 дней.
    fetch=False — только из памяти (а узнать — в фоне), чтобы экраны не ждали сеть."""
    ip = (ip or '').strip('[]')
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return ''
    if a.is_private or a.is_loopback:
        return 'локальная сеть'
    if a.is_reserved or a.is_link_local:
        return ''
    cache = state.setdefault('ipops', {})
    c = cache.get(ip)
    if c and time.time() - c[1] < 30 * 86400:
        return c[0]
    if not fetch:
        if ip not in ops_rt['busy'] and len(ops_rt['busy']) < 4:
            ops_rt['busy'].add(ip)
            threading.Thread(target=lambda: (ip_operator(ip), ops_rt['busy'].discard(ip)), daemon=True).start()
        return c[0] if c else ''
    name = ''
    for opener in (direct_opener, proxy_opener):
        try:
            req = urllib.request.Request(f'https://stat.ripe.net/data/prefix-overview/data.json?resource={ip}',
                                         headers={'User-Agent': 'vpn-gateway'})
            with opener.open(req, timeout=8) as r:
                d = json.loads(r.read()).get('data') or {}
            asns = d.get('asns') or []
            if asns:
                asn = int(asns[0].get('asn') or 0)
                holder = (asns[0].get('holder') or '').split(' - ')[-1].split(',')[0].strip()
                name = ASN_RU.get(asn) or f'{holder[:30]} (AS{asn})'
            break
        except Exception:
            continue
    if name:
        with lock:
            cache[ip] = [name, time.time()]
            if len(cache) > 500:
                for k in sorted(cache, key=lambda k: cache[k][1])[:100]:
                    del cache[k]
            save_state()
    return name


def ep_note(p, by):
    """Запомнить, откуда клиент был на связи по каждому протоколу (для сводки по операторам)."""
    now = time.time()
    eps = p.setdefault('eps', {})
    for k, x in by.items():
        ip = (x.get('endpoint') or '').rsplit(':', 1)[0].strip('[]')
        if ip and x.get('age') is not None and x['age'] < WG_STALE:
            eps[k] = [ip, now]


def scr_wg_ops(uid):
    """Кто на каком операторе и где какой протокол перестал работать."""
    live = peers_live()
    rows = {}
    now = time.time()
    for pub, p in wg_state()['peers'].items():
        if not p['enabled'] or p['kind'] == 'mikrotik':
            continue
        for k, (ip, ts) in (p.get('eps') or {}).items():
            if now - ts > 14 * 86400:
                continue
            op = ip_operator(ip, fetch=False) or ip
            lv = ((live.get(pub) or {}).get('by') or {}).get(k)
            on = bool(lv and lv.get('age') is not None and lv['age'] < WG_STALE)
            r = rows.setdefault(op, {}).setdefault(k, [0, 0, []])
            r[0] += on
            r[1] += 1
            r[2].append(p['name'])
    lines = ['📶 <b>Клиенты по операторам</b>', '',
             'Откуда клиенты подключались за 2 недели и сколько сейчас на связи по каждому протоколу.', '']
    if not rows:
        lines.append('Пока нет данных: они появятся, когда клиенты подключатся.')
    hints = []
    for op in sorted(rows, key=lambda x: -sum(v[1] for v in rows[x].values())):
        parts = [f'{PROTO_ICON[k]} {v[0]}/{v[1]}' for k, v in sorted(rows[op].items())]
        lines.append(f'<b>{h(op)}</b>: ' + ' · '.join(parts))
        wg = rows[op].get('wg')
        other_ok = any(v[0] for k, v in rows[op].items() if k != 'wg')
        if wg and wg[1] >= 2 and wg[0] == 0 and (other_ok or wg[1] >= 3):
            hints.append(f'⚠️ {h(op)}: ни один клиент WireGuard не на связи — похоже, оператор режет WireGuard. '
                         'Выдайте этим клиентам AmneziaWG или VLESS.')
    if hints:
        lines += [''] + hints
    q = (state.get('vlq') or {}).get('op') or {}
    qrows = []
    for op in q:
        g, s_ = vlq_stats('op', op, 86400)
        if g + s_:
            qrows.append((g + s_, f'{h(op)}: {vlq_line(g, s_)}'))
    if qrows:
        lines += ['', '🕶 <b>Качество VLESS за сутки</b> (доля соединений, где данные перестали доходить до клиента):']
        lines += [x for _, x in sorted(qrows, reverse=True)[:10]]
    lines += ['', '<i>Цифры: на связи сейчас / подключались. Оператор определяется по IP через RIPEstat.</i>']
    return '\n'.join(lines), [[btn('🚧 Сторож блокировок', 'blk')], [btn('🔄 Обновить', 'wgops'), btn('⬅️ Клиенты', 'wg')]]


def ping_ok(ip, iface=None, n=3):
    cmd = ['ping', '-c', str(n), '-W', '1', '-i', '0.3'] + (['-I', iface] if iface else []) + [ip]
    r = run(cmd, n * 2 + 5)
    m = re.search(r'rtt [^=]+= [\d.]+/([\d.]+)', r.stdout)
    return r.returncode == 0, (float(m.group(1)) if m else None)


def proto_sample(pub, p):
    """Счётчики клиента по протоколам сейчас: {proto: (rx, tx, age, endpoint)}"""
    out = {}
    try:
        lv = wg_live()['peers'].get(pub)
        if lv and not p.get('wg_off'):
            out['wg'] = lv
    except Exception:
        pass
    if p.get('awg'):
        a = awg_by_wg().get(pub)
        if a:
            out['awg'] = a
    return out


def scr_peer_check(uid, pub):
    """🩺 Проверить клиента: что с туннелем по каждому протоколу, идут ли данные в обе стороны, откуда он,
    и цепочка «клиент → шлюз → сервер → сайт»."""
    p = wg_state()['peers'][pub]
    t = tag(pub)
    s1 = proto_sample(pub, p)
    t0 = time.time()
    ping = None
    if p['kind'] == 'mikrotik' and 'wg' in s1:
        ping = ping_ok(p['ip'], WG_IF)
    site = site_via_gateway('www.gstatic.com', 443)
    time.sleep(max(0.0, 6 - (time.time() - t0)))
    s2 = proto_sample(pub, p)
    vl = peer_live(pub, p).get('by', {}).get('vless') if p.get('vless') and peer_live(pub, p) else None
    lines = [f'🩺 <b>Проверка: {h(p["name"])}</b> · {time.strftime("%H:%M:%S")}', '']
    advice = []
    if not p['enabled']:
        lines.append(f'⏸ Клиент выключен ({peer_status(p, None)[1]}) — подключиться он не может.')
        advice.append('Включите клиента или продлите срок/лимит.')
    seen_any = False
    for k in peer_protos(p):
        if k == 'vless':
            continue
        a, b = s1.get(k), s2.get(k)
        name = f'{PROTO_ICON[k]} <b>{PROTO_RU[k]}</b>'
        if not b:
            lines.append(f'{name}: ⚠️ интерфейс не работает' if k == 'awg' else f'{name}: ⚠️ WireGuard не запущен')
            advice.append(f'{PROTO_RU[k]} на шлюзе не работает — 🧩 Протоколы / 🩺 Диагностика.')
            continue
        if b['age'] is None:
            lines.append(f'{name}: ⚪ ни разу не подключался')
            advice.append(f'{PROTO_RU[k]}: клиент ни разу не дошёл до шлюза. Проверьте, что конфиг импортирован и '
                          f'включён, а порт {awg_port_ext() if k == "awg" else wg_port()}/udp проброшен на роутере.')
            continue
        ip = b['endpoint'].rsplit(':', 1)[0] if b['endpoint'] else ''
        op = ip_operator(ip) if ip else ''
        frm = f' с <code>{h(b["endpoint"])}</code>' + (f' ({h(op)})' if op else '') if ip else ''
        drx, dtx = (b['rx'] - a['rx'], b['tx'] - a['tx']) if a else (0, 0)
        fresh = b['age'] < WG_STALE
        lines.append(f'{name}: {"🟢" if fresh else "🔴"} рукопожатие {fmt_dur(b["age"])} назад{frm}')
        if fresh:
            seen_any = True
            lines.append(f'      за 6 с: от клиента {fmt_bytes(drx)}, к клиенту {fmt_bytes(dtx)}')
            if drx > 2000 and dtx < 200:
                advice.append('Данные от клиента приходят, а ответы не уходят — проблема на шлюзе (маршрут или mihomo).')
            elif drx <= 200 and dtx <= 200:
                lines.append('      <i>сейчас клиент ничего не передаёт — это нормально, если им не пользуются</i>')
        else:
            if op and op != 'локальная сеть' and k == 'wg' and not p.get('awg') and not p.get('vless'):
                advice.append(f'Клиент давно не на связи, последний раз — через {op}. Если это мобильный интернет, '
                              'оператор может резать WireGuard: выдайте AmneziaWG или VLESS.')
            else:
                advice.append(f'{PROTO_RU[k]}: клиент сейчас не подключён.')
    if p.get('vless'):
        icon, st = vless_status()
        if vl and vl.get('conns'):
            seen_any = True
            ip = vl.get('endpoint') or ''
            op = ip_operator(ip) if ip else ''
            lines.append(f'🕶 <b>VLESS</b>: 🟢 {vl["conns"]} соедин. сейчас' + (f' с <code>{h(ip)}</code>' if ip else '')
                         + (f' ({h(op)})' if op else ''))
        elif vl and vl.get('age') is not None:
            lines.append(f'🕶 <b>VLESS</b>: ⚪ был активен {fmt_dur(vl["age"])} назад')
        else:
            lines.append('🕶 <b>VLESS</b>: ⚪ подключений не было')
        if vl_rate_line(pub):
            lines.append('      ' + vl_rate_line(pub))
        g1, s1 = vlq_stats('peer', pub, 3600)
        if g1 + s1:
            lines.append(f'      соединения за час: {vlq_line(g1, s1)}')
            if s1 and 100 * s1 / (g1 + s1) >= VLQ_ALERT_PCT:
                advice.append('Много VLESS-соединений замирает: данные перестают доходить до клиента — обычно это '
                              'оператор режет маскировку или подсеть сервера. Смените сайт маскировки на соседа по сети.')
        if icon != '🟢':
            lines.append(f'      вход на шлюзе: {icon} {h(st)}')
            advice.append('Вход VLESS на шлюзе не работает: 🧩 Протоколы.')
    if ping is not None:
        lines.append(f'📡 Пинг внутри туннеля {p["ip"]}: ' + (f'✅ {ping[1]:.0f} мс' if ping[0] and ping[1] else
                                                             '✅' if ping[0] else '❌ нет ответа'))
        if not ping[0] and 'wg' in s2 and s2['wg']['age'] is not None and s2['wg']['age'] < WG_STALE:
            advice.append('Рукопожатие есть, а пинг внутри туннеля не проходит: туннель «висит». Помогает '
                          'перезагрузка MikroTik или выключить/включить интерфейс WireGuard на нём. '
                          '(Если на MikroTik запрещён ping из туннеля — это не сбой.)')
    # цепочка
    lines += ['', '<b>Цепочка</b>']
    gw_ok = True
    try:
        api('/version')
    except Exception:
        gw_ok = False
    rules = run(['ip', 'rule', 'show'], 5).stdout
    route_ok = f'iif {WG_IF} lookup 100' in rules
    srv = ''
    try:
        _, srv = mode_and_current()
    except Exception:
        pass
    site_ok = not site['err'] and site['code'] is not None
    via = ' → '.join(site['chains'][::-1]) if site.get('chains') else ''
    chain = [('Клиент', True if seen_any else None), ('Шлюз', gw_ok and route_ok),
             (f'Сервер {srv}' if srv else 'Сервер', site_ok if gw_ok else None), ('Сайт', site_ok)]
    lines.append(' → '.join(f'{"✅" if ok else "❌" if ok is False else "❔"} {h(n)}' for n, ok in chain))
    lines.append(f'      проверка сайта через шлюз: ' + (f'gstatic.com за {site["ms"]:.0f} мс' + (f' ({h(via)})' if via else '')
                                                     if site_ok else h(site['err'] or 'нет ответа')))
    if not gw_ok:
        advice.insert(0, 'mihomo на шлюзе не отвечает — клиенты без интернета. 🔧 Управление → ♻️ Перезапуск mihomo.')
    elif not route_ok:
        advice.insert(0, 'Нет правила маршрутизации wg0 → mihomo (сторож маршрута восстановит его в течение минуты).')
    elif not site_ok:
        advice.insert(0, 'Шлюз не может открыть сайт через VPN-сервер — проблема с сервером, а не с клиентом.')
    if not advice and seen_any:
        advice.append('Со стороны шлюза всё в порядке. Если у клиента не открываются сайты — перезапустите '
                      'туннель в приложении и проверьте, что в нём нет другого VPN.')
    lines += ['', '<b>Вывод</b>'] + [f'• {h(x)}' for x in dict.fromkeys(advice)]
    return '\n'.join(lines), [[btn('🔄 Проверить ещё раз', f'wgk:{t}'), btn('⬅️ Клиент', f'wgp:{t}')]]


# ---------------- монитор сервисов через VPN и защита от шторма соединений ----------------
SVCMON = [
    ('tg2', 'Telegram DC2', 'http://149.154.167.51/api'),
    ('tg4', 'Telegram DC4', 'http://149.154.167.91/api'),
    ('tg5', 'Telegram DC5', 'http://91.108.56.130/api'),
    ('tgm', 'Telegram медиа', 'http://91.105.192.100/api'),
    ('yt', 'YouTube', 'https://www.youtube.com/generate_204'),
    ('gpt', 'ChatGPT', 'https://chatgpt.com/'),
]
SVCMON_EVERY = 300
SVCMON_FAILS = 3                 # сколько проверок подряд — тогда уведомление (15 минут)


def svcmon_cfg():
    return state.setdefault('svcmon', {'on': False, 'res': {}})


def svcmon_probe(url):
    """(ok, мс, текст). Любой HTTP-ответ сервиса — доступен (502–504 — это mihomo не смог соединиться)."""
    t0 = time.time()
    try:
        with proxy_opener.open(urllib.request.Request(url, headers={'User-Agent': 'Mozilla/5.0'}), timeout=10) as r:
            r.read(256)
            code = r.status
    except urllib.error.HTTPError as e:
        code = e.code
    except Exception as e:
        return False, None, probe_err(e)
    ms = (time.time() - t0) * 1000
    if code in (502, 504):
        return False, ms, f'HTTP {code}'
    return True, ms, f'HTTP {code}'


def svcmon_tick(force=False):
    c = svcmon_cfg()
    if not c.get('on') and not force:
        return
    if not force and time.time() - c.get('ts', 0) < SVCMON_EVERY:
        return
    res = {}
    for key, name, url in SVCMON:
        res[key] = svcmon_probe(url)
    msgs = []
    with lock:
        c['ts'] = time.time()
        for key, name, url in SVCMON:
            ok, ms, txt = res[key]
            r = c['res'].setdefault(key, {'hist': [], 'fails': 0, 'alert': False})
            r['hist'].append([int(c['ts']), 1 if ok else 0, int(ms or 0)])
            del r['hist'][:-288]                         # сутки при проверке раз в 5 минут
            r['last'] = txt
            r['fails'] = 0 if ok else r['fails'] + 1
            if r['fails'] >= SVCMON_FAILS and not r['alert'] and c.get('on'):
                r['alert'] = True
                msgs.append(f'🩺 <b>Через VPN не открывается {h(name)}</b>\n{SVCMON_FAILS} проверки подряд: {h(txt)}.')
            elif ok and r['alert']:
                r['alert'] = False
                msgs.append(f'🟢 <b>{h(name)} снова открывается через VPN</b>')
        save_state()
    for m in msgs:
        add_event(plain(m).split('\n')[0])
        if inc():
            inc_ev(plain(m).split('\n')[0])
        else:
            notify('svc', m)


def svcmon_loop():
    time.sleep(60)
    while True:
        try:
            svcmon_tick()
        except Exception:
            log('svcmon_tick:', traceback.format_exc())
        time.sleep(30)


def svcmon_line(key):
    r = svcmon_cfg()['res'].get(key) or {}
    hist = r.get('hist') or []
    if not hist:
        return '▫️ ещё не проверялся'
    day = [x for x in hist if time.time() - x[0] < 86400]
    up = sum(x[1] for x in day) / len(day) * 100 if day else 0
    strip = ''.join('▇' if x[1] else '▁' for x in hist[-24:])
    last = hist[-1]
    mark = '✅' if last[1] else '❌'
    ms = f'{last[2]} мс' if last[1] and last[2] else h(r.get('last') or '')
    return f'{mark} {ms} · за сутки {up:.0f}% · <code>{strip}</code>'


def scr_svcmon(uid, note=''):
    c = svcmon_cfg()
    lines = ['📡 <b>Монитор сервисов через VPN</b>', '',
             'Раз в 5 минут шлюз сам открывает эти сервисы так же, как клиенты, и запоминает результат. '
             f'Если сервис не открывается {SVCMON_FAILS} раза подряд — уведомление.', '',
             f'Состояние: {"✅ включён" if c.get("on") else "⛔ выключен"}', '']
    for key, name, url in SVCMON:
        lines.append(f'<b>{h(name)}</b>: {svcmon_line(key)}')
    if c.get('ts'):
        lines += ['', f'<i>Проверено в {time.strftime("%H:%M", time.localtime(c["ts"]))}. Полоса — последние 2 часа.</i>']
    if note:
        lines += ['', note]
    so = storm_cfg().get('on')
    lines += ['', f'🌀 <b>Защита от шторма соединений</b>: {"✅ включена" if so else "⛔ выключена"}',
              f'<i>Если к одному адресу открыто больше {STORM_HOST} соединений и их число растёт (петля через роутер, '
              'зависшая программа) — бот закроет их и сообщит, откуда они.</i>']
    kb = [[btn('⛔ Выключить монитор' if c.get('on') else '✅ Включить монитор', 'svm:t'),
           btn('🧪 Проверить сейчас', 'svm:now')],
          [btn(('⛔ Выключить' if so else '✅ Включить') + ' защиту от шторма', 'svm:storm')],
          [btn('🔄 Обновить', 'svm'), btn('⬅️ Диагностика', 'diag')]]
    return '\n'.join(lines), kb


def handle_svm(uid, data, chat, mid):
    c = svcmon_cfg()
    if data == 'svm:t':
        with lock:
            c['on'] = not c.get('on')
            save_state()
        add_event(f'{admin_name(uid)}: монитор сервисов ' + ('включён' if c['on'] else 'выключен'))
        if c['on']:
            threading.Thread(target=svcmon_tick, args=(True,), daemon=True).start()
        return scr_svcmon(uid, '✅ Включён, первая проверка уже идёт' if c['on'] else '⛔ Выключен')
    if data == 'svm:storm':
        with lock:
            storm_cfg()['on'] = not storm_cfg().get('on')
            save_state()
        add_event(f'{admin_name(uid)}: защита от шторма ' + ('включена' if storm_cfg()['on'] else 'выключена'))
        return scr_svcmon(uid)
    if data == 'svm:now':
        edit(chat, mid, '🧪 Проверяю сервисы через VPN… (до минуты)')
        svcmon_tick(force=True)
        return scr_svcmon(uid)
    return scr_svcmon(uid)


STORM_HOST = 400                 # столько одновременных соединений к одному адресу — подозрение на петлю
storm_rt = {'prev': {}, 'hits': []}


def storm_cfg():
    return state.setdefault('storm', {'on': True})


def storm_tick(conns=None):
    """Петля или шторм соединений (как с ifconfig.me: шлюз → роутер → снова в туннель → шлюз): сотни
    соединений к одному адресу, и их число растёт. Закрываем эти соединения и сообщаем, что это было."""
    if not storm_cfg().get('on'):
        return
    if conns is None:
        try:
            conns = (api('/connections') or {}).get('connections') or []
        except Exception:
            return
    if len(conns) < STORM_HOST:
        storm_rt['prev'] = {}
        return
    by = {}
    for c in conns:
        md = c.get('metadata') or {}
        k = md.get('host') or md.get('destinationIP') or ''
        by.setdefault(k, []).append(c)
    prev = storm_rt['prev']
    storm_rt['prev'] = {k: len(v) for k, v in by.items() if len(v) >= STORM_HOST // 2}
    for k, lst in by.items():
        if not k or len(lst) < STORM_HOST or len(lst) < 0.5 * len(conns) or len(lst) <= prev.get(k, 0):
            continue
        srcs = {}
        for c in lst:
            ip = (c.get('metadata') or {}).get('sourceIP') or '?'
            srcs[ip] = srcs.get(ip, 0) + 1
        top = ', '.join(f'{ip} ({n})' for ip, n in sorted(srcs.items(), key=lambda x: -x[1])[:3])
        chain = ' → '.join((lst[0].get('chains') or [])[::-1])
        rule = lst[0].get('rule') or ''
        closed = 0
        for c in lst:
            try:
                api(f'/connections/{c["id"]}', 'DELETE', timeout=3)
                closed += 1
            except Exception:
                pass
        now = time.time()
        storm_rt['hits'] = [x for x in storm_rt['hits'] if now - x < 1800] + [now]
        again = len(storm_rt['hits']) >= 3
        lan = lan_ip()
        loop = lan and lan in srcs
        text = (f'🌀 <b>Шторм соединений: {h(k)}</b>\n\n{len(lst)} соединений к одному адресу (всего {len(conns)}), '
                f'число растёт. Закрыл {closed}.\nОткуда: {h(top)}\nКуда: {h(chain or "?")}'
                + (f' (правило {h(rule)})' if rule else '') + '\n\n'
                + ('Источник — сам шлюз: похоже на петлю (шлюз → роутер → снова в туннель → шлюз). Проверьте, что '
                   'роутер не заворачивает трафик шлюза обратно в туннель (правило drop для адреса шлюза).'
                   if loop else 'Если это повторяется — какое-то устройство или программа открывает соединения без конца.')
                + ('\n\n⚠️ Уже третий раз за 30 минут.' if again else ''))
        add_event(f'Шторм соединений к {k}: {len(lst)}, закрыто {closed}')
        if inc():
            inc_ev(f'шторм соединений к {k}: {len(lst)}, закрыто {closed}')
        notify('dead', text, keep=again, auto=not again and not loop)
        break


# --- проверка туннеля MikroTik пингом внутри туннеля ---
tunping_rt = {}


def tun_ping_tick(pub, p, lv):
    """Рукопожатие бывает свежим, а данные не идут (так было после обновления RouterOS). Для отслеживаемых
    MikroTik раз в минуту пингуем его адрес внутри туннеля. Предупреждаем, только если раньше пинг проходил
    (иначе на MikroTik просто запрещён ping) и 3 раза подряд не прошёл при свежем рукопожатии."""
    if not lv or lv['age'] is None or lv['age'] > WG_STALE:
        tunping_rt.pop(pub, None)
        return
    r = tunping_rt.setdefault(pub, {'ts': 0, 'fails': 0, 'alert': False})
    if time.time() - r['ts'] < 60:
        return
    r['ts'] = time.time()
    ok, _ = ping_ok(p['ip'], WG_IF, 2)
    if ok:
        if not p.get('ping_seen'):
            with lock:
                p['ping_seen'] = True
                save_state()
        if r['alert']:
            r['alert'] = False
            notify('tunnel', f'🟢 <b>{h(p["name"])}: данные по туннелю снова идут</b>')
            add_event(f'{p["name"]}: пинг в туннеле восстановился')
        r['fails'] = 0
        return
    if not p.get('ping_seen'):
        return
    r['fails'] += 1
    if r['fails'] >= 3 and not r['alert']:
        r['alert'] = True
        add_event(f'{p["name"]}: рукопожатие есть, а пинг в туннеле не проходит')
        notify('tunnel', f'🔌 <b>{h(p["name"])}: туннель «висит»</b>\n\nРукопожатие WireGuard свежее '
                         f'({fmt_dur(lv["age"])} назад), но пинг {p["ip"]} внутри туннеля не проходит 3 минуты — '
                         'данные не идут. Помогает перезагрузка MikroTik или выкл/вкл его интерфейса WireGuard.',
               keep=True)


def chain_line(i):
    """Цепочка для карточки сбоя: клиенты → шлюз → сервер → сайты."""
    lay_ = {x['k']: x['ok'] for x in i.get('layers') or []}
    try:
        live = peers_live()
        on = sum(1 for x in live.values() if x and x.get('age') is not None and x['age'] < WG_STALE)
        cl = (True if on else None, f'Клиенты ({on})')
    except Exception:
        cl = (None, 'Клиенты')
    gw = None if not lay_ else (lay_.get('mihomo') is not False and lay_.get('route') is not False
                                and lay_.get('net') is not False)
    srv = lay_.get('server') if lay_ else None
    site = lay_.get('tg')
    sm = svcmon_cfg()
    if site is None and sm.get('on') and sm['res']:
        site = any((r.get('hist') or [[0, 0]])[-1][1] for r in sm['res'].values())
    parts = [cl, (gw, 'Шлюз'), (srv, 'Сервер'), (site, 'Сайты')]
    return '🔗 ' + ' → '.join(f'{"✅" if ok else "❌" if ok is False else "❔"} {n}' for ok, n in parts)


# ---------------- сторож блокировок ----------------
# 1) «Клиенты пропали»: бот помнит, сколько клиентов обычно на связи в этот час (будни и выходные отдельно), по
#    протоколам и операторам. Если сейчас намного меньше обычного — похоже, что режут: уведомление с разбивкой.
# 2) «Доступен ли адрес из России»: раз в полчаса узлы check-host.net в России и за границей пробуют достучаться до
#    TCP-портов шлюза (SSH, VLESS). Из-за границы отвечает, из России нет — адрес ограничили.
BLOCK_EVERY = 300                # замер «кто на связи» раз в 5 минут
BLOCK_LOW = 0.35                 # «пропали»: на связи меньше 35 % обычного…
BLOCK_BACK = 0.7                 # …«вернулись»: снова 70 % обычного
BLOCK_MIN = 4                    # обычно на связи хотя бы столько (по оператору — 3), иначе не судим
BLOCK_LEARN = 12                 # столько замеров в этом часе нужно, чтобы бот знал «обычное» (~2 дня)
CH_API = 'https://check-host.net'
CH_EVERY = 1800
block_rt = {'ts': 0, 'low': {}, 'ch_ts': 0, 'ch_bad': 0, 'nodes': None, 'nodes_ts': 0, 'busy': False}


def block_cfg():
    c = state.setdefault('block', {})
    for k, v in (('watch', True), ('ext', True), ('base', {}), ('alert', {}), ('ext_res', None), ('ext_alert', False)):
        c.setdefault(k, v)
    return c


def block_slot(now=None):
    t = time.localtime(now)
    return f'{"we" if t.tm_wday >= 5 else "wd"}{t.tm_hour:02d}'


def block_key_ru(key):
    proto, _, op = key.partition('|')
    name = 'все клиенты' if proto == 'all' else PROTO_RU.get(proto, proto)
    return f'{name} · {op}' if op else name


def online_groups():
    """Кто на связи сейчас: {'all': n, 'wg': n, 'awg': n, 'vless': n, 'wg|МТС': n, …}"""
    live = peers_live()
    out = {'all': 0}
    for pub, p in wg_state()['peers'].items():
        if not p['enabled'] or p['kind'] == 'mikrotik':
            continue
        by = (live.get(pub) or {}).get('by') or {}
        on = False
        for k, x in by.items():
            if x.get('age') is None or x['age'] >= WG_STALE:
                continue
            on = True
            out[k] = out.get(k, 0) + 1
            ip = (x.get('endpoint') or '').rsplit(':', 1)[0].strip('[]')
            op = ip_operator(ip, fetch=False) if ip else ''
            if op and op != 'локальная сеть':
                out[f'{k}|{op}'] = out.get(f'{k}|{op}', 0) + 1
        out['all'] += on
    for k in peer_proto_keys():
        out.setdefault(k, 0)
    return out


def peer_proto_keys():
    keys = set()
    for p in wg_state()['peers'].values():
        if p['enabled'] and p['kind'] != 'mikrotik':
            keys.update(peer_protos(p))
    return keys


def block_usual(key, slot=None):
    b = (block_cfg()['base'].get(key) or {}).get(slot or block_slot())
    return b[0] if b and b[1] >= BLOCK_LEARN else None


def block_tick(now=None):
    """Замер раз в 5 минут: обновить «обычное» и проверить, не пропали ли клиенты."""
    now = now or time.time()
    c = block_cfg()
    try:
        wg_live()                                   # сам WireGuard не работает — это не блокировка, молчим
        cur = online_groups()
    except Exception:
        return
    slot = block_slot(now)
    low, back = [], []
    with lock:
        base = c['base']
        keys = set(cur) | {k for k in base if (base[k].get(slot) or [0, 0])[1] >= BLOCK_LEARN}
        for key in keys:
            n = cur.get(key, 0)
            b = base.setdefault(key, {}).setdefault(slot, [float(n), 0])
            usual = b[0] if b[1] >= BLOCK_LEARN else None
            need = 3 if '|' in key else BLOCK_MIN
            alerted = key in c['alert']
            if usual is not None and usual >= need and n <= usual * BLOCK_LOW:
                block_rt['low'][key] = block_rt['low'].get(key, 0) + 1
                if block_rt['low'][key] >= 2 and not alerted:
                    low.append((key, usual, n))
                continue                            # во время провала «обычное» не учим
            block_rt['low'].pop(key, None)
            if alerted:
                if usual is None or n >= usual * BLOCK_BACK:
                    back.append((key, usual, n))
                else:
                    continue
            b[0] = b[0] * 0.85 + n * 0.15
            b[1] = min(b[1] + 1, 10_000)
            base[key]['seen'] = now
        for key in [k for k, v in base.items() if now - v.get('seen', now) > 30 * 86400]:
            del base[key]
        for key, usual, n in low:
            c['alert'][key] = now
        for key, usual, n in back:
            c['alert'].pop(key, None)
        save_state()
    if low:
        block_notify_low(low, cur)
    if back:
        lines = [f'• {h(block_key_ru(k))}: на связи {n}' + (f' (обычно ~{u:.0f})' if u else '') for k, u, n in back]
        add_event('Клиенты вернулись: ' + ', '.join(block_key_ru(k) for k, _, _ in back))
        notify('block', '🟢 <b>Клиенты вернулись</b>\n\n' + '\n'.join(lines))


def block_notify_low(low, cur):
    keys = {k for k, _, _ in low}
    lines = [f'• {h(block_key_ru(k))}: на связи {n}, обычно в это время ~{u:.0f}' for k, u, n in low]
    protos = [k for k in keys if '|' not in k and k != 'all']
    alive = [k for k in ('wg', 'awg', 'vless') if k not in keys and cur.get(k, 0) and (block_usual(k) or 0) >= 1]
    if 'all' in keys:
        why = ('Пропали почти все клиенты сразу. Похоже, ограничили адрес шлюза (как бывает у хостеров) или у хостера '
               'сбой сети. Проверьте «🚧 Сторож блокировок → проверить из России»; если адрес недоступен из России — '
               'переезд на другой сервер из копии.')
    elif protos and alive:
        why = (f'Пропал {", ".join(PROTO_RU[k] for k in protos)}, а {", ".join(PROTO_RU[k] for k in alive)} работает — '
               f'похоже, режут именно этот протокол. Переведите людей на {PROTO_RU[alive[0]]}.')
    else:
        ops = sorted({k.split('|', 1)[1] for k in keys if '|' in k})
        why = (f'Пропадают клиенты у {", ".join(ops)}: похоже, этот оператор режет VPN к шлюзу. Выдайте этим людям '
               'AmneziaWG или VLESS.' if ops else 'Клиентов заметно меньше обычного.')
    text = '🚧 <b>Похоже на блокировку: клиенты пропали</b>\n\n' + '\n'.join(lines) + '\n\n' + h(why)
    add_event('Клиенты пропали: ' + ', '.join(block_key_ru(k) for k in keys))
    if inc():
        inc_ev('клиенты пропали: ' + ', '.join(block_key_ru(k) for k in keys))
    notify('block', text, keep=True)


# --- проверка из России через check-host.net ---
def ch_get(path, timeout=15):
    req = urllib.request.Request(CH_API + path, headers={'Accept': 'application/json', 'User-Agent': 'vpn-gateway'})
    last = None
    for opener in (direct_opener, proxy_opener):
        try:
            with opener.open(req, timeout=timeout) as r:
                return json.loads(r.read())
        except Exception as e:
            last = e
    raise RuntimeError(f'check-host.net недоступен: {last}')


def ch_nodes():
    """(узлы в России, несколько узлов за границей)"""
    if block_rt['nodes'] and time.time() - block_rt['nodes_ts'] < 86400:
        return block_rt['nodes']
    nodes = (ch_get('/nodes/hosts') or {}).get('nodes') or {}
    ru = sorted(n for n, v in nodes.items() if (v.get('location') or [''])[0] == 'ru')[:5]
    fo = sorted(n for n, v in nodes.items() if (v.get('location') or [''])[0] in ('de', 'nl', 'fi', 'fr', 'se', 'pl'))[:3]
    block_rt['nodes'], block_rt['nodes_ts'] = (ru, fo), time.time()
    return ru, fo


def ch_targets():
    """Что проверять: только TCP-порты, которые точно должны отвечать снаружи. UDP (WireGuard) так не проверить —
    он молчит на чужие пакеты, поэтому о нём судит сторож «клиенты пропали»."""
    out = []
    lan = lan_ip()
    try:
        own = ipaddress.ip_address(lan).is_global
    except ValueError:
        own = False
    ip = lan if own else (vless_scan_ip() or '')
    if not ip:
        return '', out
    if own and port_busy(22) in ('sshd', 'systemd'):
        out.append(('SSH', 22))
    if vless_on() and port_busy(vless_cfg()['port']) == 'mihomo':
        out.append(('VLESS', int(vless_port_ext())))
    return ip, out


def ch_check(ip, port, ru, fo):
    q_nodes = '&'.join(f'node={n}' for n in ru + fo)
    r = ch_get(f'/check-tcp?host={ip}:{port}&{q_nodes}')
    rid = r.get('request_id')
    if not rid:
        raise RuntimeError('check-host.net не принял проверку')
    res = {}
    for _ in range(6):
        time.sleep(5)
        res = ch_get(f'/check-result/{rid}') or {}
        if all(res.get(n) is not None for n in ru + fo):
            break

    def ok(n):
        x = res.get(n)
        return bool(x and isinstance(x, list) and x[0] and 'time' in x[0])
    done_ru = [n for n in ru if res.get(n) is not None]
    done_fo = [n for n in fo if res.get(n) is not None]
    return sum(ok(n) for n in done_ru), len(done_ru), sum(ok(n) for n in done_fo), len(done_fo)


def ch_tick(force=False):
    c = block_cfg()
    if not force and (not c['ext'] or time.time() - block_rt['ch_ts'] < CH_EVERY):
        return
    if block_rt['busy']:
        return
    block_rt['busy'] = True
    block_rt['ch_ts'] = time.time()
    try:
        ip, targets = ch_targets()
        if not targets:
            res = {'ts': time.time(), 'ip': ip, 'items': [], 'verdict': 'skip'}
        else:
            ru, fo = ch_nodes()
            items = []
            for label, port in targets:
                items.append([label, port] + list(ch_check(ip, port, ru, fo)))
            blocked = all(it[3] and not it[2] and it[4] for it in items)       # из России 0, из-за границы да
            dead = all(not it[4] for it in items if it[5])                    # и из-за границы нет
            verdict = 'blocked' if blocked else 'dead' if dead else 'ok'
            res = {'ts': time.time(), 'ip': ip, 'items': items, 'verdict': verdict}
    except Exception as e:
        res = {'ts': time.time(), 'ip': '', 'items': [], 'verdict': 'err', 'err': str(e)[:200]}
    finally:
        block_rt['busy'] = False
    with lock:
        c['ext_res'] = res
        save_state()
    if res['verdict'] == 'blocked':
        block_rt['ch_bad'] += 1
        if block_rt['ch_bad'] >= 2 and not c['ext_alert']:
            with lock:
                c['ext_alert'] = True
                save_state()
            add_event(f'Адрес шлюза {res["ip"]} недоступен из России')
            notify('block', f'🚧 <b>Адрес шлюза недоступен из России</b>\n\n{ch_lines(res)}\n\nИз-за границы порты '
                            'отвечают, из России — нет: адрес, похоже, ограничили. Помогает только переезд на другой '
                            'адрес: копия → новый сервер → смена A-записи домена.', keep=True)
    elif res['verdict'] in ('ok', 'skip'):
        block_rt['ch_bad'] = 0
        if c['ext_alert'] and res['verdict'] == 'ok':
            with lock:
                c['ext_alert'] = False
                save_state()
            notify('block', '🟢 <b>Адрес шлюза снова доступен из России</b>\n\n' + ch_lines(res))


def ch_lines(res):
    if not res:
        return 'ещё не проверялось'
    if res['verdict'] == 'err':
        return f'не удалось проверить: {h(res.get("err", ""))}'
    if res['verdict'] == 'skip':
        return ('нечего проверять: у шлюза нет своего внешнего адреса, а VLESS выключен (WireGuard так не проверить — '
                'о нём судит сторож «клиенты пропали»)')
    out = []
    for label, port, rok, rn, fok, fn in res['items']:
        mark = '❌' if rn and not rok and fok else '✅' if rok else '⚠️'
        out.append(f'{mark} {label} ({res["ip"]}:{port}): из России {rok} из {rn}, из-за границы {fok} из {fn}')
    return '\n'.join(out)


def block_loop():
    time.sleep(90)
    while True:
        try:
            c = block_cfg()
            if c['watch'] and time.time() - block_rt['ts'] >= BLOCK_EVERY:
                block_rt['ts'] = time.time()
                block_tick()
            if c['ext']:
                ch_tick()
            idle_weekly()
            proto_tick()
            at_offer_tick()
            tor_offer_tick()
        except Exception:
            log('block_loop:', traceback.format_exc())
        time.sleep(30)


def scr_block(uid, note=''):
    c = block_cfg()
    slot = block_slot()
    lines = ['🚧 <b>Сторож блокировок</b>', '',
             f'<b>1. Клиенты пропали</b>: {"✅ включён" if c["watch"] else "⛔ выключен"}',
             '<i>Бот помнит, сколько клиентов обычно на связи в этот час (будни и выходные отдельно), и сообщит, если '
             'их стало намного меньше — с разбивкой по протоколам и операторам.</i>']
    try:
        cur = online_groups()
    except Exception:
        cur = {}
    rows = []
    for key in ['all', 'wg', 'awg', 'vless']:
        if key not in cur and key != 'all':
            continue
        u = block_usual(key, slot)
        b = (c['base'].get(key) or {}).get(slot) or [0, 0]
        rows.append(f'• {h(block_key_ru(key))}: сейчас {cur.get(key, 0)}, обычно '
                    + (f'~{u:.0f}' if u is not None else f'ещё учусь ({b[1]} из {BLOCK_LEARN} замеров)')
                    + (' 🚧' if key in c['alert'] else ''))
    lines += rows or ['• клиентов пока нет']
    ops = sorted(((cur[k], k) for k in cur if '|' in k), reverse=True)[:6]
    if ops:
        lines.append('По операторам сейчас: ' + ', '.join(f'{h(block_key_ru(k))} {n}' for n, k in ops))
    lines += ['', f'<b>2. Доступен ли адрес из России</b>: {"✅ включено" if c["ext"] else "⛔ выключено"}',
              '<i>Раз в полчаса узлы check-host.net в России и за границей пробуют достучаться до TCP-портов шлюза. '
              'Из-за границы отвечает, из России нет — адрес ограничили.</i>']
    res = c.get('ext_res')
    if block_rt['busy']:
        lines.append('⏳ Проверяю…')
    elif res:
        lines.append(f'Проверено в {time.strftime("%H:%M", time.localtime(res["ts"]))}:')
        lines.append(ch_lines(res))
    else:
        lines.append('ещё не проверялось')
    if note:
        lines += ['', note]
    kb = [[btn('⛔ Выключить 1' if c['watch'] else '✅ Включить 1', 'blk:w'),
           btn('⛔ Выключить 2' if c['ext'] else '✅ Включить 2', 'blk:e')],
          [btn('🧪 Проверить из России сейчас', 'blk:now')],
          [btn('🔄 Обновить', 'blk'), btn('⬅️ Диагностика', 'diag')]]
    return '\n'.join(lines), kb


def handle_blk(uid, data, chat, mid):
    c = block_cfg()
    if data in ('blk:w', 'blk:e'):
        k = 'watch' if data == 'blk:w' else 'ext'
        with lock:
            c[k] = not c[k]
            save_state()
        add_event(f'{admin_name(uid)}: сторож блокировок ({"клиенты" if k == "watch" else "проверка из России"}) '
                  + ('включён' if c[k] else 'выключен'))
        return scr_block(uid)
    if data == 'blk:now':
        edit(chat, mid, '🧪 Проверяю доступность адреса из России и из-за границы… (до минуты)')
        ch_tick(force=True)
        return scr_block(uid)
    return scr_block(uid)


# ---------------- клиенты: поиск, неактивные, один ключ у нескольких людей ----------------
IDLE_DAYS = 30
# «Ключ у нескольких» — только по ОДНОВРЕМЕННОМУ использованию. Человек, который ездит дом → улица → работа,
# меняет сеть несколько раз в день и не возвращается туда-обратно каждую минуту — это не признак.
SHARE_PINGPONG = 10              # за час столько раз адрес WireGuard прыгнул обратно в сеть, где был минуты назад…
SHARE_HOURS = 2                  # …и так было в стольких разных часах за сутки
SHARE_BACK = 600                 # «туда-обратно» — вернулся в сеть, где был не больше 10 минут назад
SHARE_VL_TICKS = 60              # VLESS: столько замеров (по 10 с), когда трафик шёл сразу из двух сетей…
SHARE_VL_SPAN = 2700             # …и между первым и последним не меньше 45 минут (за 3 часа)
share_rt = {}                    # ключ клиента → {'net': сеть, 'seen': {сеть: ts}, 'pp': [(ts, сеть)], 'vl': [(ts, сети)]}


def peer_last_seen(p):
    """Когда клиент последний раз был на связи (по любому протоколу); 0 — ни разу."""
    ts = max([x[1] for x in (p.get('eps') or {}).values() if isinstance(x, list) and len(x) > 1] + [0])
    ts = max(ts, p.get('vl_seen') or 0)
    days = [d for d, v in (p.get('stats') or {}).items() if v and (v[0] or v[1])]
    if days:
        try:
            ts = max(ts, time.mktime(time.strptime(max(days), '%Y-%m-%d')) + 86399)
        except ValueError:
            pass
    return ts


def idle_peers(days=IDLE_DAYS):
    now = time.time()
    out = []
    for pub, p in wg_state()['peers'].items():
        if not p['enabled'] or p['kind'] == 'mikrotik' or now - p.get('created', 0) < days * 86400:
            continue
        seen = peer_last_seen(p)
        if now - seen >= days * 86400:
            out.append((pub, p, seen))
    out.sort(key=lambda x: x[2])
    return out


def scr_wg_idle(uid, days=IDLE_DAYS, note=''):
    lst = idle_peers(days)
    lines = [f'💤 <b>Неактивные клиенты: {len(lst)}</b>', '',
             f'Не подключались {days} дней и дольше (по всем протоколам). Выключенные, MikroTik и созданные недавно не '
             'учитываются.', '']
    now = time.time()
    for pub, p, seen in lst[:40]:
        ago = 'ни разу' if not seen else f'{int((now - seen) // 86400)} дн. назад'
        lines.append(f'• {h(p["name"])} · {p["ip"]} · был {ago}' if seen else f'• {h(p["name"])} · {p["ip"]} · ни разу')
    if len(lst) > 40:
        lines.append(f'…и ещё {len(lst) - 40}')
    if not lst:
        lines.append('Таких нет 👍')
    if note:
        lines += ['', note]
    kb = [[btn(('• ' if d == days else '') + f'{d} дней', f'wgidle:{d}') for d in (30, 60, 90)]]
    if lst and is_admin(uid):
        kb.append([btn(f'⏸ Выключить всех ({len(lst)})', f'wgidle:{days}:off')])
        if is_owner(uid):
            kb.append([btn(f'🗑 Удалить всех ({len(lst)})', f'wgidle:{days}:del')])
    kb.append([btn('⬅️ Клиенты', 'wg')])
    return '\n'.join(lines), kb


def handle_wg_idle(uid, data, chat, mid):
    a = data.split(':')
    days = int(a[1]) if len(a) > 1 and a[1].isdigit() else IDLE_DAYS
    act = a[2] if len(a) > 2 else ''
    lst = idle_peers(days)
    who = admin_name(uid)
    if act in ('off', 'del'):
        if act == 'del' and not is_owner(uid):
            return scr_wg_idle(uid, days)
        word = 'выключить' if act == 'off' else 'удалить'
        tail = ('Ключи сохранятся: включить клиента можно на его экране.' if act == 'off' else
                'Выданные конфиги перестанут работать навсегда, ключи будут удалены.')
        return (f'{"⏸" if act == "off" else "🗑"} <b>{word.capitalize()} {len(lst)} неактивных клиентов?</b>\n\n'
                f'Не подключались {days} дней и дольше. {tail}',
                [[btn(f'✅ Да, {word}', f'wgidle:{days}:{act}go'), btn('✖️ Отмена', f'wgidle:{days}')]])
    if act in ('offgo', 'delgo'):
        if act == 'delgo' and not is_owner(uid):
            return scr_wg_idle(uid, days)
        with lock:
            peers = wg_state()['peers']
            for pub, p, _ in lst:
                if act == 'offgo':
                    p['enabled'] = False
                    p['off_reason'] = 'idle'
                else:
                    peers.pop(pub, None)
            save_state()
        errs = peers_apply()
        n = len(lst)
        add_event(f'{who} {"выключил" if act == "offgo" else "удалил"} неактивных клиентов: {n}')
        admin_note(uid, f'{"выключил" if act == "offgo" else "удалил"} неактивных клиентов ({n})')
        return scr_wg_idle(uid, days, f'✅ {"Выключено" if act == "offgo" else "Удалено"}: {n}'
                           + (f'\n⚠️ {h("; ".join(errs))}' if errs else ''))
    return scr_wg_idle(uid, days)


def idle_weekly():
    """Раз в неделю — сводка, если неактивных набралось много."""
    c = state.setdefault('idle', {})
    if time.time() - c.get('ts', 0) < 7 * 86400:
        return
    lst = idle_peers()
    with lock:
        c['ts'] = time.time()
        save_state()
    if len(lst) >= 5:
        notify('billing', f'💤 <b>Неактивных клиентов: {len(lst)}</b>\n\nНе подключались {IDLE_DAYS} дней и дольше: '
                          + h(', '.join(p['name'] for _, p, _ in lst[:15])) + ('…' if len(lst) > 15 else '')
                          + '\n\nВыключить разом: 👥 Клиенты → 💤 Неактивные.')


def net_of(ip):
    ip = (ip or '').strip('[]')
    if ':' in ip and '.' not in ip:
        return ':'.join(ip.split(':')[:3])
    return ip.rsplit('.', 1)[0]


def share_note(pub, p, by, now=None):
    """WireGuard/AmneziaWG — из peers_tick. На одном ключе адрес клиента = откуда пришёл последний пакет: если
    ключом пользуются двое одновременно, адрес всё время прыгает между их сетями туда-обратно."""
    now = now or time.time()
    for k in ('wg', 'awg'):
        x = by.get(k)
        if not x or x.get('age') is None or x['age'] >= WG_STALE:
            continue
        ip = (x.get('endpoint') or '').rsplit(':', 1)[0]
        if not ip:
            continue
        r = share_rt.setdefault(pub, {'net': None, 'seen': {}, 'pp': [], 'vl': []})
        net = net_of(ip)
        if r['net'] and net != r['net'] and now - r['seen'].get(net, 0) < SHARE_BACK:
            r['pp'].append((now, net))                     # вернулся туда, где был только что
        if r['net'] and net != r['net']:
            r['seen'][r['net']] = now
        r['net'] = net
        r['seen'] = {n: t for n, t in r['seen'].items() if now - t < SHARE_BACK}
        r['pp'] = [f for f in r['pp'] if now - f[0] < 86400]
        break
    share_check(pub, p, now)


def share_vless(active_ips, now=None):
    """VLESS — из vless_tick: из скольких сетей у клиента сейчас идёт трафик (простаивающие соединения не в счёт:
    после смены Wi-Fi на мобильный старое соединение может висеть часами)."""
    now = now or time.time()
    peers = wg_state()['peers']
    for pub, ips in active_ips.items():
        nets = {net_of(ip) for ip in ips}
        r = share_rt.setdefault(pub, {'net': None, 'seen': {}, 'pp': [], 'vl': []})
        if len(nets) >= 2:
            r['vl'] = [t for t in r['vl'] if now - t[0] < 3 * 3600] + [(now, tuple(sorted(nets)))]
        if pub in peers:
            share_check(pub, peers[pub], now)


def share_check(pub, p, now):
    r = share_rt.get(pub) or {}
    why = ''
    pp = r.get('pp') or []
    hours = collections.Counter(int(t // 3600) for t, _ in pp)
    busy = [hr for hr, n in hours.items() if n >= SHARE_PINGPONG]
    vl = r.get('vl') or []
    if len(busy) >= SHARE_HOURS:
        nets = sorted({n + ('.x' if '.' in n else '') for _, n in pp})
        why = (f'адрес WireGuard всё время прыгает туда-обратно между сетями ({", ".join(nets[:4])}) — '
               f'{max(hours.values())} раз за час, в {len(busy)} разных часах за сутки: так бывает, когда '
               'одним ключом пользуются одновременно с разных устройств')
    elif len(vl) >= SHARE_VL_TICKS and vl[-1][0] - vl[0][0] >= SHARE_VL_SPAN:
        nets = sorted({n + ('.x' if '.' in n else '') for _, ns in vl for n in ns})
        why = (f'VLESS: трафик одновременно шёл из разных сетей ({", ".join(nets[:4])}) больше '
               f'{len(vl) * 10 // 60} мин за 3 часа')
    if not why:
        return
    old = p.get('shared') or {}
    with lock:
        p['shared'] = {'ts': now, 'why': why}
    if now - old.get('note', 0) > 7 * 86400:
        with lock:
            p['shared']['note'] = now
            save_state()
        add_event(f'Ключ «{p["name"]}», похоже, используют несколько человек')
        notify('billing', f'👥 <b>Ключом «{h(p["name"])}», похоже, пользуются одновременно</b>\n\n{h(why)}.\n\n'
                          'Если это один человек с двумя устройствами (телефон и ноутбук) — ничего не делайте. '
                          'Иначе выдайте каждому свой ключ или выключите клиента.')
    else:
        p['shared']['note'] = old.get('note', 0)


def shared_line(p):
    s = p.get('shared')
    if s and time.time() - s['ts'] < 3 * 86400:
        return f'⚠️ Похоже, ключом пользуются несколько человек: {h(s["why"])}'
    return ''


def peer_find(q_):
    q_ = q_.strip().lower()
    out = []
    for pub, p in wg_state()['peers'].items():
        hay = ' '.join([p['name'], p['ip'], p.get('mail') or '', tag(pub)]).lower()
        if q_ in hay or (p.get('awg') and q_ == awg_ip(p)):
            out.append((pub, p))
    out.sort(key=lambda x: x[1]['name'].lower())
    return out


def scr_wg_found(uid, query, res):
    lines = [f'🔎 <b>Найдено: {len(res)}</b> по «{h(query)}»', '']
    kb, row = [], []
    live = peers_live()
    for pub, p in res[:24]:
        icon, st = peer_status(p, live.get(pub))
        lines.append(f'{icon} {KIND_ICON[p["kind"]]} <b>{h(p["name"])}</b> · {p["ip"]} · {st}')
        row.append(btn(f'{icon} {p["name"]}'[:40], f'wgp:{tag(pub)}'))
        if len(row) == 2:
            kb.append(row)
            row = []
    if row:
        kb.append(row)
    if len(res) > 24:
        lines.append(f'…и ещё {len(res) - 24}: уточните запрос')
    if not res:
        lines.append('Никого. Ищу по имени, адресу в туннеле и почте.')
    kb.append([btn('🔎 Искать ещё', 'wgfind'), btn('⬅️ Клиенты', 'wg')])
    return '\n'.join(lines), kb


# ---------------- копии ведомых у главного и переезд шлюза ----------------
# Главный каждую ночь забирает у ведомых свежую копию по той же связи, через которую ими управляет, и хранит у
# себя (и в своих местах для копий). Если адрес ведомого заблокируют, копия уже здесь — вытаскивать её не нужно.
# «🚚 Переезд»: главный заходит на новый сервер по паролю root (или ключу), ставит туда шлюз из последней копии
# без вопросов, переводит связь на новый адрес и проверяет, что всё поднялось.
NODE_BK_KEEP = 3
NODE_BK_HOUR = 4
node_bk_wait = {}
mv_rt = {}                       # nid → {'step': текст, 'log': [...], 'done': bool}


def node_bk_dir(nid):
    return os.path.join(BK_DIR, 'nodes', re.sub(r'[^A-Za-z0-9_-]', '', nid))


def node_bk_list(nid):
    d = node_bk_dir(nid)
    try:
        names = [n for n in os.listdir(d) if n.endswith('.vpngw')]
    except FileNotFoundError:
        return []
    return sorted(((os.path.join(d, n), os.stat(os.path.join(d, n)).st_mtime) for n in names), key=lambda x: -x[1])


def node_bk_pull(nid, timeout=180):
    """Попросить ведомого сделать копию (паролем автокопий главного) и сохранить её здесь. → (путь, manifest)"""
    pw = bk_auto_pw()
    if not pw:
        raise RuntimeError('в главном боте не задан пароль автокопий (⚙️ Настройки → 💾 Резервные копии)')
    with links_lock:
        lk = links.get(nid)
    if not lk:
        raise RuntimeError('шлюз не на связи')
    rid = uuid.uuid4().hex[:10]
    ev = threading.Event()
    node_bk_wait[rid] = [ev, None]
    try:
        lk.send({'t': 'bkreq', 'id': rid, 'pw': pw})
        ev.wait(timeout)
        res = node_bk_wait[rid][1]
    finally:
        node_bk_wait.pop(rid, None)
    if not res:
        raise RuntimeError('шлюз не прислал копию (если у него версия старше 2.10 — обновите его)')
    if res.get('err'):
        raise RuntimeError('шлюз не смог сделать копию: ' + res['err'])
    data = base64.b64decode(res['b64'])
    d = node_bk_dir(nid)
    os.makedirs(d, mode=0o700, exist_ok=True)
    os.chmod(os.path.dirname(d), 0o700)
    name = os.path.basename(res.get('name') or f'node-{nid}-{int(time.time())}.vpngw')
    path = os.path.join(d, name)
    fd = os.open(path + '.tmp', os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, 'wb') as f:
        f.write(data)
    os.replace(path + '.tmp', path)
    for old, _ in node_bk_list(nid)[NODE_BK_KEEP:]:
        try:
            os.remove(old)
        except Exception:
            pass
    man = res.get('man') or {}
    man['size'] = len(data)
    with lock:
        n = gw_nodes().get(nid)
        if n is not None:
            n['bk'] = {'ts': time.time(), 'name': name, 'size': len(data), 'peers': man.get('peers'),
                       'domain': man.get('ep_domain', ''), 'ip': man.get('ep_ip', '')}
            save_state()
    return path, man


def link_bk_reply(msg):
    """Ведомый: главный просит копию."""
    try:
        path, man = bk_make(msg['pw'], why='для главного бота')
        data = open(path, 'rb').read()
        link_write({'t': 'bkdata', 'id': msg.get('id'), 'name': os.path.basename(path),
                    'b64': base64.b64encode(data).decode(), 'man': man})
    except Exception as e:
        try:
            link_write({'t': 'bkdata', 'id': msg.get('id'), 'err': str(e)[:300]})
        except Exception:
            pass


def node_bk_tick():
    """Главный, раз в сутки около 4 утра: копии всех ведомых на связи. В дни своих автокопий — ещё и в места
    для копий (Telegram, почта, SFTP, Яндекс.Диск)."""
    if LINK_MODE or not gw_nodes() or not bk_auto_pw():
        return
    now = time.time()
    if time.localtime(now).tm_hour < NODE_BK_HOUR:
        return
    b = bk_cfg()
    for nid, n in list(gw_nodes().items()):
        last = (n.get('bk') or {}).get('ts', 0)
        if now - last < 20 * 3600 or not gw_online(nid):
            continue
        try:
            path, man = node_bk_pull(nid)
        except Exception as e:
            log(f'копия шлюза {n.get("name")}:', e)
            with lock:
                n.setdefault('bk', {})['err'] = str(e)[:200]
                n['bk']['ts'] = now - 18 * 3600          # повторим через пару часов
                save_state()
            continue
        if b['auto'] and now - n.get('bk_ship', 0) >= int(b['every']) * 86400 - 3600:
            res = []
            for dest in b['dest']:
                try:
                    bk_send(dest, path, dict(man, gw_name=n.get('name')))
                    res.append(dest)
                except Exception as e:
                    log(f'копия шлюза {n.get("name")} → {dest}:', e)
            with lock:
                n['bk_ship'] = now
                save_state()


def bk_remind_tick():
    """Раз в неделю: напомнить, если копии лежат только на самом сервере."""
    if LINK_MODE:
        return
    b = bk_cfg()
    if time.time() - b.get('remind_ts', 0) < 7 * 86400:
        return
    with lock:
        b['remind_ts'] = time.time()
        save_state()
    why = ''
    if not bk_auto_pw() or not b['auto']:
        why = 'автокопии выключены'
    elif not b['dest']:
        why = 'автокопии лежат только на самом сервере'
    if why:
        notify('backup', f'💾 <b>Резервные копии: {why}</b>\n\nЕсли сервер заблокируют или он сломается, копию '
                         'придётся вытаскивать с него вручную — или её не будет вовсе. Включите автокопии с отправкой '
                         'наружу (Telegram, почта, Яндекс.Диск): ⚙️ Настройки → 💾 Резервные копии.'
                         + ('\n\nКопии подключённых шлюзов главный бот забирает к себе каждую ночь, '
                            'но только когда задан пароль автокопий.' if gw_nodes() else ''))


def node_bk_loop():
    time.sleep(120)
    while True:
        try:
            node_bk_tick()
            bk_remind_tick()
        except Exception:
            log('node_bk_loop:', traceback.format_exc())
        time.sleep(600)


def node_bk_line(nid):
    n = gw_nodes().get(nid) or {}
    b = n.get('bk') or {}
    lst = node_bk_list(nid)
    if lst:
        return (f'💾 Копия у главного: {time.strftime("%d.%m %H:%M", time.localtime(lst[0][1]))}'
                + (f' (последняя попытка: {h(b["err"][:80])})' if b.get('err') else ''))
    if not bk_auto_pw():
        return '💾 Копий у главного нет: задайте пароль автокопий (⚙️ Настройки → 💾 Резервные копии)'
    return '💾 Копий у главного пока нет' + (f': {h(b["err"][:100])}' if b.get('err') else ' — первая будет ночью')


# --- переезд ---
def mv_screen_start(uid, nid):
    n = gw_nodes()[nid]
    if not bk_auto_pw():
        return scr_gw_node(uid, nid, '⚠️ Для переезда нужен пароль автокопий главного бота: им шифруется копия. '
                                     'Задайте его: ⚙️ Настройки → 💾 Резервные копии.')
    lst = node_bk_list(nid)
    fresh = 'свежую копию шлюз сделает прямо сейчас' if gw_online(nid) else (
        f'шлюз не на связи — возьму копию от {time.strftime("%d.%m %H:%M", time.localtime(lst[0][1]))}'
        if lst else None)
    if not fresh:
        return scr_gw_node(uid, nid, '⚠️ Шлюз не на связи, а его копии у главного нет — переносить нечего. Возьмите '
                                     'копию с самого сервера (sudo vpngw backup now) и восстановите её установщиком.')
    awaiting[uid] = ('gw_mv_host', {'nid': nid})
    return (f'🚚 <b>Переезд шлюза «{h(n["name"])}» на новый сервер</b>\n\n'
            f'Что будет: {fresh}; я зайду на новый сервер, поставлю туда шлюз из копии без вопросов (клиенты, ключи, '
            'порты, бот — всё как было), подключу его к главному и проверю, что всё поднялось. Старый сервер не трогаю: '
            'его клиенты продолжат работать, пока не переедут.\n\n'
            'Новый сервер: чистая Ubuntu 22.04/24.04 (или Debian 12), доступ root.\n\n'
            '<b>Шаг 1 из 2.</b> Отправьте адрес нового сервера: <code>IP</code>, <code>root@IP</code> или '
            '<code>IP:порт</code>.\n\nОтмена: /cancel', [[btn('✖️ Отмена', f'gw:n:{nid}')]])


def mv_input(uid, chat, m, kind, ctx, text):
    nid = ctx['nid']
    if nid not in gw_nodes():
        awaiting.pop(uid, None)
        return
    if kind == 'gw_mv_host':
        mm = VS_HOST_RE.match(text.strip())
        if not mm or (mm.group(3) and not 0 < int(mm.group(3)) < 65536):
            send(chat, 'Нужен адрес вида <code>203.0.113.5</code> или <code>root@203.0.113.5:22</code>. Ещё раз или /cancel.')
            return
        ctx.update(host=mm.group(2), port=int(mm.group(3) or 22), user=mm.group(1) or 'root')
        awaiting[uid] = ('gw_mv_auth', ctx)
        send(chat, f'🚚 <b>Шаг 2 из 2.</b> Отправьте <b>пароль</b> пользователя <code>{h(ctx["user"])}</code> на '
                   f'<code>{h(ctx["host"])}</code> или <b>приватный SSH-ключ</b> (текстом или файлом).\n\n'
                   'Сообщение я сразу удалю. Пароль нужен один раз и нигде не сохраняется.\n\nОтмена: /cancel',
             [[btn('✖️ Отмена', f'gw:n:{nid}')]])
        return
    # пароль или ключ
    raw = m.get('text') or ''
    tg('deleteMessage', chat_id=chat, message_id=m['message_id'])
    if m.get('document'):
        blob = tg_download(m['document']['file_id'])
        raw = blob.decode('utf-8', 'ignore') if blob else ''
    if not raw.strip():
        send(chat, 'Пустое сообщение. Отправьте пароль или ключ, или /cancel.')
        return
    auth = {}
    if '-----BEGIN' in raw and 'PRIVATE KEY-----' in raw:
        if 'ENCRYPTED' in raw:
            send(chat, '🔐 Ключ с паролем (passphrase) не подойдёт. Отправьте пароль сервера или ключ без passphrase.')
            return
        ssh_ensure_key()
        path = os.path.join(SSH_DIR, f'mv-{uuid.uuid4().hex}')
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, 'w') as f:
            f.write(raw.strip() + '\n')
        auth['key'] = path
    else:
        auth['pw'] = raw.rstrip('\r\n')
    awaiting.pop(uid, None)
    ctx['auth'] = auth
    mv_rt[nid] = {'ctx': ctx, 'step': 'жду подтверждения', 'log': [], 'done': False, 'uid': uid}
    n = gw_nodes()[nid]
    send(chat, f'🚚 <b>Перенести «{h(n["name"])}» на {h(ctx["host"])}?</b>\n\nСтарый адрес: {h(n["host"])}. '
               'Займёт 5–15 минут. Клиентам пока ничего делать не нужно.',
         [[btn('✅ Перенести', f'gw:mvgo:{nid}'), btn('✖️ Отмена', f'gw:mvno:{nid}')]])


def mv_forget(nid):
    r = mv_rt.get(nid) or {}
    key = ((r.get('ctx') or {}).get('auth') or {}).get('key')
    if key:
        try:
            os.remove(key)
        except Exception:
            pass
    if r.get('ctx'):
        r['ctx']['auth'] = None


def mv_job(uid, chat, mid, nid):
    """Переезд ведомого шлюза. Ход — в одном сообщении."""
    r = mv_rt[nid]
    ctx = r['ctx']
    n = gw_nodes()[nid]
    old_host = n['host']
    vs = {'host': ctx['host'], 'port': ctx['port'], 'user': ctx['user']}
    known = os.path.join(SSH_DIR, f'known_mv_{nid}')
    try:
        os.remove(known)
    except Exception:
        pass

    def step(t, done=False):
        r['step'] = t
        r['log'].append(('✅ ' if done else '⏳ ') + t)
        body = '\n'.join(x for x in r['log'][-14:])
        edit(chat, mid, f'🚚 <b>Переезд «{h(n["name"])}» → {h(ctx["host"])}</b>\n\n{h(body)}')

    def sh(cmd, timeout=120, inp=None, on_line=None):
        sudo = '' if ctx['user'] == 'root' else 'sudo -n '
        return ssh_exec(vs, sudo + 'bash -c ' + shlex.quote(cmd), auth=ctx['auth'], inp=inp, timeout=timeout,
                        on_line=on_line, known=known, strict='accept-new')
    res_lines = []
    try:
        # 1. копия
        if gw_online(nid):
            step('Шлюз делает свежую копию…')
            path, man = node_bk_pull(nid)
        else:
            lst = node_bk_list(nid)
            if not lst:
                raise RuntimeError('нет копии шлюза')
            path = lst[0][0]
            man = {}
            step(f'Беру копию от {time.strftime("%d.%m %H:%M", time.localtime(lst[0][1]))} (шлюз не на связи)')
        step('Копия есть', True)
        # 2. новый сервер
        step('Захожу на новый сервер…')
        rc, out, err = sh('id -u; . /etc/os-release; echo "$ID $VERSION_ID"; uname -m', 40)
        if rc != 0:
            raise RuntimeError('не удалось войти: ' + ssh_err(err))
        lines_ = out.split()
        if lines_[:1] != ['0']:
            raise RuntimeError('нужен root (или пользователь с sudo без пароля)')
        step(f'Сервер: {" ".join(lines_[1:3])}, {lines_[-1] if lines_ else "?"}', True)
        rc, out, _ = sh('test -f /etc/vpngw/installed && echo yes || true; '
                        'wg show wg0 2>/dev/null | grep -c "^peer" || true', 30)
        if out.startswith('yes'):
            peers_there = (out.split() + ['0'])[1]
            if peers_there.isdigit() and int(peers_there) > 0:
                raise RuntimeError(f'на новом сервере уже работает шлюз с {peers_there} клиентами — переезд его бы '
                                   'затёр. Возьмите чистый сервер или удалите шлюз с этого.')
        # 3. установщик и копия
        step('Загружаю установщик и копию…')
        inst = open(INSTALLER, 'rb').read() if os.path.exists(INSTALLER) else None
        if inst is None:
            raise RuntimeError('на главном нет установщика (обновите главный шлюз)')
        rc, _, err = sh('base64 -d > /root/vpngw-install.sh && chmod 700 /root/vpngw-install.sh',
                        120, inp=base64.b64encode(inst).decode())
        if rc != 0:
            raise RuntimeError('не удалось загрузить установщик: ' + err[-200:])
        rc, _, err = sh('base64 -d > /root/vpngw-migrate.vpngw && chmod 600 /root/vpngw-migrate.vpngw',
                        120, inp=base64.b64encode(open(path, 'rb').read()).decode())
        if rc != 0:
            raise RuntimeError('не удалось загрузить копию: ' + err[-200:])
        step('Установщик и копия на сервере', True)
        # 4. установка без вопросов
        step('Ставлю шлюз из копии (5–15 минут)…')
        tz = ''                                       # часовой пояс как у главного (если известен по имени)
        try:
            tz = os.path.realpath('/etc/localtime').split('zoneinfo/', 1)[1]
        except Exception:
            pass
        last = {'t': 0}

        def on_line(line):
            line = plain(line).strip()
            if line.startswith('== ') and time.time() - last['t'] > 3:
                last['t'] = time.time()
                r['step'] = line[3:][:80]
                edit(chat, mid, f'🚚 <b>Переезд «{h(n["name"])}» → {h(ctx["host"])}</b>\n\n'
                                + h('\n'.join(r['log'][-13:])) + f'\n⏳ {h(line[3:][:80])}')
        rc, out, err = sh('read -r AUTO_PW; export AUTO_PW; VPNGW_AUTO=1 AUTO_TZ=' + shlex.quote(tz) +
                          ' bash /root/vpngw-install.sh --restore-auto /root/vpngw-migrate.vpngw 2>&1; rc=$?; '
                          'rm -f /root/vpngw-migrate.vpngw; exit $rc', 1800, inp=bk_auto_pw() + '\n', on_line=on_line)
        if rc != 0:
            tail = [x for x in out.strip().split('\n') if x.strip()][-4:]
            raise RuntimeError('установка не удалась: ' + ' / '.join(tail)[-400:]
                               + '. Журнал на новом сервере: /var/log/vpngw-install.log')
        step('Шлюз установлен', True)
        # 5. связь с главным на новом адресе
        step('Переключаю связь на новый адрес…')
        with lock:
            n.update(host=ctx['host'], port=ctx['port'], err='', moved_from=old_host, moved_ts=time.time())
            save_state()
        with links_lock:
            lk = links.get(nid)
        if lk:
            lk.close()
        try:
            os.remove(f'{LINK_DIR}/known_{nid}')
        except Exception:
            pass
        gw_ensure_connectors()
        for _ in range(36):
            if gw_online(nid):
                break
            time.sleep(5)
        if gw_online(nid):
            step('Новый сервер на связи с главным', True)
        else:
            res_lines.append('⚠️ Новый сервер пока не на связи с главным — откройте шлюз в «Управление шлюзами», там '
                             'будет причина (чаще всего SSH закрыт фаерволом хостера).')
        # 6. проверки
        step('Проверяю…')
        rc, out, _ = sh('systemctl is-active mihomo wg-quick@wg0 vpnbot | tr "\\n" " "; echo; '
                        'wg show wg0 listen-port; '
                        'for p in 465 587; do timeout 5 bash -c "</dev/tcp/smtp.yandex.ru/$p" 2>/dev/null && echo "smtp$p ok" || echo "smtp$p closed"; done; '
                        'curl -s -m 10 -x http://127.0.0.1:7890 -o /dev/null -w "vpn %{http_code}\\n" https://www.gstatic.com/generate_204; '
                        'ufw status 2>/dev/null | head -1', 90)
        o = out.split('\n')
        svc_ok = o[0].split().count('active') == 3 if o else False
        res_lines.append(('✅' if svc_ok else '🔴') + ' Службы: ' + (o[0].strip() if o else '?'))
        port = o[1].strip() if len(o) > 1 else '?'
        res_lines.append(f'• WireGuard слушает порт {port}/udp — если у хостера есть свой фаервол, откройте его там')
        if 'vpn 204' in out:
            res_lines.append('✅ VPN выходит в интернет')
        else:
            res_lines.append('🔴 VPN пока не выходит в интернет — проверьте серверы в боте шлюза')
        if 'smtp465 closed' in out and 'smtp587 closed' in out:
            res_lines.append('• Хостер закрыл почтовые порты — письма пойдут через VPN (это нормально)')
        step('Проверки сделаны', True)
    except Exception as e:
        log('переезд:', traceback.format_exc())
        mv_forget(nid)
        r['done'] = True
        edit(chat, mid, f'🚚 <b>Переезд «{h(n["name"])}» не удался</b>\n\n' + h('\n'.join(r['log'][-12:]))
             + f'\n\n🔴 {h(str(e))[:600]}\n\nСтарый сервер не трогал — всё работает как раньше.',
             [[btn('⬅️ Шлюз', f'gw:n:{nid}')]])
        add_event(f'Переезд шлюза {n["name"]} не удался: {e}')
        return
    mv_forget(nid)
    r['done'] = True
    dom = (n.get('bk') or {}).get('domain') or ''
    ipcl = (n.get('bk') or {}).get('ip') or ''
    lines = [f'🚚 <b>Шлюз «{h(n["name"])}» переехал на {h(ctx["host"])}</b>', ''] + res_lines + ['', '<b>Что осталось сделать:</b>']
    if dom:
        lines.append(f'1. Поменяйте A-запись <code>{h(dom)}</code> на <code>{h(ctx["host"])}</code> (TTL лучше 300).')
    else:
        lines.append('1. У клиентов в конфигах IP, а не домен: разошлите им новые конфиги (бот шлюза → 👥 Клиенты → '
                     '🌐 Адрес для подключения → поменяйте адрес → 📧 Разослать конфиги).')
    lines.append('2. Клиентам — выключить и включить VPN, чтобы подключиться к новому адресу.')
    lines.append('3. В боте шлюза: 🌐 Адрес для подключения покажет, у кого в конфиге старый IP, — им новые конфиги.')
    lines.append(f'4. Старый сервер ({h(old_host)}) выключите через день-два, когда все переедут. Его бот уже не на '
                 'связи с главным.')
    if ipcl and not dom:
        lines.append(f'\nВ копии адрес для клиентов — IP {h(ipcl)}.')
    edit(chat, mid, '\n'.join(lines), [[btn('⬅️ Шлюз', f'gw:n:{nid}')]])
    add_event(f'{admin_name(uid)}: шлюз {n["name"]} переехал {old_host} → {ctx["host"]}')


# --- Веб-панель (с 2.11) ---------------------------------------------------------------------------------
# Запасное управление шлюзом из браузера, когда Telegram недоступен. Безопасность — главное:
#  · слушает только внутренние адреса шлюза (VPN, локальная сеть, 127.0.0.1) и пускает только частные адреса —
#    из интернета панели не видно; проверяется и заголовок Host (защита от DNS rebinding);
#  · HTTPS (свой сертификат, его отпечаток показывает бот — браузер предупредит, это нормально);
#  · пароль не короче 10 символов, хранится только как scrypt-хеш; по желанию второй фактор (TOTP-код);
#  · 5 неверных попыток с адреса — блокировка на 15 минут, 20 за час со всех адресов — вход закрыт на час;
#    о каждом входе и неудачной попытке бот пишет в Telegram;
#  · сеанс: случайный токен в cookie (Secure, HttpOnly, SameSite=Strict), привязан к адресу, 30 минут без
#    действий / 12 часов максимум; все действия — POST с CSRF-токеном и проверкой Origin;
#  · строгий CSP без скриптов, запрет встраивания во фреймы, ничего не кешируется.
PANEL_PORT_DEFAULT = 8444
PANEL_CERT = '/etc/vpngw/panel.crt'
PANEL_KEY = '/etc/vpngw/panel.key'
PANEL_MIN_PW = 10
PANEL_IDLE = 1800
PANEL_MAX_AGE = 12 * 3600
PANEL_IP_FAILS = 5
PANEL_IP_BLOCK = 900
PANEL_ALL_FAILS = 20
PANEL_ALL_BLOCK = 3600
PANEL_BODY_MAX = 64 * 1024
PANEL_COOKIE = 'vpngw_s'
PANEL_WEAK = {'1234567890', '0123456789', 'qwertyuiop', 'password12', 'password123', 'administrator',
              'qwerty1234', '1q2w3e4r5t', 'йцукенгшщз', 'abcdefghij', 'passw0rd123', 'admin12345'}
panel_rt = {'srv': {}, 'sess': {}, 'fails': {}, 'all': [], 'all_lock': 0, 'totp_last': 0, 'told': {}}


def panel_cfg():
    return state.setdefault('panel', {'on': False, 'port': PANEL_PORT_DEFAULT})


def pw_hash(pw, salt=None):
    salt = salt or secrets.token_bytes(16)
    d = hashlib.scrypt(pw.encode('utf-8'), salt=salt, n=2 ** 14, r=8, p=1, dklen=32)
    return f'scrypt$16384$8$1${salt.hex()}${d.hex()}'


def pw_check(pw, stored):
    try:
        alg, n, r, p, salt, d = (stored or '').split('$')
        if alg != 'scrypt':
            return False
        got = hashlib.scrypt(pw.encode('utf-8'), salt=bytes.fromhex(salt), n=int(n), r=int(r), p=int(p),
                             dklen=len(d) // 2)
        return hmac.compare_digest(got.hex(), d)
    except (ValueError, TypeError):
        return False


def pw_problem(pw):
    """Почему пароль не годится ('' — годится)."""
    if len(pw) < PANEL_MIN_PW:
        return f'пароль короче {PANEL_MIN_PW} символов'
    if len(pw) > 200:
        return 'пароль длиннее 200 символов'
    if len(set(pw)) < 4:
        return 'в пароле почти одни одинаковые символы'
    if pw.lower() in PANEL_WEAK or pw.isdigit() and len(set(pw)) < 6:
        return 'пароль из списка самых простых'
    return ''


def totp_secret():
    return base64.b32encode(secrets.token_bytes(20)).decode().rstrip('=')


def totp_at(secret, counter):
    key = base64.b32decode(secret + '=' * (-len(secret) % 8), casefold=True)
    dig = hmac.new(key, counter.to_bytes(8, 'big'), hashlib.sha1).digest()
    o = dig[-1] & 0x0F
    return f'{(int.from_bytes(dig[o:o + 4], "big") & 0x7FFFFFFF) % 1000000:06d}'


def totp_check(secret, code, now=None, use=True):
    """Код из приложения-аутентификатора (RFC 6238, 30 с, ±1 шаг). Один код дважды не принимается."""
    code = re.sub(r'\s+', '', code or '')
    if not secret or not re.fullmatch(r'\d{6}', code):
        return False
    t = int((now or time.time()) // 30)
    for c in (t - 1, t, t + 1):
        if hmac.compare_digest(totp_at(secret, c), code) and c > panel_rt['totp_last']:
            if use:
                panel_rt['totp_last'] = c
            return True
    return False


def panel_ip_ok(ip):
    """Пускаем только частные адреса: локальная сеть, клиенты VPN, сам шлюз."""
    try:
        a = ipaddress.ip_address(ip)
        if a.version == 6 and a.ipv4_mapped:
            a = a.ipv4_mapped
        # «не глобальный» = частные сети, CGNAT 100.64/10, loopback; любой адрес из интернета — отказ
        return not a.is_global and not a.is_multicast and not a.is_unspecified
    except ValueError:
        return False


def panel_binds():
    """Внутренние адреса шлюза, на которых слушает панель (публичные — никогда)."""
    out = ['127.0.0.1']
    for ln in run(['ip', '-4', '-o', 'addr', 'show'], 5).stdout.splitlines():
        m = re.search(r'\sinet\s+(\d+\.\d+\.\d+\.\d+)/', ln)
        if m and m.group(1) not in out and panel_ip_ok(m.group(1)) and not m.group(1).startswith('127.'):
            if re.search(r'\s(docker\d*|br-\w+|veth\w*|mihomo|Meta|utun)\s', ln):
                continue                      # служебные интерфейсы (TUN mihomo, docker) — не для людей
            out.append(m.group(1))
    return out


def panel_cert():
    if not (os.path.exists(PANEL_CERT) and os.path.exists(PANEL_KEY)):
        os.makedirs(os.path.dirname(PANEL_CERT), exist_ok=True)
        r = run(['openssl', 'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1', '-nodes',
                 '-days', '3650', '-subj', '/CN=vpngw-panel', '-keyout', PANEL_KEY, '-out', PANEL_CERT], 60)
        if r.returncode != 0:
            raise RuntimeError('не удалось создать сертификат: ' + (r.stderr or '')[-200:])
        os.chmod(PANEL_KEY, 0o600)
    return PANEL_CERT, PANEL_KEY


def panel_fp():
    try:
        mt = os.path.getmtime(PANEL_CERT)
        if panel_rt.get('fp', (0, ''))[0] != mt:
            r = run(['openssl', 'x509', '-noout', '-fingerprint', '-sha256', '-in', PANEL_CERT], 10)
            panel_rt['fp'] = (mt, r.stdout.strip().split('=', 1)[1] if '=' in r.stdout else '')
        return panel_rt['fp'][1]
    except Exception:
        return ''


def panel_urls():
    port = panel_cfg().get('port', PANEL_PORT_DEFAULT)
    return [f'https://{a}:{port}' for a in sorted(panel_rt['srv']) if a != '127.0.0.1']


def panel_ready():
    c = panel_cfg()
    return bool(c.get('on') and c.get('pw'))


# сеансы: в памяти, по SHA-256 токена (сам токен нигде не хранится)
def panel_sess_new(ip, ua):
    tok = secrets.token_urlsafe(32)
    panel_rt['sess'][hashlib.sha256(tok.encode()).hexdigest()] = {
        'ip': ip, 'ua': (ua or '')[:200], 'ts': time.time(), 'last': time.time(), 'csrf': secrets.token_urlsafe(24)}
    return tok


def panel_sess(tok, ip, touch=True):
    if not tok:
        return None
    key = hashlib.sha256(tok.encode()).hexdigest()
    s = panel_rt['sess'].get(key)
    now = time.time()
    if not s:
        return None
    if s['ip'] != ip or now - s['last'] > PANEL_IDLE or now - s['ts'] > PANEL_MAX_AGE or not panel_ready():
        panel_rt['sess'].pop(key, None)
        return None
    if touch:
        s['last'] = now
    return s


def panel_logout_all():
    n = len(panel_rt['sess'])
    panel_rt['sess'].clear()
    return n


def panel_blocked(ip, now=None):
    """'' — можно пробовать, иначе причина отказа."""
    now = now or time.time()
    if now < panel_rt['all_lock']:
        return f'вход временно закрыт: слишком много неверных попыток (ещё {fmt_dur(panel_rt["all_lock"] - now)})'
    f = panel_rt['fails'].get(ip)
    if f and f.get('until', 0) > now:
        return f'слишком много неверных попыток с вашего адреса — подождите {fmt_dur(f["until"] - now)}'
    return ''


def panel_fail(ip, ua, now=None):
    now = now or time.time()
    f = panel_rt['fails'].setdefault(ip, {'n': 0, 'first': now})
    if now - f['first'] > PANEL_IP_BLOCK:
        f.update(n=0, first=now)
    f['n'] += 1
    panel_rt['all'] = [t for t in panel_rt['all'] if now - t < 3600] + [now]
    msg = None
    if f['n'] >= PANEL_IP_FAILS:
        f['until'] = now + PANEL_IP_BLOCK
        msg = f'🚫 <b>Веб-панель: адрес {h(ip)} заблокирован на 15 минут</b> — {f["n"]} неверных попыток входа.'
    elif f['n'] == 1:
        msg = f'⚠️ <b>Веб-панель: неверный пароль</b> с адреса {h(ip)} ({h((ua or "?")[:60])}).'
    if len(panel_rt['all']) >= PANEL_ALL_FAILS and now >= panel_rt['all_lock']:
        panel_rt['all_lock'] = now + PANEL_ALL_BLOCK
        msg = (f'🚨 <b>Веб-панель: вход закрыт на час</b> — {len(panel_rt["all"])} неверных попыток за час '
               'с разных адресов. Похоже на подбор пароля. Если это не вы — смените пароль панели.')
    if msg:
        add_event(plain(msg))
        notify('actions', msg)


def panel_login(ip, ua, pw, code=''):
    """→ (токен, '') или (None, текст ошибки для страницы)."""
    why = panel_blocked(ip)
    if why:
        return None, why
    c = panel_cfg()
    ok = pw_check(pw or '', c.get('pw'))
    if ok and c.get('totp'):
        ok = totp_check(c['totp'], code)
    if not ok:
        panel_fail(ip, ua)
        return None, 'Неверный пароль или код.'
    panel_rt['fails'].pop(ip, None)
    tok = panel_sess_new(ip, ua)
    add_event(f'Вход в веб-панель с {ip}')
    notify('actions', f'🔐 <b>Вход в веб-панель</b> с адреса {h(ip)} ({h((ua or "?")[:60])}). '
                      'Если это не вы — ⚙️ Настройки → 🌐 Веб-панель → «Завершить все сеансы» и смените пароль.')
    return tok, ''


def panel_hosts():
    port = panel_cfg().get('port', PANEL_PORT_DEFAULT)
    return {f'{a}:{port}' for a in panel_rt['srv']} | {f'localhost:{port}'}


PANEL_CSS = """body{font:15px/1.45 system-ui,sans-serif;margin:0;background:#f6f7f9;color:#1d2330}
header{background:#1d2330;color:#fff;padding:10px 18px;display:flex;gap:14px;align-items:center;flex-wrap:wrap}
header a{color:#cfe0ff;text-decoration:none}header b{margin-right:auto}main{max-width:980px;margin:18px auto;padding:0 14px}
.card{background:#fff;border-radius:10px;padding:14px 18px;margin-bottom:14px;box-shadow:0 1px 2px #0001}
table{border-collapse:collapse;width:100%}td,th{padding:6px 8px;border-bottom:1px solid #eee;text-align:left;vertical-align:top}
button{font:inherit;padding:5px 12px;border-radius:7px;border:1px solid #b9c2d0;background:#fff;cursor:pointer}
button.p{background:#2457d6;color:#fff;border-color:#2457d6}button.d{color:#b3261e;border-color:#e5b2ad}
input,textarea{font:inherit;padding:6px 8px;border:1px solid #b9c2d0;border-radius:7px;width:100%;box-sizing:border-box}
form.i{display:inline}.ok{color:#1b7f3b}.bad{color:#b3261e}.muted{color:#6b7385}pre{white-space:pre-wrap;font-size:12px;background:#111;color:#ddd;padding:10px;border-radius:8px;max-height:520px;overflow:auto}
.login{max-width:360px;margin:12vh auto}.msg{padding:8px 12px;border-radius:8px;background:#fff4d6;margin-bottom:12px}
"""


def panel_page(title, body, sess=None, msg=''):
    nav = ''
    if sess:
        nav = ''.join(f'<a href="{u}">{t}</a>' for u, t in (('/', 'Состояние'), ('/servers', 'Серверы'),
                                                             ('/clients', 'Клиенты'), ('/subs', 'Подписки'),
                                                             ('/logs', 'Журнал'), ('/svc', 'Обслуживание')))
        nav += (f'<form class="i" method="post" action="/logout"><input type="hidden" name="csrf" '
                f'value="{h(sess["csrf"])}"><button>Выйти</button></form>')
    m = f'<div class="msg">{h(msg)}</div>' if msg else ''
    return (f'<!doctype html><html lang="ru"><head><meta charset="utf-8"><meta name="viewport" '
            f'content="width=device-width,initial-scale=1"><title>{h(title)} · {h(GW_NAME)}</title>'
            f'<link rel="stylesheet" href="/s.css"></head><body><header><b>🛡 {h(GW_NAME)}</b>{nav}</header>'
            f'<main>{m}{body}</main></body></html>')


def panel_form(sess, action, fields, label, cls='', confirm=''):
    hid = ''.join(f'<input type="hidden" name="{h(k)}" value="{h(str(v))}">' for k, v in fields.items())
    return (f'<form class="i" method="post" action="{h(action)}"><input type="hidden" name="csrf" '
            f'value="{h(sess["csrf"])}">{hid}<button class="{cls}">{h(label)}</button></form>')


def panel_dash(sess):
    rows = []
    for u in ('mihomo', 'wg-quick@wg0', 'vpnbot') + ((AWG_UNIT,) if awg_on() else ()):
        st = run(['systemctl', 'is-active', u], 5).stdout.strip() or '?'
        rows.append(f'<tr><td>{h(u)}</td><td class="{"ok" if st == "active" else "bad"}">{h(st)}</td></tr>')
    try:
        v = vpn()
        cur = api(f'/proxies/{SELECT_GROUP}')['now']
        if cur == AUTO_GROUP:
            cur = 'автовыбор → ' + api(f'/proxies/{AUTO_GROUP}')['now']
        srv = f'{h(cur)} · режим «{h(MODES.get(v["mode"], v["mode"]))}»'
    except Exception:
        srv = '<span class="bad">mihomo не отвечает</span>'
    lv = peers_live()
    on = sum(1 for x in lv.values() if x and x.get('age') is not None and x['age'] < 180)
    pl = ''
    try:
        pl = proto_line()
    except Exception:
        pass
    return panel_page('Состояние', f'''<div class="card"><h3>Состояние</h3><table>{''.join(rows)}</table>
<p>Сервер VPN: {srv}</p><p>Клиентов на связи: {on} из {len(wg_state()["peers"])}</p>
<p class="muted">{h(pl)}</p><p class="muted">Версия {h(BOT_VERSION)} · {h(platform.node())}</p>
{panel_form(sess, "/svc", {"act": "check"}, "Проверить VPN", "p")}</div>''', sess)


def panel_servers(sess):
    try:
        lst = servers()
        cur = api(f'/proxies/{SELECT_GROUP}')['now']
    except Exception:
        return panel_page('Серверы', '<div class="card bad">mihomo не отвечает</div>', sess)
    rows = ''.join(
        f'<tr><td>{"✅ " if p["name"] == cur else ""}{h(p["name"])}</td><td>{h(proxy_proto(p))}</td>'
        f'<td>{h(fmt_delay(p))}</td><td>{panel_form(sess, "/servers", {"act": "sel", "name": p["name"]}, "Выбрать")}</td></tr>'
        for p in lst)
    return panel_page('Серверы', f'''<div class="card"><h3>Серверы</h3><p>Сейчас: {h(cur)}
{panel_form(sess, "/servers", {"act": "auto"}, "Вернуть автовыбор", "p")}</p>
<table><tr><th>Сервер</th><th>Протокол</th><th>Задержка</th><th></th></tr>{rows}</table></div>''', sess)


def panel_clients(sess):
    lv = peers_live()
    rows = []
    for pub, p in sorted(wg_state()['peers'].items(), key=lambda kv: kv[1]['name'].lower()):
        ic, st = peer_status(p, lv.get(pub))
        tag_ = tag(pub)
        conf = (f'<a href="/clients/conf?t={tag_}">конфиг</a>' if p['enabled'] and not p.get('wg_off') else '')
        rows.append(f'<tr><td>{ic} {h(p["name"])}</td><td>{h(p["ip"])}</td><td class="muted">{h(st)}</td>'
                    f'<td>{conf}</td><td>{panel_form(sess, "/clients", {"act": "tog", "t": tag_}, "Выключить" if p["enabled"] else "Включить", "d" if p["enabled"] else "")}</td></tr>')
    return panel_page('Клиенты', f'<div class="card"><h3>Клиенты</h3><table>{"".join(rows)}</table></div>', sess)


def panel_subs(sess):
    rows = ''.join(f'<tr><td>{h(sb["name"])}</td><td class="muted">{h(sb.get("type", ""))}</td>'
                   f'<td>{panel_form(sess, "/subs", {"act": "upd", "id": sb["id"]}, "Обновить")}</td></tr>'
                   for sb in subs())
    return panel_page('Подписки', f'''<div class="card"><h3>Подписки</h3><table>{rows}</table></div>
<div class="card"><h3>Добавить подписку</h3><form method="post" action="/subs">
<input type="hidden" name="csrf" value="{h(sess["csrf"])}"><input type="hidden" name="act" value="add">
<p>Название<br><input name="name" maxlength="40" required></p>
<p>Ссылка https://… или ссылки vless:// anytls:// trojan:// hysteria2://<br><textarea name="text" rows="4" required></textarea></p>
<button class="p">Добавить</button></form></div>''', sess)


def panel_logs(sess, unit):
    unit = unit if unit in ('vpnbot', 'mihomo') else 'vpnbot'
    txt = run(['journalctl', '-u', unit, '-n', '150', '--no-pager', '-o', 'short-iso'], 15).stdout[-60000:]
    links = ' · '.join(f'<a href="/logs?u={u}">{u}</a>' for u in ('vpnbot', 'mihomo'))
    return panel_page('Журнал', f'<div class="card"><h3>Журнал {h(unit)}</h3><p>{links}</p><pre>{h(txt)}</pre></div>', sess)


def panel_svc(sess):
    return panel_page('Обслуживание', f'''<div class="card"><h3>Обслуживание</h3>
<p>{panel_form(sess, "/svc", {"act": "check"}, "Проверить VPN", "p")}</p>
<p>{panel_form(sess, "/svc", {"act": "mihomo"}, "Перезапустить mihomo (VPN прервётся на 5–10 с)")}</p>
<p>{panel_form(sess, "/svc", {"act": "wg"}, "Перезапустить WireGuard (клиенты переподключатся)")}</p>
<p>{panel_form(sess, "/svc", {"act": "bot"}, "Перезапустить бота (и панель)")}</p>
<p>{panel_form(sess, "/svc", {"act": "rollback"}, "Откатить последнее обновление", "d")}</p>
<p class="muted">Все действия записываются в журнал бота и приходят в Telegram.</p></div>''', sess)


def panel_vpn_check():
    try:
        t0 = time.time()
        with proxy_opener.open(urllib.request.Request(TEST_URL, headers={'User-Agent': CHROME_UA}), timeout=10) as r:
            r.read()
        return f'VPN работает: ответ через {int((time.time() - t0) * 1000)} мс.'
    except Exception as e:
        return f'VPN не отвечает: {str(e)[:120]}'


def panel_action(sess, ip, path, f):
    """Действие из формы → текст для страницы. Всё пишется в журнал и в Telegram."""
    act = f.get('act', '')
    who = f'веб-панель ({ip})'
    if path == '/servers':
        v = vpn()
        if act == 'auto':
            back_to_auto(v, f'{who}: автовыбор сервера')
            return 'Включён автовыбор.'
        if act == 'sel':
            name = f.get('name', '')
            if name not in {p['name'] for p in servers()}:
                return 'Нет такого сервера.'
            api(f'/proxies/{SELECT_GROUP}', 'PUT', {'name': name})
            with lock:
                v['manual'] = True
                v['manual_since'] = time.time()
                save_state()
            last_manual[0] = time.time()
            add_event(f'{who}: выбран сервер {name}')
            return f'Выбран сервер {name}.'
    if path == '/clients' and act == 'tog':
        pub = peer_by_tag(f.get('t', ''))
        if not pub:
            return 'Клиент не найден.'
        p = wg_state()['peers'][pub]
        if not p['enabled'] and ((p.get('expires') and p['expires'] < time.time())
                                 or (p.get('limit') and sum(peer_usage(p)['month']) >= p['limit'])):
            return 'Срок или лимит клиента исчерпан — продлите их в боте.'
        with lock:
            p['enabled'] = not p['enabled']
            p['off_reason'] = None
            save_state()
        errs = peers_apply()
        add_event(f'{who}: клиент «{p["name"]}» ' + ('включён' if p['enabled'] else 'выключен'))
        return (f'Клиент «{p["name"]}» ' + ('включён.' if p['enabled'] else 'выключен.')
                + (' Применить не удалось: ' + '; '.join(errs) if errs else ''))
    if path == '/subs':
        if act == 'add':
            name = re.sub(r'\s+', ' ', f.get('name', '')).strip()[:40]
            if not name or any(s['name'].lower() == name.lower() for s in subs()):
                return 'Нужно новое название подписки.'
            pid, n = save_sub(None, name, f.get('text', ''), None)
            add_event(f'{who}: добавлена подписка «{name}» ({n} серверов)')
            return f'Подписка «{name}» добавлена: {n} серверов.'
        if act == 'upd':
            sb = sub_by_id(f.get('id', ''))
            if not sb:
                return 'Подписка не найдена.'
            if sb.get('type') == 'http':
                api(f'/providers/proxies/{sb["id"]}', 'PUT', timeout=60)
            return f'Подписка «{sb["name"]}» обновлена.'
    if path == '/svc':
        if act == 'check':
            return panel_vpn_check()
        if act in ('mihomo', 'wg'):
            unit = 'mihomo' if act == 'mihomo' else 'wg-quick@wg0'
            r = run(['systemctl', 'restart', unit], 60)
            add_event(f'{who}: перезапуск {unit}')
            return f'{unit} перезапущен.' if r.returncode == 0 else f'Ошибка: {(r.stderr or "")[-200:]}'
        if act == 'bot':
            add_event(f'{who}: перезапуск бота')
            threading.Timer(1.0, lambda: run(['systemctl', 'restart', 'vpnbot'], 60)).start()
            return 'Бот перезапускается — обновите страницу через 15 секунд и войдите снова.'
        if act == 'rollback':
            if not os.path.exists(INSTALLER):
                return 'Нет установщика — откатиться нечем.'
            add_event(f'{who}: откат обновления')
            run(['systemd-run', f'--unit=vpngw-rollback-{int(time.time())}', '--collect', '/bin/bash', INSTALLER,
                 '--rollback', f'откат из веб-панели ({ip})'], 30)
            return 'Откат запущен. Бот перезапустится на прежней версии.'
    return 'Неизвестное действие.'


class PanelHandler(http.server.BaseHTTPRequestHandler):
    server_version = 'vpngw'
    sys_version = ''
    timeout = 20
    protocol_version = 'HTTP/1.1'

    def log_message(self, *a):
        pass

    def _ip(self):
        return self.client_address[0]

    def _send(self, code, body=b'', ctype='text/html; charset=utf-8', extra=None):
        if isinstance(body, str):
            body = body.encode('utf-8')
        self.send_response(code)
        hdr = {'Content-Type': ctype, 'Content-Length': str(len(body)), 'Cache-Control': 'no-store',
               'X-Content-Type-Options': 'nosniff', 'X-Frame-Options': 'DENY', 'Referrer-Policy': 'no-referrer',
               'Content-Security-Policy': "default-src 'none'; style-src 'self'; img-src 'self' data:; "
                                          "form-action 'self'; frame-ancestors 'none'; base-uri 'none'",
               'Cross-Origin-Opener-Policy': 'same-origin', 'Cross-Origin-Resource-Policy': 'same-origin'}
        hdr.update(extra or {})
        for k, v in hdr.items():
            if isinstance(v, list):
                for x in v:
                    self.send_header(k, x)
            else:
                self.send_header(k, v)
        self.end_headers()
        if self.command != 'HEAD':
            self.wfile.write(body)

    def _redirect(self, to, cookie=None):
        extra = {'Location': to}
        if cookie is not None:
            extra['Set-Cookie'] = cookie
        self._send(303, b'', extra=extra)

    def _cookie(self):
        c = http.cookies.SimpleCookie()
        try:
            c.load(self.headers.get('Cookie', ''))
        except http.cookies.CookieError:
            return ''
        m = c.get(PANEL_COOKIE)
        return m.value if m else ''

    def _guard(self):
        """Общие проверки: адрес, Host, включена ли панель. → True, если можно продолжать."""
        if not panel_ip_ok(self._ip()):
            self._send(403, 'Forbidden', 'text/plain; charset=utf-8')
            return False
        if (self.headers.get('Host') or '').lower() not in panel_hosts():
            self._send(421, 'Misdirected Request', 'text/plain; charset=utf-8')
            return False
        if not panel_ready():
            self._send(503, 'Веб-панель выключена', 'text/plain; charset=utf-8')
            return False
        return True

    def do_GET(self):
        if not self._guard():
            return
        u = urllib.parse.urlsplit(self.path)
        if u.path == '/s.css':
            return self._send(200, PANEL_CSS, 'text/css; charset=utf-8')
        sess = panel_sess(self._cookie(), self._ip())
        if not sess:
            if u.path != '/':
                return self._redirect('/')
            return self._send(200, self._login_page(''))
        qs = {k: v[0] for k, v in urllib.parse.parse_qs(u.query).items()}
        try:
            if u.path == '/':
                return self._send(200, panel_dash(sess))
            if u.path == '/servers':
                return self._send(200, panel_servers(sess))
            if u.path == '/clients':
                return self._send(200, panel_clients(sess))
            if u.path == '/clients/conf':
                pub = peer_by_tag(qs.get('t', ''))
                if not pub:
                    return self._send(404, panel_page('Нет', '<div class="card">Клиент не найден</div>', sess))
                p = wg_state()['peers'][pub]
                add_event(f'веб-панель ({self._ip()}): скачан конфиг «{p["name"]}»')
                return self._send(200, wg_client_conf(pub), 'application/octet-stream',
                                  {'Content-Disposition': f'attachment; filename="{peer_file_name(p)}.conf"'})
            if u.path == '/subs':
                return self._send(200, panel_subs(sess))
            if u.path == '/logs':
                return self._send(200, panel_logs(sess, qs.get('u', 'vpnbot')))
            if u.path == '/svc':
                return self._send(200, panel_svc(sess))
        except Exception as e:
            log('панель:', traceback.format_exc())
            return self._send(500, panel_page('Ошибка', f'<div class="card bad">Ошибка: {h(str(e)[:300])}</div>', sess))
        return self._send(404, panel_page('Нет', '<div class="card">Нет такой страницы</div>', sess))

    def _login_page(self, msg):
        need = panel_cfg().get('totp')
        code = '<p>Код из приложения<br><input name="code" inputmode="numeric" autocomplete="one-time-code" maxlength="6"></p>' if need else ''
        return panel_page('Вход', f'''<div class="card login"><h3>Вход в панель шлюза</h3>
<form method="post" action="/login"><p>Пароль<br><input type="password" name="pw" autocomplete="current-password" required autofocus></p>
{code}<button class="p">Войти</button></form></div>''', msg=msg)

    def _form(self):
        try:
            n = int(self.headers.get('Content-Length') or 0)
        except ValueError:
            n = -1
        if n < 0 or n > PANEL_BODY_MAX:
            return None
        raw = self.rfile.read(n).decode('utf-8', 'replace') if n else ''
        return {k: v[0] for k, v in urllib.parse.parse_qs(raw, keep_blank_values=True).items()}

    def _same_origin(self):
        """Origin/Referer, если браузер их прислал, должны указывать на саму панель (защита от CSRF)."""
        for hname in ('Origin', 'Referer'):
            v = self.headers.get(hname)
            if v:
                net = urllib.parse.urlsplit(v)
                return net.scheme == 'https' and (net.netloc or '').lower() in panel_hosts()
        return True

    def do_POST(self):
        if not self._guard():
            return
        path = urllib.parse.urlsplit(self.path).path
        f = self._form()
        if f is None:
            return self._send(413, 'Too large', 'text/plain; charset=utf-8')
        if not self._same_origin():
            return self._send(403, 'Forbidden (origin)', 'text/plain; charset=utf-8')
        ip = self._ip()
        if path == '/login':
            tok, err = panel_login(ip, self.headers.get('User-Agent', ''), f.get('pw', ''), f.get('code', ''))
            if not tok:
                return self._send(403, self._login_page(err))
            return self._redirect('/', f'{PANEL_COOKIE}={tok}; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age={PANEL_MAX_AGE}')
        sess = panel_sess(self._cookie(), ip)
        if not sess:
            return self._redirect('/')
        if not hmac.compare_digest(f.get('csrf', '').encode(), sess['csrf'].encode()):   # bytes: не-ASCII не роняет
            return self._send(403, 'Forbidden (csrf)', 'text/plain; charset=utf-8')
        if path == '/logout':
            panel_rt['sess'].pop(hashlib.sha256(self._cookie().encode()).hexdigest(), None)
            return self._redirect('/', f'{PANEL_COOKIE}=; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=0')
        try:
            msg = panel_action(sess, ip, path, f)
        except Exception as e:
            log('панель:', traceback.format_exc())
            msg = f'Ошибка: {str(e)[:300]}'
        page = {'/servers': panel_servers, '/clients': panel_clients, '/subs': panel_subs}.get(path)
        body = page(sess) if page else (panel_svc(sess) if path == '/svc' else panel_dash(sess))
        body = body.replace('<main>', f'<main><div class="msg">{h(msg)}</div>', 1)
        return self._send(200, body)

    do_HEAD = do_GET


class PanelServer(http.server.ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True
    request_queue_size = 16

    def __init__(self, addr, ctx):
        super().__init__(addr, PanelHandler)
        self.ctx = ctx

    def get_request(self):
        sock, addr = super().get_request()
        sock.settimeout(20)
        if not panel_ip_ok(addr[0]):              # чужой адрес — даже TLS не начинаем
            sock.close()
            raise OSError('panel: адрес не из внутренней сети')
        # рукопожатие TLS — уже в потоке запроса (finish_request), чтобы медленный клиент не держал приём
        return self.ctx.wrap_socket(sock, server_side=True, do_handshake_on_connect=False), addr

    def finish_request(self, request, client_address):
        request.do_handshake()
        super().finish_request(request, client_address)

    def handle_error(self, request, client_address):
        pass                                       # обрывы, сканеры, неверный TLS — не засоряем журнал


def panel_ctx():
    cert, key = panel_cert()
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(cert, key)
    return ctx


def panel_stop_all():
    for a, srv in list(panel_rt['srv'].items()):
        try:
            srv.shutdown()
            srv.server_close()
        except Exception:
            pass
        panel_rt['srv'].pop(a, None)


def panel_sync():
    """Запустить/остановить серверы панели по настройке и текущим внутренним адресам."""
    c = panel_cfg()
    if not panel_ready():
        if panel_rt['srv']:
            panel_stop_all()
            panel_logout_all()
        return
    port = int(c.get('port') or PANEL_PORT_DEFAULT)
    want = set(panel_binds())
    for a in list(panel_rt['srv']):
        if a not in want or panel_rt['srv'][a].server_address[1] != port:
            srv = panel_rt['srv'].pop(a)
            srv.shutdown()
            srv.server_close()
    ctx = None
    for a in want - set(panel_rt['srv']):
        try:
            ctx = ctx or panel_ctx()
            srv = PanelServer((a, port), ctx)
        except OSError as e:
            log(f'панель: не слушается {a}:{port}: {e}')
            continue
        panel_rt['srv'][a] = srv
        threading.Thread(target=srv.serve_forever, kwargs={'poll_interval': 1}, daemon=True).start()
    if panel_rt.get('ufw') != port:            # правила ufw — один раз на порт, не каждую минуту
        panel_rt['ufw'] = port
        ufw_allow(*[f'allow from {n} to any port {port} proto tcp' for n in ('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16')])


def panel_loop():
    while True:
        try:
            panel_sync()
            now = time.time()
            for k, s in list(panel_rt['sess'].items()):
                if now - s['last'] > PANEL_IDLE or now - s['ts'] > PANEL_MAX_AGE:
                    panel_rt['sess'].pop(k, None)
        except Exception:
            log('panel_loop:', traceback.format_exc())
        time.sleep(60)


def scr_panel(uid, note=''):
    c = panel_cfg()
    lines = ['🌐 <b>Веб-панель</b>', '',
             'Запасное управление шлюзом из браузера — когда Telegram недоступен. Открывается только из локальной '
             'сети и через VPN шлюза, из интернета её не видно.', '']
    if not c.get('pw'):
        lines.append('🔑 Пароль: <b>не задан</b> — без него панель не включится.')
    else:
        lines.append('🔑 Пароль: задан' + (' · 🔐 второй фактор (код из приложения): ✅' if c.get('totp')
                                          else ' · второй фактор: выключен (рекомендую включить)'))
    lines.append('Состояние: ' + ('🟢 включена' if panel_ready() else '⚪ выключена'))
    port = c.get('port', PANEL_PORT_DEFAULT)
    try:
        urls = panel_urls() if panel_ready() else [f'https://{a}:{port}' for a in panel_binds() if a != '127.0.0.1']
    except Exception:
        urls = []
    lines.append(('Адреса панели: ' if panel_ready() else 'Будет открываться по адресам: ')
                 + (', '.join(f'<code>{h(u)}</code>' for u in urls) or 'у шлюза нет внутренних адресов'))
    lines.append(f'Через SSH-туннель (если нет ни VPN, ни локальной сети): <code>ssh -L {port}:127.0.0.1:{port} '
                 f'root@адрес-шлюза</code>, затем <code>https://localhost:{port}</code>')
    if panel_ready():
        fp = panel_fp()
        if fp:
            lines.append(f'Отпечаток сертификата (браузер предупредит о «небезопасном» сертификате — это свой, '
                         f'сверьте отпечаток):\n<code>{h(fp)}</code>')
        lines.append(f'Открытых сеансов: {len(panel_rt["sess"])}')
        if panel_rt['all_lock'] > time.time():
            lines.append(f'🚨 Вход закрыт после подбора пароля ещё {fmt_dur(panel_rt["all_lock"] - time.time())}')
    lines += ['', '<i>Защита: HTTPS, пароль не короче 10 символов (хранится только хеш), блокировка после 5 '
                  'неверных попыток, сообщение в Telegram о каждом входе, сеанс 30 минут без действий.</i>']
    if note:
        lines += ['', note]
    kb = []
    if c.get('pw'):
        kb.append([btn('⏹ Выключить' if c.get('on') else '▶️ Включить', 'pnl:tog')])
    kb.append([btn('🔑 Сменить пароль' if c.get('pw') else '🔑 Задать пароль', 'pnl:pw')])
    kb.append([btn('🔐 Выключить второй фактор' if c.get('totp') else '🔐 Включить второй фактор', 'pnl:totp')])
    row = [btn(f'🔢 Порт {c.get("port", PANEL_PORT_DEFAULT)}', 'pnl:port')]
    if panel_rt['sess'] or panel_rt['all_lock'] > time.time():
        row.append(btn('🚪 Завершить все сеансы', 'pnl:out'))
    kb.append(row)
    kb.append([btn('⬅️ Настройки', 'set')])
    return '\n'.join(lines), kb


def handle_pnl(uid, data, chat, mid):
    act = data.split(':')[1] if ':' in data else ''
    c = panel_cfg()
    who = admin_name(uid)
    if act == 'tog' and c.get('pw'):
        with lock:
            c['on'] = not c.get('on')
            save_state()
        try:
            panel_sync()
        except Exception as e:
            return scr_panel(uid, f'🔴 {h(str(e))[:300]}')
        add_event(f'{who}: веб-панель ' + ('включена' if c['on'] else 'выключена'))
        return scr_panel(uid, '✅ Панель включена.' if c['on'] else '⏹ Панель выключена, все сеансы закрыты.')
    if act == 'pw':
        awaiting[uid] = ('pnl_pw', None)
        return (f'🔑 <b>Пароль веб-панели</b>\n\nОтправьте новый пароль: не короче {PANEL_MIN_PW} символов, лучше '
                'фраза из нескольких слов. Сообщение я сразу удалю из чата, хранится только хеш.\n\nОтмена: /cancel',
                [[btn('✖️ Отмена', 'pnl')]])
    if act == 'totp':
        if c.get('totp'):
            with lock:
                c.pop('totp', None)
                save_state()
            add_event(f'{who}: веб-панель — второй фактор выключен')
            return scr_panel(uid, '🔐 Второй фактор выключен.')
        sec = totp_secret()
        awaiting[uid] = ('pnl_totp', {'sec': sec})
        uri = f'otpauth://totp/{q(GW_NAME)}:panel?secret={sec}&issuer={q(GW_NAME)}'
        return ('🔐 <b>Второй фактор</b>\n\nДобавьте ключ в приложение-аутентификатор (Google Authenticator, '
                'Яндекс Ключ, Aegis…) — вручную:\n<code>' + h(sec) + '</code>\nили ссылкой:\n<code>' + h(uri) + '</code>'
                '\n\nЗатем отправьте 6-значный код из приложения — проверю и включу.\n\nОтмена: /cancel',
                [[btn('✖️ Отмена', 'pnl')]])
    if act == 'port':
        awaiting[uid] = ('pnl_port', None)
        return ('🔢 Отправьте номер порта панели (1025–65535).\n\nОтмена: /cancel', [[btn('✖️ Отмена', 'pnl')]])
    if act == 'out':
        n = panel_logout_all()
        panel_rt['all_lock'] = 0
        panel_rt['fails'].clear()
        add_event(f'{who}: веб-панель — завершены все сеансы ({n})')
        return scr_panel(uid, f'🚪 Завершено сеансов: {n}. Блокировки входа сняты.')
    return scr_panel(uid)


def panel_input(uid, chat, m, kind, ctx, text):
    c = panel_cfg()
    who = admin_name(uid)
    if kind == 'pnl_pw':
        tg('deleteMessage', chat_id=chat, message_id=m['message_id'])
        bad = pw_problem(text)
        if bad:
            return send(chat, *scr_panel(uid, f'⚠️ Не подходит: {h(bad)}. Пароль не сохранён — нажмите «Задать пароль» ещё раз.'))
        awaiting.pop(uid, None)
        with lock:
            c['pw'] = pw_hash(text)
            save_state()
        n = panel_logout_all()
        add_event(f'{who}: задан пароль веб-панели')
        return send(chat, *scr_panel(uid, '✅ Пароль сохранён (только хеш).' + (f' Закрыто сеансов: {n}.' if n else '')))
    if kind == 'pnl_totp':
        if not totp_check(ctx['sec'], text, use=False):
            return send(chat, '⚠️ Код не подошёл. Проверьте время на телефоне и отправьте новый код, или /cancel.')
        awaiting.pop(uid, None)
        with lock:
            c['totp'] = ctx['sec']
            save_state()
        add_event(f'{who}: веб-панель — включён второй фактор')
        return send(chat, *scr_panel(uid, '✅ Второй фактор включён: при входе панель спросит код из приложения.'))
    if kind == 'pnl_port':
        if not text.strip().isdigit() or not 1025 <= int(text) <= 65535:
            return send(chat, '⚠️ Нужно число от 1025 до 65535, или /cancel.')
        port = int(text)
        if port_busy(port) and port != c.get('port'):
            return send(chat, f'⚠️ Порт {port} занят, выберите другой, или /cancel.')
        awaiting.pop(uid, None)
        with lock:
            c['port'] = port
            save_state()
        try:
            panel_sync()
        except Exception as e:
            log('panel port:', e)
        add_event(f'{who}: порт веб-панели {port}')
        return send(chat, *scr_panel(uid, f'✅ Порт панели: {port}.'))


# ---------------- сверка клиентов: кто должен иметь доступ и кто имеет ----------------
RECON_EVERY = 3600
recon_rt = {'ts': 0, 'told': 0}


def recon_wg(tool, ifn, want):
    """Расхождения одного WireGuard-интерфейса: [(ключ, что не так)]. want — {ключ: ip}."""
    r = run([tool, 'show', ifn, 'allowed-ips'], 10)
    if r.returncode != 0:
        return []                                   # интерфейс не поднят — этим занимаются другие сторожа
    have = {}
    for ln in r.stdout.splitlines():
        f = ln.split()
        if f:
            have[f[0]] = [x.split('/')[0] for x in f[1:] if x != '(none)']
    out = [(k, 'нет доступа') for k in want if k not in have]
    out += [(k, 'лишний доступ') for k in have if k not in want and k != exam_rt['pub']]
    out += [(k, 'не тот адрес') for k in want if k in have and want[k] not in have[k]]
    return out


def recon_diff():
    """[(протокол, имя клиента или None, ключ, что не так)] — база бота против того, что реально работает."""
    peers = wg_state()['peers']
    out = []
    rows = recon_wg('wg', WG_IF, {k: p['ip'] for k, p in peers.items() if p['enabled'] and not p.get('wg_off')})
    out += [('WireGuard', (peers.get(k) or {}).get('name'), k, w) for k, w in rows]
    if awg_on() and shutil.which('awg'):
        by = {p['awg']['pub']: p for p in peers.values() if p.get('awg')}
        rows = recon_wg('awg', AWG_IF, {k: awg_ip(p) for k, p in by.items() if p['enabled']})
        out += [('AmneziaWG', (by.get(k) or {}).get('name'), k, w) for k, w in rows]
    if not render_rt['user_listeners']:
        try:
            m = re.search(rf'- name: {re.escape(VLESS_NAME)}\n(.*?)reality-config:',
                          open(MIHOMO_CFG, encoding='utf-8').read(), re.S)
        except OSError:
            return out
        have = set(re.findall(r'uuid:\s*(\S+)', m.group(1))) if m else set()
        by = {p['vless']['uuid']: p for p in peers.values() if (p.get('vless') or {}).get('uuid')}
        want = {u for u, p in by.items() if p['enabled']} if vless_on() else set()
        out += [('VLESS', by[u]['name'], u, 'нет доступа') for u in want - have]
        out += [('VLESS', (by.get(u) or {}).get('name'), u, 'лишний доступ') for u in have - want]
    return out


def recon_text(diff):
    return '\n'.join(f'• {h(name or "неизвестный ключ " + key[:8] + "…")} · {proto}: {what}'
                     for proto, name, key, what in diff[:10]) + (f'\n…и ещё {len(diff) - 10}' if len(diff) > 10 else '')


def recon_run():
    """Сверить и исправить. → ('ok'|'fixed'|'bad', расхождения)"""
    diff = recon_diff()
    recon_rt['last'] = time.strftime('%H:%M') + ', всё сходится'
    if diff:
        time.sleep(15)                              # вдруг как раз сейчас кто-то меняет клиентов
        diff = [x for x in recon_diff() if x in diff]
    if not diff:
        return 'ok', []
    errs = peers_apply()
    time.sleep(3)
    left = recon_diff()
    recon_rt['last'] = time.strftime('%H:%M') + (', есть расхождения' if left else f', исправлено: {len(diff)}')
    strange = [x for x in diff if x[1] is None]
    names = sorted({x[1] or 'неизвестный ключ' for x in diff})
    add_event('Сверка клиентов: ' + ('не исправлено' if left else 'исправлено') + ' — ' + ', '.join(names)[:200])
    if left:
        if time.time() - recon_rt['told'] > 6 * 3600:
            recon_rt['told'] = time.time()
            notify('actions', '⚠️ <b>Доступ клиентов расходится с базой, исправить не вышло</b>\n\n' + recon_text(left)
                   + ('\n\n' + h('; '.join(errs))[:400] if errs else ''), keep=True)
        return 'bad', left
    recon_rt['told'] = 0
    # ключ, которого бот не знает, — повод сказать всегда: его добавили мимо бота
    notify('actions', '🧾 <b>Сверка клиентов: исправил расхождения</b>\n\n' + recon_text(diff)
           + ('\n\nНеизвестный ключ добавили на сервер мимо бота. Доступ по нему закрыт. Если это были не вы, проверьте, '
              'кто ещё заходит на сервер.' if strange else ''), auto=not strange, keep=bool(strange))
    return 'fixed', diff


# ---------------- самоэкзамен: пройти путь клиента целиком ----------------
# Раз в сутки, ночью, бот подключается к шлюзу как обычный клиент: временный ключ, отдельное сетевое пространство,
# рукопожатие, DNS, сайты. Обычные проверки смотрят на части (служба жива, сервер отвечает), а эта ловит то, что
# видит клиент: «подключено, а сайты не открываются». Не прошло — чинит и проверяет снова.
EXAM_NS = 'vpngw-exam'
EXAM_IF = 'vgwexam0'
EXAM_AT = 5 * 60 + 20              # 05:20 — после окна обслуживания
EXAM_SITES = [('Telegram', 'api.telegram.org', '/'), ('YouTube', 'www.youtube.com', '/generate_204'),
              ('Google', 'www.google.com', '/generate_204'), ('Яндекс', 'ya.ru', '/')]
exam_rt = {'pub': None, 'busy': False}
# выполняется внутри отдельного сетевого пространства: свой DNS-запрос (мимо настроек шлюза), затем curl
EXAM_SCRIPT = r'''
import json, os, socket, struct, subprocess, sys
dns, sites = sys.argv[1], json.loads(sys.argv[2])
def ask(host):
    q = os.urandom(2) + struct.pack('>HHHHH', 256, 1, 0, 0, 0) + b''.join(
        bytes([len(x)]) + x.encode() for x in host.split('.')) + b'\0' + struct.pack('>HH', 1, 1)
    for _ in range(4):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(4)
        try:
            s.sendto(q, (dns, 53)); d = s.recv(2048)
        except OSError:
            continue
        finally:
            s.close()
        n, i = struct.unpack('>H', d[6:8])[0], len(q)
        for _ in range(n):
            while d[i] and d[i] < 192: i += d[i] + 1
            i += 2 if d[i] >= 192 else 1
            t, _c, _t, l = struct.unpack('>HHIH', d[i:i + 10]); i += 10
            if t == 1: return '.'.join(map(str, d[i:i + 4]))
            i += l
        return ''
    return None
out = {}
for name, host, path in sites:
    ip = ask(host)
    if not ip:
        out[name] = [None if ip is None else '', 0]; continue
    code = '000'
    for _ in range(2):
        r = subprocess.run(['curl', '-4', '-s', '--noproxy', '*', '-o', '/dev/null', '-m', '12', '--resolve', f'{host}:443:{ip}', '-w',
                            '%{http_code}', f'https://{host}{path}'], capture_output=True, text=True)
        code = r.stdout.strip()[-3:] or '000'
        if code != '000': break
    out[name] = [ip, int(code)]
print(json.dumps(out))
'''


class ExamSkip(Exception):
    """Сам экзамен провести не удалось (нет нужного в системе) — это не поломка VPN."""


def exam_clean():
    run(['ip', 'netns', 'del', EXAM_NS], 10)
    run(['ip', 'link', 'del', EXAM_IF], 10)         # если до переноса дело не дошло


def exam_tunnel(proto):
    """Клиент WireGuard или AmneziaWG. → [(шаг, успех, подробность)]"""
    awg = proto == 'AmneziaWG'
    tool, srv_if, kind, net = ('awg', AWG_IF, 'amneziawg', awg_net()) if awg else ('wg', WG_IF, 'wireguard', WG_NET)

    def must(cmd):
        r = run(cmd, 15)
        if r.returncode != 0:
            raise ExamSkip(f'{" ".join(map(str, cmd[:4]))}: {(r.stderr or r.stdout).strip()[-150:]}')
        return r.stdout.strip()
    r = run([tool, 'show', srv_if, 'listen-port'], 5)
    port = r.stdout.strip()
    if r.returncode != 0 or not port.isdigit():
        return [('служба', False, f'{srv_if} не поднят')]
    spub = must([tool, 'show', srv_if, 'public-key'])
    used = {p['ip'].rsplit('.', 1)[1] for p in wg_state()['peers'].values()}
    n = next((i for i in range(254, 1, -1) if str(i) not in used and i != DNS_HOST), None)
    if not n:
        raise ExamSkip('нет свободного адреса')
    ip = f'{net}.{n}'
    priv, pub, psk = gen_wg_keys()
    exam_clean()
    d = tempfile.mkdtemp(prefix='exam-')            # 0700: ключи видит только root
    try:
        conf, pskf = os.path.join(d, 'c.conf'), os.path.join(d, 'psk')
        lines = ['[Interface]', f'PrivateKey = {priv}']
        if awg:
            prm = awg_cfg().get('params') or {}
            lines += [f'{k} = {prm[k]}' for k in AWG_KEYS if k in prm]
        lines += ['', '[Peer]', f'PublicKey = {spub}', f'PresharedKey = {psk}', f'Endpoint = 127.0.0.1:{port}',
                  'AllowedIPs = 0.0.0.0/0', '']
        with open(conf, 'w') as f:
            f.write('\n'.join(lines))
        with open(pskf, 'w') as f:
            f.write(psk + '\n')
        # интерфейс создаём здесь, а переносим в отдельное пространство: его UDP-сокет остаётся на шлюзе и
        # достаёт до порта сервера через 127.0.0.1, а трафик «клиента» идёт только в туннель
        must(['ip', 'link', 'add', EXAM_IF, 'type', kind])
        must([tool, 'setconf', EXAM_IF, conf])
        must(['ip', 'netns', 'add', EXAM_NS])
        must(['ip', 'link', 'set', EXAM_IF, 'netns', EXAM_NS])
        for c in (['addr', 'add', f'{ip}/32', 'dev', EXAM_IF], ['link', 'set', 'lo', 'up'],
                  ['link', 'set', EXAM_IF, 'mtu', '1280', 'up'], ['route', 'add', 'default', 'dev', EXAM_IF]):
            must(['ip', '-n', EXAM_NS] + c)
        exam_rt['pub'] = pub
        must([tool, 'set', srv_if, 'peer', pub, 'preshared-key', pskf, 'allowed-ips', f'{ip}/32'])
        r = run(['ip', 'netns', 'exec', EXAM_NS, 'python3', '-c', EXAM_SCRIPT, f'{net}.{DNS_HOST}',
                 json.dumps(EXAM_SITES)], 200)
        try:
            res = json.loads(r.stdout)
        except ValueError:
            raise ExamSkip('проверка не запустилась: ' + (r.stderr or '')[-150:])
        hs = run([tool, 'show', srv_if, 'latest-handshakes'], 5).stdout
        up = any(ln.split()[0] == pub and ln.split()[-1] != '0' for ln in hs.splitlines() if ln.split())
        steps = [('подключение', up, '' if up else 'нет рукопожатия')]
        if up:
            dns = any(x[0] for x in res.values())
            steps.append(('DNS', dns, '' if dns else 'имена сайтов не находятся'))
            if dns:
                steps += [(k, bool(x[1]), '' if x[1] else 'не открывается' if x[0] else 'имя не находится')
                          for k, x in res.items()]
        return steps
    finally:
        run([tool, 'set', srv_if, 'peer', pub, 'remove'], 10)
        exam_rt['pub'] = None
        exam_clean()
        shutil.rmtree(d, ignore_errors=True)


def exam_vless():
    pub = next((k for k, p in wg_state()['peers'].items() if p['enabled'] and (p.get('vless') or {}).get('uuid')), None)
    if not pub:
        return None                                 # подключаться некем: вход включится с первым клиентом
    v = vless_cfg()
    c = vless_check(vless_url(wg_state()['peers'][pub]['vless']['uuid'], '127.0.0.1', v['port']), geo=False)
    return [('подключение и сайт', bool(c.get('ok')), '' if c.get('ok') else str(c.get('err') or '')[:150])]


def exam_once():
    """{протокол: [(шаг, успех, подробность)] | 'текст, почему не проверен'}"""
    out = {}
    jobs = [('WireGuard', lambda: exam_tunnel('WireGuard'))]
    if awg_on():
        jobs.append(('AmneziaWG', lambda: exam_tunnel('AmneziaWG')))
    if vless_on():
        jobs.append(('VLESS', exam_vless))
    for name, fn in jobs:
        try:
            r = fn()
        except ExamSkip as e:
            r = f'не проверен: {e}'
        except Exception as e:
            log('самоэкзамен:', traceback.format_exc())
            r = f'не проверен: {e}'
        if r is not None:
            out[name] = r
    return out


def exam_fails(res):
    return [(p, s, t) for p, st in res.items() if isinstance(st, list) for s, ok, t in st if not ok]


def exam_text(res):
    lines = []
    for p, st in res.items():
        if isinstance(st, list):
            lines.append(f'<b>{p}</b>: ' + ' · '.join(f'{"✅" if ok else "❌"} {h(s)}' + (f' ({h(t)})' if t else '')
                                                       for s, ok, t in st))
        else:
            lines.append(f'<b>{p}</b>: ▫️ {h(st)}')
    return '\n'.join(lines)


def exam_heal(fails, hard):
    """Починка по нарастающей. hard — можно перезапускать службы (только ночью)."""
    if not hard:
        peers_apply()
        route_tick()
        route_tick()                                # сторож маршрутов чинит со второй проверки подряд
        return 'обновил клиентов и маршруты'
    done = []
    noconn = {p for p, s, _ in fails if s in ('подключение', 'служба')}
    for p, unit in (('WireGuard', f'wg-quick@{WG_IF}'), ('AmneziaWG', AWG_UNIT)):
        if p in noconn:
            run(['systemctl', 'restart', unit], 60)
            done.append(f'перезапустил {p}')
    if any(p not in noconn for p, _, _ in fails):
        run(['systemctl', 'restart', 'mihomo'], 60)
        done.append('перезапустил mihomo')
    time.sleep(20)
    return ', '.join(done)


def exam_run(night=False, step=None):
    """Экзамен с починкой. → запись для state['exam'] или None, если уже идёт."""
    if exam_rt['busy']:
        return None
    exam_rt['busy'] = True
    try:
        say_ = step or (lambda t: None)
        say_('подключаюсь к шлюзу как клиент')
        res = exam_once()
        fails, first, acts = exam_fails(res), None, []
        if fails:
            first = exam_text(res)
            for hard in ((False, True) if night else (False,)):
                say_('нашёл поломку, чиню')
                acts.append(exam_heal(fails, hard))
                say_('проверяю ещё раз')
                res = exam_once()
                fails = exam_fails(res)
                if not fails:
                    break
        rec = {'ts': time.time(), 'ok': not fails, 'fixed': bool(first) and not fails, 'text': exam_text(res),
               'first': first, 'acts': acts, 'night': night,
               'seen': any(isinstance(x, list) for x in res.values())}
        with lock:
            state['exam'] = rec
            save_state()
        return rec
    finally:
        exam_rt['busy'] = False


def exam_night():
    if api_down() or inc():
        return False                                # сбой уже разбирают — экзамен сейчас ничего не добавит
    rec = exam_run(night=True)
    if not rec:
        return False
    if not rec['ok']:
        box_later('exam', 'самоэкзамен не пройден: ' + plain(rec['text']))
        time.sleep(600)                             # короткий обрыв у провайдера — не повод будить
        again = exam_run(night=True)
        rec = again or rec
    if not rec['ok']:
        add_event('Самоэкзамен не пройден')
        notify('dead', '🎓 <b>Самоэкзамен не пройден: клиенты могут не попасть в интернет</b>\n\n' + rec['text']
               + '\n\nЧто пробовал: ' + h('; '.join(rec['acts'])) + '. Не помогло.\nПодробнее: 🔧 Управление → '
                 '🩺 Самодиагностика → 🧪 Проверить всё.', keep=True)
    elif rec['fixed']:
        add_event('Самоэкзамен: нашёл поломку и починил')
        notify('dead', '🎓 <b>Самоэкзамен нашёл поломку, и я её починил</b>\n\nБыло:\n' + rec['first']
               + '\n\nСделал: ' + h('; '.join(rec['acts'])) + '.', auto=True)
    return True


def api_down():
    try:
        api('/version')
        return False
    except Exception:
        return True


def exam_loop():
    time.sleep(300)
    exam_clean()                                    # бот мог перезапуститься посреди экзамена
    while True:
        try:
            if time.time() - recon_rt['ts'] >= RECON_EVERY and not apply_rt['pending']:
                recon_rt['ts'] = time.time()
                recon_run()
            t = time.localtime()
            m, today = t.tm_hour * 60 + t.tm_min, time.strftime('%Y-%m-%d')
            if state.get('exam_on', True) and EXAM_AT <= m < EXAM_AT + 60 and state.get('exam_day') != today \
                    and not (state.get('os') or {}).get('job') and not state.get('upd_guard'):
                if exam_night():
                    with lock:
                        state['exam_day'] = today
                        save_state()
        except Exception:
            log('exam_loop:', traceback.format_exc())
        time.sleep(60)


def scr_exam(uid, note=''):
    e = state.get('exam')
    lines = ['🎓 <b>Самоэкзамен</b>', '',
             'Бот подключается к шлюзу как обычный клиент, с временным ключом, и проверяет то, что видит человек: '
             'подключение, DNS, сайты. VLESS проверяет ключом одного из ваших клиентов, это несколько килобайт.',
             '', ('🌙 Каждую ночь в 05:20. Нашёл поломку — чинит (может перезапустить WireGuard или mihomo), пишет, только '
                  'если не вышло.' if state.get('exam_on', True) else '⛔ Ночная проверка выключена.'), '']
    if exam_rt['busy']:
        lines.append('⏳ Сейчас идёт проверка…')
    if e:
        head = '⚠️ ничего проверить не удалось' if not e.get('seen', True) else \
            '✅ сдан после починки' if e['fixed'] else '✅ сдан' if e['ok'] else '❌ не сдан'
        lines += [f'Последний, {fmt_ago(e["ts"])}: <b>{head}</b>', e['text']]
        if e.get('acts'):
            lines.append(f'🔧 {h("; ".join(e["acts"]))}')
    else:
        lines.append('Ещё не проводился.')
    r = recon_rt.get('last')
    lines += ['', '🧾 <b>Сверка клиентов</b>, каждый час: у кого должен быть доступ и у кого он есть.'
              + (f' Последняя: {r}.' if r else '')]
    if note:
        lines += ['', note]
    kb = [[btn('▶️ Проверить сейчас', 'exm:go'), btn('🧾 Сверить клиентов', 'exm:rec')]]
    if is_owner(uid):
        kb.append([btn(('✅' if state.get('exam_on', True) else '⬜') + ' 🌙 Каждую ночь', 'exm:on')])
    kb.append([btn('🔄 Обновить', 'exm'), btn('⬅️ Самодиагностика', 'diag')])
    return '\n'.join(lines), kb


def handle_exm(uid, data, chat, mid):
    act = data.split(':')[1]
    if act == 'on' and is_owner(uid):
        with lock:
            state['exam_on'] = not state.get('exam_on', True)
            save_state()
        return scr_exam(uid)
    if act == 'rec':
        edit(chat, mid, '🧾 Сверяю клиентов с базой…')
        st, diff = recon_run()
        return scr_exam(uid, {'ok': '✅ Всё сходится.', 'fixed': '🔧 Были расхождения, исправил:\n',
                              'bad': '⚠️ Есть расхождения, исправить не вышло:\n'}[st] + (recon_text(diff) if diff else ''))
    if act == 'go':
        if exam_rt['busy']:
            return scr_exam(uid)

        def job():                                  # минута-две: не держим опрос Telegram
            exam_run(step=lambda t: edit(chat, mid, f'🎓 Самоэкзамен: {t}… Обычно до минуты.'))
            e = state.get('exam') or {}
            edit(chat, mid, *scr_exam(uid, '' if e.get('ok') else
                                      'Днём я не перезапускаю службы сам, чтобы не оборвать клиентов. Попробуйте '
                                      '🔧 Управление → ♻️ Перезапуск mihomo.'))
        edit(chat, mid, '🎓 Самоэкзамен: начинаю…')
        threading.Thread(target=job, daemon=True).start()
        return None
    return scr_exam(uid)


# ---------------- чёрный ящик, неделя цифрами, файл для диагностики ----------------
# При сбое сохраняем снимок: через полчаса журнал уже затёрт (а на части серверов он живёт только в памяти).
# Кто куда ходил, сюда не попадает: адреса сайтов и клиентов вырезаются ДО записи на диск.
BOX_DIR = '/var/lib/vpnbot/box'
BOX_KEEP = 20
BOX_GAP = 1800                     # снимки не-сбоев (переключение, экзамен) — не чаще раза в полчаса
BOX_LOG_MIN = 10
BOX_KIND = {'inc': '🔴 сбой', 'sw': '🔁 смена сервера', 'exam': '🎓 экзамен', 'man': '📸 вручную'}
box_rt = {'ts': {}, 'lock': threading.Lock()}
WEEK_FILE = '/var/lib/vpnbot/week.json'
WEEK_H = 168
WEEK = {'h': {}, 's': {}}

SCRUB_KEY = re.compile(r'pass|pw$|psk|priv|token|secret|uuid|key|^pub|url|^sid$|code|login|^user$|csrf|hash|salt', re.I)
SCRUB_KEEP_IP = ('77.88.8.8', '77.88.8.1', '1.1.1.1', '1.0.0.1', '8.8.8.8', '8.8.4.4', '9.9.9.9', '0.0.0.0')
SCRUB_FILE = re.compile(r'\.(service|target|timer|socket|slice|mount|conf|yaml|json|rsc|py|log)$', re.I)
SCRUB_DOM = re.compile(r'(?<![\w@.-])\*?\.?(?:[\w-]+\.)+(?:[a-z][a-z0-9-]{1,30}|рф|рус|москва|дети|сайт|онлайн)\b\.?', re.I)


def scrub_secrets():
    """Все значения из состояния и настроек бота, похожие на пароли, ключи и ссылки."""
    out = set()

    def walk(x, hot=0):
        if isinstance(x, dict):
            for k, v_ in x.items():
                k = str(k) if re.fullmatch(r'\w{1,24}', str(k)) else ''       # не имя поля, а ключ клиента или имя
                walk(v_, max(hot, 2 if re.search(r'pass|pw$|psk|token|secret', k, re.I) else
                             1 if SCRUB_KEY.search(k) else 0))
        elif isinstance(x, (list, tuple)):
            for v_ in x:
                walk(v_, hot)
        elif hot and isinstance(x, str) and len(x) >= 6 and (hot == 2 or not re.fullmatch(r'[a-z@_.-]+', x)):
            out.add(x)                              # обычное слово («mihomo») под безобидным ключом не трогаем
    with lock:
        walk(state)
        walk(ENV)
    return out


def scrub_maker():
    """→ функция, которая вырезает из текста пароли, ключи, сайты, адреса и имена людей."""
    secrets_ = sorted(scrub_secrets(), key=len, reverse=True)
    try:
        srv = [p['name'] for p in servers()]
    except Exception:
        srv = []
    srv = sorted({n for n in srv + list(state.get('srvq') or {}) + list(WEEK['s'])
                  if len(n) >= 3 and not re.search(r'\d+\.\d+\.\d+\.\d+', n)}, key=len, reverse=True)
    names = {}
    # удалённых клиентов в базе уже нет, а в журнале событий имена остались
    for _, x in list(state.get('events') or []) + list(state.get('quiet_log') or []):
        for r in (r'(?:клиент\w*|доступа|лимит|конфиг|ключ|mikrotik) «([^»]+)»',
                  r'(?:пропала связь|связь восстановлена): (.+)$', r'^(.+?): (?:пинг в туннеле|рукопожатие есть)'):
            for nm in re.findall(r, str(x), re.I | re.M):
                names[nm.strip()] = 'бывший клиент'
    try:
        for n, p in enumerate(wg_state()['peers'].values(), 1):
            names[p['name']] = f'клиент-{n}'
    except Exception:
        pass
    for a in state.get('admins', {}).values():
        names[str(a.get('name') or '')] = 'админ'
    ids = [str(x) for x in list(state.get('admins', {})) + [OWNER] if len(str(x)) >= 6]
    word = lambda items: re.compile(r'(?<!\w)(?:' + '|'.join(re.escape(x) for x in items) + r')(?!\w)', re.I)
    names = {k.lower(): v_ for k, v_ in names.items() if len(k) >= 2}
    r_srv = word(srv) if srv else None
    r_nm = word(sorted(names, key=len, reverse=True)) if names else None
    r_id = word(ids) if ids else None

    def ip(m):
        a = m.group(0)
        return a if a in SCRUB_KEEP_IP or a.startswith('127.') else '.'.join(a.split('.')[:2]) + '.x.x'

    def scrub(t):
        t = str(t)
        for s in secrets_:
            if s in t:
                t = t.replace(s, '<скрыто>')
        t = re.sub(r'\b[a-z][a-z0-9+.-]*://[^\s"\'<>]+', '<ссылка>', t, flags=re.I)
        t = re.sub(r'\b[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\b', '<скрыто>', t, flags=re.I)
        t = re.sub(r'\b\d{8,}:[\w-]{30,}', '<скрыто>', t)
        t = re.sub(r'(?<![\w+/=-])[A-Za-z0-9+/_-]{40,}={0,2}(?![\w+/=-])', '<скрыто>', t)
        t = re.sub(r'\(match [^)]*\)', '', t)                    # правило называет сайт: DomainSuffix/youtube.com
        t = re.sub(r'\S+ --> \S+', 'клиент → сайт', t)
        t = re.sub(r'\blookup \S+', 'lookup <сайт>:', t)
        t = re.sub(r'[\w.+-]+@[\w-]+(?:\.[\w-]+)+', '<почта>', t)
        keep = []
        if r_srv:                                               # названия серверов оставляем: без них снимок бесполезен
            t = r_srv.sub(lambda m: (keep.append(m.group(0)), f'\x00{len(keep) - 1}\x00')[1], t)
        if r_nm:
            t = r_nm.sub(lambda m: names[m.group(0).lower()], t)
        if r_id:
            t = r_id.sub('<id>', t)
        t = re.sub(r'\b(?:[0-9a-f]{2}:){5}[0-9a-f]{2}\b', '<mac>', t, flags=re.I)
        t = re.sub(r'(?<![\d.])\d{1,3}(?:\.\d{1,3}){3}(?![\d.])', ip, t)
        t = re.sub(r'(?<![\w:.])(?=[0-9a-f]*:[0-9a-f]*:)[0-9a-f:]{6,}(?!\w)',
                   lambda m: m.group(0) if re.fullmatch(r'\d\d:\d\d:\d\d', m.group(0)) else '<ipv6>', t, flags=re.I)
        t = SCRUB_DOM.sub(lambda m: m.group(0) if SCRUB_FILE.search(m.group(0)) else '<сайт>', t)
        return re.sub('\x00(\\d+)\x00', lambda m: keep[int(m.group(1))], t)
    return scrub


def box_journal(scrub, minutes=BOX_LOG_MIN):
    """Ошибки mihomo за последние минуты без адресов, одинаковые сложены: ['42× [TCP] dial PROXY … i/o timeout']."""
    try:
        out = run(['journalctl', '-u', 'mihomo', '--since', f'-{minutes}min', '-n', '20000', '--no-pager', '-o', 'cat'],
                  20).stdout
    except Exception as e:
        return [f'журнал не прочитан: {scrub(e)}']
    raw, cnt = {}, {}
    for line in out.splitlines():
        if 'level=info' in line or 'level=debug' in line or not line.strip():
            continue
        m = re.search(r'level=(\w+) msg="?(.*?)"?\s*$', line)
        t = f'{m.group(1)}: {m.group(2)}' if m else line
        t = re.sub(r':(?:3[2-9]|[4-6]\d)\d{3}\b', ':*', t)          # случайный порт делает одинаковые строки разными
        raw[t] = raw.get(t, 0) + 1
    for t, n in list(raw.items())[:4000]:
        t = scrub(t)[:300]
        cnt[t] = cnt.get(t, 0) + n
    return [f'{n}× {t}' for t, n in sorted(cnt.items(), key=lambda x: -x[1])[:25]]


def box_kernel(scrub, minutes=BOX_LOG_MIN):
    try:
        out = run(['journalctl', '-k', '-p', 'warning', '--since', f'-{minutes}min', '--no-pager', '-o', 'cat'],
                  15).stdout
    except Exception:
        return []
    return [scrub(x)[:200] for x in out.splitlines() if x.strip() and 'UFW' not in x and ' SRC=' not in x][-15:]


def tcp_ms(host, port, timeout=3):
    t0 = time.time()
    try:
        socket.create_connection((host, int(port)), timeout).close()
        return max(int((time.time() - t0) * 1000), 1)
    except OSError:
        return 0


def box_net():
    """Кто отвечает прямо сейчас: контрольные адреса и порты серверов (до 12)."""
    import concurrent.futures as cf
    try:
        lst = servers()
    except Exception:
        lst = []
    q_ = state.get('srvq') or {}
    lst = sorted(lst, key=lambda p: p['name'] not in q_)[:12]
    ref = [('Яндекс', '77.88.8.8', 53), ('Cloudflare', '1.1.1.1', 443), ('Google', '8.8.8.8', 443)]

    def srv(p):
        ep = server_ep(p['name'])
        return tcp_ms(*ep) if ep and ep[0] else None
    with cf.ThreadPoolExecutor(8) as ex:
        a, b = list(ex.map(lambda r: tcp_ms(r[1], r[2]), ref)), list(ex.map(srv, lst))
    return ({r[0]: x for r, x in zip(ref, a)},
            [{'n': p['name'], 'tcp': x, 'd': [int(y.get('delay') or 0) for y in (p.get('history') or [])[-10:]]}
             for p, x in zip(lst, b)])


def box_make(kind, why='', bid=None):
    """Собрать снимок (всё уже без личного) — 3–6 секунд."""
    scrub, now = scrub_maker(), time.time()
    b = {'id': bid or int(now), 'ts': now, 'kind': kind, 'why': scrub(why), 'ver': BOT_VERSION}
    b['log'] = box_journal(scrub)                   # первым: журнал mihomo может затереться перезапуском
    b['kern'] = box_kernel(scrub)
    try:
        b['mode'], b['cur'] = mode_and_current()
    except Exception:
        b['mode'], b['cur'] = None, None
    b['svc'] = {}
    for u in ('mihomo', 'wg-quick@wg0') + ((AWG_UNIT,) if awg_on() else ()):
        s = svc_show(u)
        b['svc'][u] = f'{s.get("ActiveState", "?")}/{s.get("SubState", "?")}, перезапусков {s.get("NRestarts", "?")}'
    try:
        b['net'], b['srv'] = box_net()
    except Exception as e:
        b['net'], b['srv'] = {}, []
        log('снимок, связь:', e)
    b['hist'] = [[int(x['t'] - now), x.get('c'), x.get('m')] for x in HIST if now - x['t'] <= 660]
    b['top'] = scrub(plain(top_cpu(5)).strip())
    w = tun_queue()
    b['tunq'] = f'{w[0]}/{w[1]}' if w else None
    return b


def box_path(bid):
    return os.path.join(BOX_DIR, f'{int(bid)}.json')


def box_write(b):
    os.makedirs(BOX_DIR, mode=0o700, exist_ok=True)
    p = box_path(b['id'])
    fd = os.open(p + '.tmp', os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, 'w', encoding='utf-8') as f:
        json.dump(b, f, ensure_ascii=False)
    os.replace(p + '.tmp', p)
    for x in box_ids()[BOX_KEEP:]:
        try:
            os.unlink(box_path(x))
        except OSError:
            pass


def box_ids():
    try:
        return sorted((int(x[:-5]) for x in os.listdir(BOX_DIR) if re.fullmatch(r'\d+\.json', x)), reverse=True)
    except OSError:
        return []


def box_read(bid):
    try:
        return json.load(open(box_path(bid), encoding='utf-8'))
    except (OSError, ValueError):
        return None


def box_save(kind, why='', bid=None):
    try:
        with box_rt['lock']:
            b = box_make(kind, why, bid)
            box_write(b)
        return b
    except Exception:
        log('снимок сбоя:', traceback.format_exc())


def box_later(kind, why=''):
    """Снимок в фоне; частые однотипные пропускаем."""
    now = time.time()
    if now - box_rt['ts'].get(kind, 0) < BOX_GAP or inc():
        return
    box_rt['ts'][kind] = now
    threading.Thread(target=box_save, args=(kind, why), daemon=True).start()


def box_inc_run(i):
    """Сбой: сначала снимок (не дольше 8 с), потом проверка и починка — после перезапуска mihomo снимать уже нечего."""
    t = threading.Thread(target=box_save, args=('inc', INC_TITLE.get(i['kind'], 'сбой'), i['id']), daemon=True)
    t.start()
    try:
        if not i.get('cards'):
            inc_cards(i)                            # «проверяю…» — сразу, снимок её не задерживает
    except Exception:
        log('карточка сбоя:', traceback.format_exc())
    t.join(8)
    inc_run()


def box_inc_end(rec):
    """Сбой закрыт — дописываем в снимок, что нашли и чем кончилось."""
    try:
        with box_rt['lock']:
            b = box_read(rec['id'])
            if not b:
                return
            scrub = scrub_maker()
            b['end'], b['cause'], b['why2'], b['how'] = rec.get('end'), scrub(rec.get('cause') or ''), \
                scrub(rec.get('why') or ''), scrub(rec.get('how') or '')
            b['layers'] = [[x['k'], x['ok'], scrub(x['t'])] for x in rec.get('layers') or []]
            b['ev'] = [[t, scrub(x)] for t, x in rec.get('ev') or []]
            box_write(b)
    except Exception:
        log('снимок сбоя, итог:', traceback.format_exc())


def box_text(b, full=False):
    """Снимок обычным текстом (без разметки)."""
    ms = lambda x: '—' if x is None else f'{x} мс' if x else 'НЕТ'
    L = [f'{BOX_KIND.get(b["kind"], b["kind"])} · {time.strftime("%d.%m %H:%M:%S", time.localtime(b["ts"]))} · '
         f'версия {b.get("ver")}', b.get('why') or '']
    if b.get('cause'):
        L += [f'Причина: {b["cause"]}. {b.get("why2") or ""}'.strip(), f'Восстановилось: {b.get("how")}'
              + (f', за {fmt_dur(max(int(b["end"] - b["ts"]), 1))}' if b.get('end') else '')]
    L += ['', f'Сервер: {b.get("cur") or "mihomo не отвечал"}']
    L.append('Связь: ' + ', '.join(f'{k} {ms(x)}' for k, x in (b.get('net') or {}).items()))
    if b.get('srv'):
        L.append('Серверы (порт открывается за · последние замеры VPN):')
        L += [f'  {x["n"]}: {ms(x["tcp"])} · ' + (' '.join(str(d or '✗') for d in x['d']) or 'нет замеров')
              for x in b['srv']]
    L.append('Службы: ' + '; '.join(f'{k} {x}' for k, x in (b.get('svc') or {}).items()))
    c, m = [x[1] for x in b.get('hist') or [] if x[1] is not None], [x[2] for x in b.get('hist') or [] if x[2] is not None]
    if c or m:
        L.append('За 10 минут: ' + ', '.join(([f'процессор {min(c)}–{max(c)}%'] if c else [])
                                             + ([f'память {min(m)}–{max(m)}%'] if m else [])))
    if b.get('top'):
        L.append(b['top'])
    if b.get('tunq'):
        L.append(f'Очередь TUN: {b["tunq"]}')
    lg = b.get('log') or []
    L += ['', 'Ошибки mihomo за 10 минут:'] + ([f'  {x}' for x in (lg if full else lg[:6])] or ['  нет'])
    if b.get('kern'):
        L += ['Ядро:'] + [f'  {x}' for x in (b['kern'] if full else b['kern'][-3:])]
    if full and b.get('layers'):
        L += ['Проверка слоёв:'] + [f'  {"✅" if ok else "❌" if ok is False else "▫️"} {LAYER_RU.get(k, k)}: {t}'
                                    for k, ok, t in b['layers']]
    if full and b.get('ev'):
        L += ['Ход событий:'] + [f'  {time.strftime("%H:%M:%S", time.localtime(t))} {x}' for t, x in b['ev']]
    return '\n'.join(L)


# --- неделя цифрами ---
def week_load():
    try:
        w = json.load(open(WEEK_FILE))
        WEEK['h'], WEEK['s'] = dict(w['h']), dict(w['s'])
    except Exception:
        pass


def week_tick(now=None):
    """Раз в 30 с: процессор и память — в текущий час, качество серверов — из суточных замеров."""
    now = now or time.time()
    hour = int(now // 3600)
    x = HIST[-1] if HIST else {}
    r = WEEK['h'].setdefault(str(hour), {'n': 0, 'c': 0, 'C': 0, 'm': 0})
    if x.get('c') is not None:
        r['n'], r['c'], r['C'] = r['n'] + 1, r['c'] + x['c'], max(r['C'], x['c'])
    r['m'] = max(r['m'], x.get('m') or 0)
    with lock:
        cur = {n: {k: list(b) for k, b in (q_.get('h') or {}).items()} for n, q_ in (state.get('srvq') or {}).items()}
    for n, hs in cur.items():
        WEEK['s'].setdefault(n, {}).update(hs)
    WEEK['h'] = {k: b for k, b in WEEK['h'].items() if hour - int(k) < WEEK_H}
    WEEK['s'] = {n: hs for n, hs in ((n, {k: b for k, b in hs.items() if hour - int(k) < WEEK_H})
                                     for n, hs in WEEK['s'].items()) if hs}


def week_save():
    try:
        with open(WEEK_FILE + '.tmp', 'w') as f:
            json.dump(WEEK, f)
        os.replace(WEEK_FILE + '.tmp', WEEK_FILE)
    except Exception as e:
        log('история за неделю:', e)


def week_bad_hours(hs):
    """«чаще всего 18–21 ч» — если сбои сервера собраны в одной части суток, иначе ''."""
    w = {}
    for k, b in hs.items():
        z = w.setdefault(time.localtime(int(k) * 3600).tm_hour // 3, [0, 0, set()])
        z[0] += b[0]
        z[1] += b[1]
        if b[1]:
            z[2].add(time.strftime('%d', time.localtime(int(k) * 3600)))
    n, f = sum(z[0] for z in w.values()), sum(z[1] for z in w.values())
    if f < 10 or len(w) < 6:
        return ''
    k, z = max(w.items(), key=lambda x: x[1][1] / max(x[1][0], 1))
    # один плохой вечер — ещё не закономерность: нужно хотя бы три разных дня
    return f'чаще всего {k * 3}–{k * 3 + 3} ч' if len(z[2]) >= 3 and z[1] / z[0] >= 2 * f / n else ''


def week_lines():
    wd = ('пн', 'вт', 'ср', 'чт', 'пт', 'сб', 'вс')
    days, L = {}, []
    for k, r in sorted(WEEK['h'].items(), key=lambda x: int(x[0])):
        t = time.localtime(int(k) * 3600)
        days.setdefault(time.strftime('%Y%m%d', t), [wd[t.tm_wday], t.tm_mday, [], []])[2].append(r)
    L.append('Процессор и память (в среднем / пик):')
    for _, (d, md, rs, _x) in days.items():
        n = sum(r['n'] for r in rs)
        L.append(f'  {d} {md:02d}: ' + (f'процессор {sum(r["c"] for r in rs) / n:.0f} / {max(r["C"] for r in rs)}%, '
                                       if n else '') + f'память до {max(r["m"] for r in rs)}%')
    if not days:
        L.append('  данных ещё нет')
    L += ['', 'Серверы, доля неудачных проверок по дням:']
    rows = []
    for name, hs in WEEK['s'].items():
        n, f = sum(b[0] for b in hs.values()), sum(b[1] for b in hs.values())
        if n < SRVQ_MIN:
            continue
        dd = {}
        for k, b in hs.items():
            t = time.localtime(int(k) * 3600)
            z = dd.setdefault((time.strftime('%Y%m%d', t), wd[t.tm_wday]), [0, 0])
            z[0] += b[0]
            z[1] += b[1]
        ok = sum(b[2] for b in hs.values()) / (n - f) if n > f else 0
        bad = week_bad_hours(hs)
        rows.append((f / n, f'{name}: {100 * f / n:.1f}%' + (f', {ok:.0f} мс' if ok else '') + (f', {bad}' if bad else '')
                     + '\n    ' + ' · '.join(f'{k[1]} {100 * b / max(a, 1):.0f}' for k, (a, b) in sorted(dd.items()))))
    L += [f'  {t}' for _, t in sorted(rows)[:15]] or ['  данных ещё мало']
    if len(rows) > 15:
        L.append(f'  …и ещё {len(rows) - 15}')
    return L


def scr_week(uid):
    text = '📈 <b>За 7 дней</b>\n\n' + h('\n'.join(week_lines()))[:3500]
    hrs = len(WEEK['h'])
    if hrs < 48:
        text += f'\n\nИстория копится с версии 2.13, пока {hrs} ч. Только цифры, без сайтов и клиентов.'
    return text, [[btn('🔄 Обновить', 'wk7'), btn('⬅️ Самодиагностика', 'diag')]]


# --- файл для диагностики ---
def diag_file():
    """Один текстовый файл обо всём, без паролей, ключей, сайтов и имён."""
    v, when = vpn(), lambda t: time.strftime('%d.%m %H:%M', time.localtime(t))
    S = [f'Диагностика шлюза, бот {BOT_VERSION}, {time.strftime("%d.%m.%Y %H:%M")}',
         'Пароли, ключи, ссылки, сайты, почта и имена клиентов вырезаны, адреса сокращены.']

    def part(title, fn):
        try:
            body = fn()
        except Exception as e:
            body = f'не собрать: {e}'
        S.append(f'\n===== {title} =====\n{body if isinstance(body, str) else chr(10).join(body)}')

    def common():
        up, ps = uptime_s(), wg_state()['peers'].values()
        la = run(['uname', '-r'], 5).stdout.strip()
        try:
            osn = re.search(r'PRETTY_NAME="?([^"\n]+)', open('/etc/os-release').read()).group(1)
        except Exception:
            osn = '?'
        return [f'Система: {osn}, ядро {la}, ядер процессора {os.cpu_count()}, работает {fmt_dur(up) if up else "?"}',
                f'mihomo {mihomo_version()}, TUN {tun_stack()}, режим {v.get("mode")}, роль: '
                + ('ведомый' if LINK_MODE else 'главный или одиночный'),
                f'Клиентов: {len(ps)}, включено {sum(1 for p in ps if p["enabled"])}; AmneziaWG '
                f'{"есть" if awg_on() else "нет"}; VLESS {"есть" if (state.get("vless") or {}).get("on") else "нет"}',
                f'Процессор: {cpu_line() or "мало данных"}; {hist_summary()}']
    part('Общее', common)
    part('Прямо сейчас', lambda: box_text(box_make('man', 'снимок при сборе файла'), True))
    part('Серверы за сутки', lambda: [f'{n}: {srv_quality(n)}' for n in state.get('srvq') or {}] or 'нет данных')
    part('За 7 дней', week_lines)
    e = state.get('exam')
    part('Самоэкзамен', lambda: f'{when(e["ts"])}: {plain(e["text"])}\nДо починки: {plain(e.get("first") or "—")}\n'
                                f'Действия: {"; ".join(e.get("acts") or []) or "—"}' if e else 'не проводился')
    part('События', lambda: [f'{when(t)} {x}' for t, x in state['events'][-60:]] or 'нет')
    part('Починил сам', lambda: [f'{when(t)} ' + re.sub(r'\s*\n+\s*', ' · ', x)
                                 for t, x in (state.get('quiet_log') or [])[-40:]] or 'ничего')
    part('Последние сбои', lambda: [f'{when(r["ts"])} · {fmt_dur(max(int((r.get("end") or r["ts"]) - r["ts"]), 1))} · '
                                    f'{r.get("cause") or "?"} · {r.get("how") or ""}'
                                    for r in state.get('inc_hist') or []] or 'не было')
    snaps = [b for b in map(box_read, box_ids()) if b]
    part(f'Снимки ({len(snaps)})', lambda: '\n\n-----\n'.join(box_text(b, True) for b in snaps) or 'нет')
    return scrub_maker()('\n'.join(S)) + '\n'


def scr_box(uid, note=''):
    lines = ['📸 <b>Чёрный ящик</b>', '',
             'При сбое, смене сервера и проваленном экзамене бот сохраняет снимок: кто отвечал, службы, нагрузка, ошибки '
             f'mihomo. Хранит {BOX_KEEP} последних. Сайты и клиенты не записываются.', '']
    kb = []
    for x in box_ids()[:10]:
        b = box_read(x)
        if b:
            kb.append([btn(f'{time.strftime("%d.%m %H:%M", time.localtime(b["ts"]))} · {BOX_KIND.get(b["kind"], "?")}'
                           f' · {b.get("cause") or b.get("why") or ""}'[:60], f'box:v{x}')])
    if not kb:
        lines.append('Снимков пока нет.')
    if note:
        lines += ['', note]
    kb.append([btn('📸 Снять сейчас', 'box:go')])
    if is_owner(uid):
        kb.append([btn('📤 Собрать диагностику', 'box:exp')])
    kb.append([btn('⬅️ Самодиагностика', 'diag'), btn('🏠 Меню', 'menu')])
    return '\n'.join(lines), kb


def handle_box(uid, data, chat, mid):
    act = data.split(':', 1)[1]
    if act.startswith('v'):
        b = box_read(act[1:]) if act[1:].isdigit() else None
        if not b:
            return scr_box(uid, 'Этого снимка уже нет.')
        return f'<pre>{h(box_text(b)[:3300])}</pre>', [[btn('⬅️ Чёрный ящик', 'box'), btn('🏠 Меню', 'menu')]]
    if act == 'go':
        def job():
            b = box_save('man', 'снято кнопкой')
            edit(chat, mid, *(handle_box(uid, f'box:v{b["id"]}', chat, mid) if b else
                              scr_box(uid, '⚠️ Снять не вышло, причина в журнале бота.')))
        edit(chat, mid, '📸 Снимаю, до 10 секунд…')
        threading.Thread(target=job, daemon=True).start()
        return None
    if act == 'exp' and is_owner(uid):
        def job():
            try:
                body = diag_file().encode()
                r = tg_file('sendDocument', chat, 'document', time.strftime('diag-%Y%m%d-%H%M.txt'), body,
                            '📤 Диагностика шлюза. Пароли, ключи, сайты и имена клиентов вырезаны, названия серверов '
                            'остались. Перед отправкой можно открыть и проглядеть.')
                note_ = '✅ Файл отправлен.' if r else '⚠️ Файл собран, но отправить его не вышло.'
            except Exception:
                log('файл диагностики:', traceback.format_exc())
                note_ = '⚠️ Собрать не вышло, причина в журнале бота.'
            edit(chat, mid, *scr_box(uid, note_))
        edit(chat, mid, '📤 Собираю диагностику, до 20 секунд…')
        threading.Thread(target=job, daemon=True).start()
        return None
    return scr_box(uid)


SCREENS = {'tor': scr_tor, 'box': scr_box, 'wk7': scr_week, 'exm': scr_exam, 'ntl': scr_quiet, 'blk': scr_block, 'pnl': scr_panel, 'prt': scr_proto, 'wgops': scr_wg_ops, 'svm': scr_svcmon, 'menu': scr_menu, 'status': scr_status, 'servers': scr_servers, 'traffic': scr_traffic,
           'manage': scr_manage, 'notif': scr_notif, 'admins': scr_admins, 'log': scr_log,
           'set': scr_settings, 'em': scr_email, 'subs': scr_subs, 'srv': scr_srv,
           'srvthr': scr_srv_thr, 'vs': scr_vs, 'os': scr_os, 'bk': scr_bk, 'cl': scr_clean, 'wg': scr_wg, 'wgep': scr_wg_ep, 'wgstat': scr_wg_stat, 'swr': scr_sw_route, 'swl': scr_sw_list, 'diag': scr_diag, 'swe': scr_sw_exc, 'svs': scr_svc, 'sw': scr_sw, 'sws': scr_sw_srv, 'swp': scr_sw_prio,
           'swi': lambda uid: scr_sw_choice(uid, 'i'), 'swt': lambda uid: scr_sw_choice(uid, 't')}
# клиентами WireGuard управляют все админы; общие настройки шлюза — только владелец
OWNER_ONLY = ('box:exp', 'blk:w', 'blk:e', 'prt', 'wgmm', 'svm:t', 'svm:storm', 'zt:', 'diag:set:', 'diag:auto', 'vs', 'os', 'bk', 'svc:', 'svcs:', 'admins', 'em', 'adm:', 'wgep',
              'upd:', 'subs', 'sub:', 'srvthr', 'srvt:', 'srvclean', 'pnl')

# ---------------- живые экраны: открытый экран (кроме главного меню) обновляется раз в 3 секунды ----------------
LIVE_PERIOD = 3
LIVE_LEN = 180                     # потом экран остаётся как есть — не дёргать Telegram, если его забыли открытым
LIVE_SKIP = {'menu'}               # главное меню — без живых данных


def live_view(uid, data):
    """Чем перерисовать экран, открытый кнопкой data: функция без аргументов → (text, kb) или None, если
    показывать больше нечего (клиента удалили и т.п.). Только экраны просмотра: действия не повторяются."""
    if data in LIVE_SKIP:
        return None
    if data in SCREENS:
        return lambda: SCREENS[data](uid)
    cmd, _, arg = data.partition(':')
    if cmd == 'wg' and arg.isdigit():
        return lambda: scr_wg(uid, page=int(arg))
    if cmd == 'wgp' and arg:
        def peer():
            pub = peer_by_tag(arg)
            return scr_wg_peer(uid, pub) if pub else None
        return peer
    if data.startswith('sub:v:'):
        pid = data[6:]
        return lambda: scr_sub(uid, pid) if sub_by_id(pid) else None
    if data.startswith('vs:v:'):
        vid = data[5:]
        return lambda: scr_vs_one(uid, vid) if vid in vps_all() else None
    if data.startswith('gw:n:') and not LINK_MODE:
        nid = data[5:]
        return lambda: scr_gw_node(uid, nid) if nid in gw_nodes() else None
    simple = {'gws': lambda: scr_gws(uid), 'zt': lambda: scr_zt(uid), 'upd': lambda: scr_upd(uid),
              'bk:list': lambda: scr_bk_list(uid), 'bk:dst': lambda: scr_bk_dst(uid),
              'gw:adm': lambda: scr_gw_adm(uid)}
    if data in ('gws', 'gw:adm') and LINK_MODE:
        return None
    return simple.get(data)


def live_start(chat, mid, uid, data, shown):
    """После нажатия: если открыт экран просмотра — перерисовывать его, пока не нажмут другую кнопку
    (не дольше LIVE_LEN). Сообщение правится только когда данные изменились."""
    if chat == CLI_CHAT or not mid:
        return
    view = live_view(uid, data)
    if not view:
        return
    tok = os.urandom(4).hex()
    live_rt[chat] = {'tok': tok, 'mid': mid, 'data': data}
    end = time.time() + LIVE_LEN

    def same(a, b):                       # часы «обновлено 16:05:33» сами по себе — не повод править сообщение
        return re.sub(r'\b\d{1,2}:\d\d:\d\d\b', '', a[0]) == re.sub(r'\b\d{1,2}:\d\d:\d\d\b', '', b[0]) \
            and a[1] == b[1]

    def loop():
        last, errs = tuple(shown), 0
        while time.time() < end:
            time.sleep(LIVE_PERIOD)
            if (live_rt.get(chat) or {}).get('tok') != tok:
                return                    # нажали другую кнопку
            if not is_admin(uid) or live_paused():
                break
            try:
                res = view()
            except Exception as e:
                errs += 1
                log('живой экран', data, e)
                if errs >= 3:
                    break
                continue
            errs = 0
            if not res:
                break                     # показывать больше нечего
            res = tuple(res)
            if same(res, last):
                continue
            r = live_edit(chat, mid, tok, live_rt, *res)
            if r is None:
                return
            if not r:
                break                     # сообщение удалили или Telegram не принял — больше не пробуем
            last = res
        if (live_rt.get(chat) or {}).get('tok') == tok:
            live_rt.pop(chat, None)
    threading.Thread(target=loop, daemon=True).start()


def live_stop_remote(uid, chat):
    """Главный правит экран, который прислал ведомый (🏢 Шлюзы, админы): ведомый должен перестать его обновлять."""
    if LINK_MODE:
        return
    try:
        sel = gw_sel(uid)
        if sel == 'm':
            return
        with links_lock:
            lk = links.get(sel)
        if lk:
            lk.send({'t': 'live_stop', 'chat': chat})
    except Exception as e:
        log('связь шлюзов: live_stop', e)

CONFIRM = {
    'mihomo': ('♻️ <b>Перезапустить mihomo?</b>\n\nVPN прервётся на 5–10 секунд, '
               'активные соединения оборвутся.', False),
    'wg': ('🔌 <b>Перезапустить WireGuard?</b>\n\nТуннели клиентов и MikroTik пропадут на несколько секунд, '
           'клиенты на это время потеряют связь.', False),
    'reboot': ('🖥 <b>Перезагрузить сервер?</b>\n\nVPN будет недоступен 1–2 минуты, '
               'клиенты на это время останутся без VPN.', True),
}
UNITS = {'mihomo': ('mihomo', 'mihomo'), 'wg': ('wg-quick@' + WG_IF, 'WireGuard')}


# ---------------- действия ----------------
def speed_test(url, opener, nbytes=SPEED_BYTES, limit=20):
    req = urllib.request.Request(url, headers={'Range': f'bytes=0-{nbytes - 1}', 'User-Agent': 'curl/8.5'})
    t0 = time.time()
    n = 0
    with opener.open(req, timeout=30) as r:
        while n < nbytes and time.time() - t0 < limit:
            chunk = r.read(262144)
            if not chunk:
                break
            n += len(chunk)
    return n, max(time.time() - t0, 0.001)


def direct_test_url():
    # российское зеркало: скорость канала провайдера без VPN и без замедлений зарубежных направлений
    for base in ('https://mirror.yandex.ru/ubuntu-releases/24.04/', 'https://mirror.selectel.ru/ubuntu-releases/24.04/'):
        try:
            with direct_opener.open(urllib.request.Request(base, headers={'User-Agent': 'curl/8.5'}), timeout=10) as r:
                m = re.search(r'ubuntu-24\.04[\d.]*-live-server-amd64\.iso', r.read().decode('utf-8', 'ignore'))
            if m:
                return base + m.group(0)
        except Exception as e:
            log('speed mirror', base, e)
    return None


# ---------------- настоящий пинг ----------------
PING_N = 10
PING_HOST = 'cp.cloudflare.com'      # отвечает 204 и держит keep-alive


def link_server(link):
    """(имя, сервер) из ссылки vless/trojan/ss/hysteria/vmess."""
    link = link.strip()
    if link.startswith('vmess://'):
        try:
            raw = link[8:]
            j = json.loads(base64.b64decode(raw + '=' * (-len(raw) % 4)).decode('utf-8', 'ignore'))
            return j.get('ps', ''), j.get('add', '')
        except Exception:
            return None
    if '://' not in link:
        return None
    try:
        u = urllib.parse.urlsplit(link)
        return urllib.parse.unquote(u.fragment), u.hostname or ''
    except Exception:
        return None


def server_addr(name):
    """Адрес сервера подписки по имени — из файла провайдера mihomo."""
    for sb in subs():
        nm = name
        if sb.get('prefix') and nm.startswith(sb['prefix']):
            nm = nm[len(sb['prefix']):]
        try:
            text = open(os.path.join(PROV_DIR, sb['id'] + '.yaml'), encoding='utf-8', errors='ignore').read()
        except Exception:
            continue
        if re.search(r'^proxies:', text, re.M):
            body = text.split('proxies:', 1)[1]
            for chunk in re.split(r'\n\s*-\s+(?=\{|name|["\']name)', '\n' + body):
                m = re.search(r'["\']?name["\']?\s*:\s*["\']?(.+?)["\']?\s*(?:,|\n|$)', chunk)
                if m and m.group(1).strip() == nm:
                    s = re.search(r'["\']?server["\']?\s*:\s*["\']?([A-Za-z0-9.:\[\]-]+)', chunk)
                    if s:
                        return s.group(1).strip('[]')
            continue
        raw = text.strip()
        if '://' not in raw:
            try:
                raw = base64.b64decode(raw + '=' * (-len(raw) % 4)).decode('utf-8', 'ignore')
            except Exception:
                continue
        for line in re.split(r'\s+', raw):
            r = link_server(line)
            if r and r[0] == nm and r[1]:
                return r[1]
    return None


def ping_icmp(host, n=PING_N):
    """→ список RTT в мс (None — потеря) или None, если ICMP не проходит совсем."""
    try:
        r = subprocess.run(['ping', '-n', '-c', str(n), '-i', '0.3', '-W', '2', host],
                           capture_output=True, text=True, timeout=n * 2.5 + 10)
    except Exception:
        return None
    got = {int(m.group(1)): float(m.group(2)) for m in re.finditer(r'icmp_seq=(\d+).*?time=([\d.]+)', r.stdout)}
    if not got:
        return None
    return [got.get(i) for i in range(1, n + 1)]


def ping_http(host, proxy=None, n=PING_N, info=None):
    """RTT по одному TCP-соединению (keep-alive): каждый запрос — один круг до сервера и обратно.
    proxy — (адрес, порт) HTTP-прокси mihomo: тогда замер идёт через VPN.
    info — словарь: туда кладётся цепочка mihomo (через какой сервер реально пошло соединение)."""
    out = []
    s = None
    try:
        if proxy:
            s = socket.create_connection(proxy, timeout=10)
            s.sendall(f'CONNECT {host}:80 HTTP/1.1\r\nHost: {host}:80\r\n\r\n'.encode())
            if b' 200' not in http_head(s).split(b'\r\n', 1)[0]:
                raise RuntimeError('прокси не открыл соединение')
        else:
            s = socket.create_connection((host, 80), timeout=10)
        s.settimeout(3)
        req = (f'HEAD /generate_204 HTTP/1.1\r\nHost: {host}\r\nUser-Agent: curl/8.5\r\n'
               'Connection: keep-alive\r\n\r\n').encode()
        s.sendall(req)                      # прогрев: первый запрос дольше (DNS, рукопожатия)
        http_head(s)
        if proxy and info is not None:
            info['chain'] = conn_chain(host)
        for _ in range(n):
            t0 = time.time()
            try:
                s.sendall(req)
                http_head(s)
                out.append((time.time() - t0) * 1000)
            except Exception:
                out.append(None)
                break
            time.sleep(0.2)
    finally:
        if s:
            s.close()
    out += [None] * (n - len(out))
    return out


def conn_chain(host):
    """Цепочка mihomo для открытого соединения с host: ['🇳🇱 NL', 'AUTO', 'PROXY'] или ['DIRECT']."""
    try:
        for c in (api('/connections') or {}).get('connections') or []:
            if (c.get('metadata') or {}).get('host') == host:
                return c.get('chains') or []
    except Exception:
        pass
    return None


def http_head(s):
    buf = b''
    while b'\r\n\r\n' not in buf:
        chunk = s.recv(4096)
        if not chunk:
            raise RuntimeError('соединение закрыто')
        buf += chunk
        if len(buf) > 65536:
            break
    return buf


def ping_stats(rtts):
    ok = [x for x in rtts if x is not None]
    loss = round(100 * (len(rtts) - len(ok)) / max(len(rtts), 1))
    if not ok:
        return f'нет ответа (потери {loss}%)'
    jit = sum(abs(a - b) for a, b in zip(ok, ok[1:])) / max(len(ok) - 1, 1)
    return f'{min(ok):.0f} / {sum(ok) / len(ok):.0f} / {jit:.0f} мс · потери {loss}%'


def flow_ping(cur):
    """Три замера: до VPN-сервера (ICMP), через VPN (до Google), напрямую (Яндекс)."""
    res = []
    addr = server_addr(cur) if cur and cur != '?' else None
    if addr:
        r = ping_icmp(addr)
        res.append(('🛰 До VPN-сервера', ping_stats(r) if r else 'ICMP закрыт на сервере',
                    f'{h(addr)}, ICMP напрямую'))
    else:
        res.append(('🛰 До VPN-сервера', 'адрес сервера не найден', ''))
    try:
        info = {}
        st = ping_stats(ping_http(PING_HOST, ('127.0.0.1', int(PROXY_URL.rsplit(':', 1)[1])), info=info))
        ch = info.get('chain')
        if ch and ch[0] == 'DIRECT':
            src = '⚠️ соединение пошло напрямую, а не через VPN — нажмите «Применить» в ⚙️ Настройки → Маршрутизация'
        else:
            src = f'сервер {h(ch[0] if ch else cur)} → Cloudflare'
        res.append(('🔒 Через VPN', st, src))
    except Exception as ex:
        res.append(('🔒 Через VPN', f'ошибка ({h(str(ex))[:60]})', ''))
    r = ping_icmp('77.88.8.8')
    if r:
        res.append(('🏠 Напрямую', ping_stats(r), 'Яндекс, ICMP'))
    else:
        try:
            res.append(('🏠 Напрямую', ping_stats(ping_http('ya.ru')), 'Яндекс, TCP'))
        except Exception as ex:
            res.append(('🏠 Напрямую', f'ошибка ({h(str(ex))[:60]})', ''))
    return res


# ---------------- «🔎 Куда идёт сайт» ----------------
SITE_TO = 10
site_last = {}          # uid → последний проверенный адрес (для кнопок «всегда через VPN / напрямую»)
RULE_RU = {
    ('GeoSite', 'ru-blocked'): 'в списке заблокированных в РФ',
    ('GeoIP', 'ru-blocked'): 'IP из списка заблокированных в РФ',
    ('GeoSite', 'category-ai-ru'): 'российский ИИ-сервис',
    ('GeoSite', 'category-ai-!cn'): 'зарубежный ИИ-сервис',
    ('GeoSite', 'ru-available-only-inside'): 'сайт работает только из России',
    ('GeoSite', 'category-ru'): 'российский сервис',
    ('GeoIP', 'RU'): 'сервер сайта находится в России',
    ('DomainSuffix', 'ru'): 'российский домен .ru',
    ('DomainSuffix', 'xn--p1ai'): 'российский домен .рф',
    ('DomainSuffix', 'su'): 'домен .su',
}


def proxy_port():
    return int(PROXY_URL.rsplit(':', 1)[1])


def site_host(text):
    t = text.strip()
    if '://' not in t:
        t = 'https://' + t
    try:
        u = urllib.parse.urlsplit(t)
        host = (u.hostname or '').rstrip('.').lower()
        host = host.encode('idna').decode()
        port = u.port or (80 if u.scheme == 'http' else 443)
    except Exception:
        return None, None
    if not re.match(r'^(?:[a-z0-9-]{1,63}\.)+[a-z0-9-]{2,63}$', host) and not IP_RE.match(host):
        return None, None
    return host, port


def rule_text(rule, payload, chains):
    v = vpn()
    if rule in ('DomainSuffix', 'IPCIDR', 'Domain') and payload:
        p = payload.split('/')[0] if rule == 'IPCIDR' else payload
        if any(x == payload or x.split('/')[0] == p for x in v.get('rules_proxy', [])):
            return f'ваше исключение «всегда через VPN»: {payload}'
        if any(x == payload or x.split('/')[0] == p for x in v.get('rules_direct', [])):
            return f'ваше исключение «всегда напрямую»: {payload}'
    if rule == 'IPCIDR':
        try:
            if any(ipaddress.ip_network(payload).subnet_of(n) for n in PRIVATE + [ipaddress.ip_network('100.64.0.0/10')]):
                return 'локальная сеть'
        except ValueError:
            pass
    if any(c.startswith('VIA-') for c in chains or []):
        pid = next(c for c in chains if c.startswith('VIA-'))[4:]
        sb = sub_by_id(pid)
        return f'сервис через подписку «{sb["name"] if sb else pid}» ({rule} {payload})'
    if rule == 'Match':
        return 'всё остальное (правило по умолчанию)'
    return RULE_RU.get((rule, payload)) or f'{rule} {payload}'.strip()


def mihomo_dial_error(host, sport):
    """Если mihomo не смог соединиться, правило есть только в его журнале."""
    r = run(['journalctl', '-u', 'mihomo', '--since', '-2min', '-o', 'cat', '--no-pager'], 15)
    for line in reversed((r.stdout or '').splitlines()):
        m = re.search(r'dial (\S+) \(match ([^/)]*)/?([^)]*)\) [\d.]+:(\d+) --> ([^:\s]+):\d+ error: (.*?)"?$', line)
        if m and m.group(5) == host and (not sport or int(m.group(4)) == sport):
            return {'chain': m.group(1), 'rule': m.group(2), 'payload': m.group(3), 'err': m.group(6)}
    return None


def https_probe(sock, host, path='/'):
    """TLS с проверкой сертификата и HEAD-запрос поверх уже открытого соединения → код ответа"""
    ctx = ssl.create_default_context()
    ss = ctx.wrap_socket(sock, server_hostname=host)
    ss.sendall(f'HEAD {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: {CHROME_UA}\r\nAccept: */*\r\n'
               'Connection: close\r\n\r\n'.encode())
    line = http_head(ss).split(b'\r\n', 1)[0].decode('latin-1', 'ignore')
    m = re.match(r'HTTP/\S+ (\d{3})', line)
    return int(m.group(1)) if m else 0


def probe_err(ex):
    e = str(ex)
    if isinstance(ex, ssl.SSLCertVerificationError) or 'CERTIFICATE_VERIFY_FAILED' in e:
        return 'подменён сертификат (похоже на заглушку провайдера)'
    if isinstance(ex, (socket.timeout, TimeoutError)) or 'timed out' in e:
        return 'нет ответа (таймаут)'
    if isinstance(ex, ConnectionResetError) or 'reset' in e.lower():
        return 'соединение сброшено (похоже на блокировку)'
    if 'Name or service not known' in e or 'getaddrinfo' in e or 'nodename' in e:
        return 'адрес не находится в DNS'
    if 'refused' in e.lower():
        return 'соединение отклонено'
    if 'EOF' in e or 'eof' in e:
        return 'соединение оборвалось'
    return e[:120]


def site_conn(host, sport, wait=1.5):
    """Соединение в mihomo по нашему исходному порту: правило и цепочка (mihomo регистрирует его не сразу)."""
    t_end = time.time() + wait
    while True:
        for c in (api('/connections') or {}).get('connections') or []:
            md = c.get('metadata') or {}
            if md.get('host') == host and str(md.get('sourcePort')) == str(sport):
                return c
        if time.time() >= t_end:
            return None
        time.sleep(0.15)


def site_via_gateway(host, port):
    """Как пойдёт клиент: через mihomo, по тем же правилам."""
    res = {'rule': None, 'payload': '', 'chains': [], 'code': None, 'err': '', 'ms': None}
    s = None
    sport = 0
    t0 = time.time()
    try:
        s = socket.create_connection(('127.0.0.1', proxy_port()), timeout=SITE_TO)
        s.settimeout(SITE_TO)
        sport = s.getsockname()[1]
        s.sendall(f'CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n\r\n'.encode())
        head = http_head(s).split(b'\r\n', 1)[0]
        c = site_conn(host, sport)
        if c:
            res.update(rule=c.get('rule'), payload=c.get('rulePayload', ''), chains=c.get('chains') or [])
        if b' 200' not in head:
            raise RuntimeError('шлюз не смог открыть соединение')
        res['code'] = https_probe(s, host) if port == 443 else 0
        res['ms'] = (time.time() - t0) * 1000
    except Exception as ex:
        res['err'] = probe_err(ex)
    finally:
        if s:
            try:
                s.close()
            except Exception:
                pass
    if not res['rule'] or res['err']:
        time.sleep(0.3)
        d = mihomo_dial_error(host, sport)
        if d:       # mihomo отвечает «200» ещё до соединения, настоящая причина — в его журнале
            if not res['rule']:
                res.update(rule=d['rule'], payload=d['payload'], chains=[d['chain']])
            res['code'] = None
            res['err'] = ('напрямую: ' if d['chain'] == 'DIRECT' else 'VPN-сервер не смог открыть сайт: ') \
                + dial_err_text(d['err'])
    return res


def dial_err_text(e):
    low = e.lower()
    for pat, txt in (('i/o timeout', 'нет ответа'), ('timeout', 'нет ответа'), ('deadline exceeded', 'нет ответа'),
                     ('refused', 'соединение отклонено'), ('no such host', 'адрес не находится в DNS'),
                     ("couldn't find ip", 'адрес не находится в DNS'), ('dns resolve failed', 'не удалось узнать адрес (DNS)'),
                     ('reset', 'соединение сброшено'),
                     ('network is unreachable', 'сеть недоступна'), ('eof', 'соединение оборвалось')):
        if pat in low:
            return txt
    return e[-120:]


def site_direct(host, port):
    """Напрямую с сервера, мимо VPN: открывается ли сайт у провайдера."""
    t0 = time.time()
    s = None
    try:
        s = socket.create_connection((host, port), timeout=8)
        s.settimeout(8)
        code = https_probe(s, host) if port == 443 else 0
        return {'code': code, 'ms': (time.time() - t0) * 1000, 'err': ''}
    except Exception as ex:
        return {'code': None, 'ms': None, 'err': probe_err(ex)}
    finally:
        if s:
            try:
                s.close()
            except Exception:
                pass


def site_ips(host):
    try:
        d = api(f'/dns/query?name={q(host)}&type=A', timeout=8) or {}
        return [a.get('data') for a in d.get('Answer') or [] if a.get('type') == 1][:4]
    except Exception:
        return []


def fmt_probe(r):
    if r.get('code'):
        return f'✅ открывается (ответ {r["code"]}, {r["ms"] / 1000:.1f} с)'
    if r.get('code') == 0 and not r.get('err'):
        return f'✅ соединение есть ({r["ms"] / 1000:.1f} с)'
    return f'🔴 {h(r.get("err") or "не открывается")}'


def site_check(uid, host, port):
    via = site_via_gateway(host, port)
    direct = site_direct(host, port)
    ips = site_ips(host)
    chains = via['chains'] or []
    is_direct = chains[:1] == ['DIRECT']
    lines = [f'🔎 <b>{h(host)}</b>' + (f':{port}' if port not in (80, 443) else ''), '']
    if via['rule']:
        lines.append(f'🧭 Правило: {h(rule_text(via["rule"], via["payload"], chains))}')
        srv = chains[0] if chains else '?'
        if srv in (SELECT_GROUP, AUTO_GROUP) or srv.startswith(('SUB-', 'VIA-')):
            try:
                srv = mode_and_current()[1]
            except Exception:
                pass
        lines.append('➡️ Идёт: ' + ('🏠 <b>напрямую</b>' if is_direct else f'🔒 <b>через VPN</b>, сервер {h(srv)}'))
    else:
        lines.append('🧭 Правило определить не удалось (mihomo не ответил).')
    lines.append('')
    lines.append(f'{"🏠" if is_direct else "🔒"} Как откроют клиенты: {fmt_probe(via)}')
    if not is_direct:
        lines.append(f'🏠 Напрямую, мимо VPN: {fmt_probe(direct)}')
    if ips:
        lines.append(f'🌐 DNS шлюза: <code>{h(", ".join(ips))}</code>')
    lines.append('')
    ok_via = bool(via.get('code')) or (via.get('code') == 0 and not via.get('err'))
    ok_dir = bool(direct.get('code')) or (direct.get('code') == 0 and not direct.get('err'))
    if ok_via:
        lines.append('✅ Всё в порядке.' + ('' if is_direct or not ok_dir or via['rule'] != 'Match' else
                     ' Напрямую сайт тоже открывается — если ему нужен российский IP (банк, госсервис, '
                     'стриминг), добавьте «Всегда напрямую».'))
    elif is_direct:
        lines.append('⚠️ Сайт должен идти напрямую, но напрямую не открывается. Если он заблокирован или '
                     'замедлен — добавьте «🔒 Всегда через VPN».')
    elif ok_dir:
        lines.append('⚠️ Через VPN не открывается, а напрямую — да. Похоже, сайт не пускает зарубежные IP: '
                     'добавьте «🏠 Всегда напрямую».')
    else:
        lines.append('🔴 Не открывается ни через VPN, ни напрямую: возможно, сайт сейчас не работает или '
                     'недоступен VPN-сервер (проверьте 🌍 Серверы).')
    site_last[uid] = host
    kb = [[btn('🔒 Всегда через VPN', 'site:p'), btn('🏠 Всегда напрямую', 'site:d')],
          [btn('🔎 Другой сайт', 'site'), btn('⬅️ Маршрутизация', 'swr')]]
    return '\n'.join(lines), kb


def site_prompt(uid):
    awaiting[uid] = ('site', None)
    return ('🔎 <b>Куда идёт сайт</b>\n\nОтправьте адрес сайта или ссылку, например <code>youtube.com</code> или '
            '<code>https://www.gosuslugi.ru/</code>.\n\nБот покажет, по какому правилу и через какой сервер его '
            'откроют клиенты, и проверит, открывается ли он через VPN и напрямую.\n\nОтмена: /cancel',
            [[btn('✖️ Отмена', 'swr')]])


def handle_site(uid, data, chat, mid):
    act = data.split(':')[1] if ':' in data else ''
    if act in ('p', 'd'):
        host = site_last.get(uid)
        t = norm_target(host or '')
        if not t:
            return site_prompt(uid)
        v = vpn()
        key, other = ('rules_proxy', 'rules_direct') if act == 'p' else ('rules_direct', 'rules_proxy')
        with lock:
            if t in v[other]:
                v[other].remove(t)
            if t not in v[key]:
                v[key].append(t)
            save_state()
        add_event(f'{admin_name(uid)} добавил исключение: {t} — ' + ('через VPN' if act == 'p' else 'напрямую'))
        return scr_sw_exc(uid, f'✅ <code>{h(t)}</code> — ' + ('всегда через VPN' if act == 'p' else 'всегда напрямую')
                          + '.\nНажмите «Применить», чтобы заработало (VPN прервётся на 5–10 секунд).')
    return site_prompt(uid)


def handle_site_input(uid, chat, text):
    host, port = site_host(text)
    if not host:
        send(chat, 'Не понял адрес. Пример: <code>youtube.com</code>. Ещё раз или /cancel.')
        return
    awaiting.pop(uid, None)
    r = send(chat, f'🔎 Проверяю <b>{h(host)}</b>: правило, путь, доступность через VPN и напрямую (до 30 секунд)…')
    try:
        t, kb = site_check(uid, host, port)
    except Exception as ex:
        log('site_check:', traceback.format_exc())
        t, kb = f'⚠️ Ошибка проверки: <code>{h(str(ex))[:200]}</code>', [[btn('⬅️ Маршрутизация', 'swr')]]
    if r:
        edit(chat, r['message_id'], t, kb)
    else:
        send(chat, t, kb)


def flow_speed(chat, mid):
    kb = [[btn('🔁 Ещё раз', 'speed'), btn('🏠 Меню', 'menu')]]
    if not speed_lock.acquire(blocking=False):
        edit(chat, mid, '⚡ Тест уже идёт, подождите немного.', kb)
        return
    try:
        try:
            _, cur = mode_and_current()
        except Exception:
            cur = '?'
        res = {}
        steps = [('vpn', '🔒 Через VPN', SPEED_URL, proxy_opener, f'сервер {h(cur)}, файл с Hetzner (Германия)'),
                 ('direct', '🏠 Без VPN (канал провайдера)', None, direct_opener, 'зеркало Яндекса, Россия')]
        head = '⚡ <b>Тест скорости</b>\n\n'
        edit(chat, mid, head + '⏳ 📶 Пинг: 10 замеров в каждую сторону…')
        try:
            pings = flow_ping(cur)
        except Exception as ex:
            log('ping:', traceback.format_exc())
            pings = [('📶 Пинг', f'ошибка ({h(str(ex))[:80]})', '')]
        ptxt = ('📶 <b>Пинг</b> <i>(мин / средн / джиттер)</i>\n'
                + '\n'.join(f'{t}: <b>{v}</b>' + (f'\n<i>{src}</i>' if src else '') for t, v, src in pings))
        for key, title, url, opener, src in steps:
            body = '\n'.join(f'{t}: <b>{res[k]}</b>' for k, t, *_ in steps if k in res)
            edit(chat, mid, f'{head}{ptxt}\n\n{body}\n⏳ {title}…')
            try:
                url = url or direct_test_url()
                if not url:
                    raise RuntimeError('зеркало недоступно')
                n, dt = speed_test(url, opener)
                res[key] = f'{fmt_mbit(n / dt)}'
            except Exception as e:
                res[key] = f'ошибка ({h(str(e))[:80]})'
        lines = ['⚡ <b>Тест скорости</b>', '', ptxt, '', '🚀 <b>Скорость загрузки</b>']
        for key, title, _, _, src in steps:
            lines.append(f'{title}: <b>{res[key]}</b>\n<i>{src}</i>')
        lines += ['', '<i>Если через VPN заметно медленнее, чем без него, попробуйте другой сервер в 🌍 Серверы. '
                      'Джиттер — насколько скачет пинг: для звонков и игр лучше до 20 мс.</i>']
        text = '\n'.join(lines)
    finally:
        speed_lock.release()
    edit(chat, mid, text, kb)


def grant_access(aid, name, by_uid):
    with lock:
        state['admins'][str(aid)] = {'name': name, 'notify': default_notify()}
        state['pending'].pop(str(aid), None)
        save_state()
    add_event(f'{admin_name(by_uid)} добавил администратора {name}')
    return send(int(aid), '✅ Вам выдан доступ к VPN-боту. Нажмите /start')


def handle_access_request(cq, uid, data, chat, mid):
    if not is_owner(uid):
        tg('answerCallbackQuery', callback_query_id=cq['id'], text='Только для владельца')
        return
    tg('answerCallbackQuery', callback_query_id=cq['id'])
    aid = data[4:]
    with lock:
        req = state['pending'].pop(aid, None)
        save_state()
    name = req['name'] if req else aid
    if data.startswith('acc:'):
        grant_access(aid, name, uid)
        edit(chat, mid, f'✅ Доступ выдан: {h(name)}')
    else:
        with lock:
            state['rejected'][aid] = time.time()
            save_state()
        edit(chat, mid, f'❌ Запрос отклонён: {h(name)} (повторные запросы 24 часа игнорируются)')


def handle_sw(uid, data, chat, mid):
    v = vpn()
    who = admin_name(uid)
    if data.startswith('swm:'):
        m = data[4:]
        with lock:
            if m in PRESETS:
                v['mode'] = m
                v['interval'], v['tolerance'] = PRESETS[m]
            elif m == 'priority':
                v['mode'] = 'priority'
            v['manual'] = False
            save_state()
        last_manual[0] = time.time()
        if m == 'priority':
            prio_tick(force=True)
        else:
            api(f'/proxies/{SELECT_GROUP}', 'PUT', {'name': AUTO_GROUP})
        add_event(f'{who}: режим переключения «{MODES[v["mode"]]}»')
        return scr_sw(uid, '✅ Режим выбран' + ('. Нажмите «Применить», чтобы новые значения заработали.'
                                                if vpn_dirty(v) else ''))
    if data.startswith(('swi:', 'swt:')):
        val = int(data[4:])
        with lock:
            v['interval' if data[2] == 'i' else 'tolerance'] = val
            v['mode'] = detect_mode(v)
            save_state()
        return scr_sw(uid)
    if data.startswith('swea:'):
        awaiting[uid] = ('rule_add', 'rules_direct' if data[5:] == 'd' else 'rules_proxy')
        where = 'напрямую' if data[5:] == 'd' else 'через VPN'
        return (f'➕ <b>Всегда {where}</b>\n\nОтправьте домен, ссылку или IP. Можно несколько через пробел, например:\n'
                '<code>sberbank.ru gosuslugi.ru 5.255.255.0/24</code>\n\nОтмена: /cancel',
                [[btn('✖️ Отмена', 'swe')]])
    if data.startswith('swed:'):
        _, out, t = data.split(':', 2)
        key = 'rules_direct' if out == 'd' else 'rules_proxy'
        with lock:
            v[key] = [x for x in v.get(key, []) if tag(x) != t]
            save_state()
        return scr_sw_exc(uid, '🗑 Удалено')
    if data == 'swmt':
        t = manual_ttl(v)
        with lock:
            v['manual_ttl'] = MANUAL_TTLS[(MANUAL_TTLS.index(t) + 1) % len(MANUAL_TTLS)]
            if v.get('manual') and not v.get('svc_pin'):
                v['manual_since'] = time.time()
            save_state()
        return scr_sw(uid)
    if data == 'swrk':
        with lock:
            v['auto_rank'] = not v.get('auto_rank', True)
            save_state()
        add_event(f'{who} {"включил" if v["auto_rank"] else "выключил"} умный порядок серверов')
        prio_tick()
        return scr_sw_prio(uid)
    if data == 'swsc':
        with lock:
            v['svc_check'] = not v.get('svc_check', True)
            if not v['svc_check'] and v.get('svc_pin'):
                v.pop('svc_pin', None)
            save_state()
        add_event(f'{who} {"включил" if v["svc_check"] else "выключил"} проверку Telegram и YouTube')
        return scr_sw(uid)
    if data.startswith('swl:'):
        k = data[4:]
        with lock:
            cur = list(v.get('list_svc', LIST_DEFAULT))
            if k == '+all':
                cur = list(LIST_CATALOG)
            elif k == '+def':
                cur = list(LIST_DEFAULT)
            elif k in LIST_CATALOG:
                cur = [x for x in cur if x != k] if k in cur else cur + [k]
            v['list_svc'] = [x for x in LIST_CATALOG if x in cur]
            save_state()
        return scr_sw_list(uid)
    if data.startswith('swr:'):
        with lock:
            v['routing'] = data[4:] if data[4:] in ROUTING else 'all'
            save_state()
        return scr_sw_route(uid)
    if data.startswith('swx:'):
        names = [p['name'] for p in servers()]
        name = next((n for n in names if tag(n) == data[4:]), None)
        if name:
            with lock:
                if name in v['excluded']:
                    v['excluded'].remove(name)
                elif len([n for n in names if n not in v['excluded']]) > 1:
                    v['excluded'].append(name)
                else:
                    return scr_sw_srv(uid, '⚠️ Хотя бы один сервер должен остаться в автовыборе.')
                save_state()
        return scr_sw_srv(uid)
    if data.startswith(('swu:', 'swtop:')):
        order = prio_order(v, servers())
        t = data.split(':', 1)[1]
        name = next((n for n in order if tag(n) == t), None)
        if name:
            i = order.index(name)
            order.pop(i)
            order.insert(0 if data.startswith('swtop:') else max(i - 1, 0), name)
            with lock:
                v['priority'] = order
                save_state()
            prio_tick()
        return scr_sw_prio(uid)
    back = {'r': scr_sw_route, 'e': scr_sw_exc, 's': scr_svc, 'l': scr_sw_list}.get(data.rsplit(':', 1)[-1] if ':' in data else '', scr_sw)
    if data.startswith('swapply'):
        edit(chat, mid, '⏳ Применяю настройки, VPN прервётся на 5–10 секунд…')
        try:
            apply_vpn_config(v)
            time.sleep(5)
            if v['mode'] == 'priority' and not v['manual']:
                prio_tick(force=True)
            add_event(f'{who} применил настройки VPN ({MODES[v["mode"]]}, {ROUTING[v["routing"]][0]})')
            notify('actions', f'👤 {h(who)} изменил настройки VPN: {MODES[v["mode"]]}, '
                              f'{ROUTING[v["routing"]][0]}', exclude=uid)
            return back(uid, '✅ Настройки применены')
        except Exception as ex:
            return back(uid, f'🔴 Не удалось применить: <code>{h(str(ex))[:300]}</code>')
    if data.startswith('swreset'):
        a = v.get('applied') or {}
        with lock:
            v['interval'] = a.get('interval', v['interval'])
            v['tolerance'] = a.get('tolerance', v['tolerance'])
            v['excluded'] = list(a.get('excluded', v['excluded']))
            v['routing'] = a.get('routing', v.get('routing', 'all'))
            v['tor_mode'] = a.get('tor_mode', 'vpn')
            v['rules_direct'] = list(a.get('rules_direct', v.get('rules_direct', [])))
            v['rules_proxy'] = list(a.get('rules_proxy', v.get('rules_proxy', [])))
            v['svc'] = dict(a.get('svc', v.get('svc', {})))
            v['list_svc'] = list(a.get('list_svc', v.get('list_svc', LIST_DEFAULT)))
            v['mode'] = a.get('mode') or detect_mode(v)
            v['mode'] = 'priority' if v['mode'] == 'priority' else detect_mode(dict(v, mode=''))
            save_state()
        if v['mode'] == 'priority':
            prio_tick(force=True)
        elif not v['manual']:
            api(f'/proxies/{SELECT_GROUP}', 'PUT', {'name': AUTO_GROUP})
        return back(uid, '↩️ Изменения отменены' + (
            '' if not vpn_dirty(v) else '. Остался только переход конфига на новый формат — нажмите «Применить».'))
    return scr_sw(uid)


def handle_wg(uid, data, chat, mid):
    w = wg_state()
    who = admin_name(uid)
    cmd, _, arg = data.partition(':')
    if cmd == 'wg':
        return scr_wg(uid, page=int(arg or 0))
    if cmd in ('wgepd', 'wgepi'):
        d = cmd == 'wgepd'
        awaiting[uid] = ('wg_ep', 'd' if d else 'i')
        return (('✏️ <b>Домен для подключения</b>\n\nОтправьте имя, например <code>vpn.example.ru</code> или '
                 'DDNS MikroTik <code>xxxx.sn.mynetname.net</code>. Можно с портом: <code>vpn.example.ru:51820</code>.'
                 if d else
                 '✏️ <b>IP для подключения</b>\n\nОтправьте внешний IP, например <code>203.0.113.10</code>, '
                 'или локальный <code>192.168.1.10</code>. Можно с портом.') + '\n\nОтмена: /cancel',
                [[btn('✖️ Отмена', 'wgep')]])
    if cmd == 'wgepx':
        wg_set_ep(arg, '')
        add_event(f'{who} убрал ' + ('домен' if arg == 'd' else 'IP') + ' для WireGuard')
        return scr_wg_ep(uid, '🗑 Убрано')
    if cmd == 'wgepc':
        edit(chat, mid, '🔎 Проверяю домен…')
        return scr_wg_ep(uid, check_domain(wg_eps().get('domain') or '')[1])
    if cmd in ('wgepm', 'wgmm'):
        back = 'wg' if cmd == 'wgmm' else 'wgep'
        proto_rt[('mass_back', uid)] = back
        n, letters, by = mass_count()
        if not email_cfg()['smtp'].get('host'):
            return scr_wg(uid, '📧 Почта для отправки не настроена (⚙️ Настройки → 📧 Почта).') if back == 'wg' \
                else scr_wg_ep(uid, '📧 Почта для отправки не настроена (⚙️ Настройки → 📧 Почта).')
        if arg in ('d', 'i') or not both_eps():
            v = arg if arg in ('d', 'i') else ''
            parts = ', '.join(f'{PROTO_ICON[k]} {PROTO_RU[k]} — {c}' for k, c in sorted(by.items()))
            return (f'📧 <b>Разослать конфиги всем?</b>\n\n{n} клиентам с сохранённой почтой уйдут письма с их '
                    f'конфигами (по письму на каждый протокол клиента: {parts}), адрес '
                    f'<code>{h(wg_endpoint(v or None))}</code>.\n\n'
                    'Ключи не меняются: старые конфиги продолжат работать. Удобно, если что-то сломалось или '
                    'сменился адрес — у всех сразу будет свежий конфиг.',
                    [[btn(f'✅ Разослать ({letters})', f'wgepmg:{v}'), btn('✖️ Отмена', back)]])
        return via_choice('📧 <b>Разослать конфиги всем</b>', cmd, back)
    if cmd == 'wgepmg':
        return wg_mass(uid, chat, mid, arg or None)
    if cmd == 'wgepmo':
        old, by_ip, _ = ep_stale()
        fix = {x for x in old + by_ip if mass_target(wg_state()['peers'][x])}
        if not fix:
            return scr_wg_ep(uid, 'Рассылать некому.')
        if arg != 'go':
            e = wg_eps()
            proto_rt[('mass_back', uid)] = 'wgep'
            return (f'📧 <b>Разослать новые конфиги {len(fix)} клиентам?</b>\n\nВ них будет адрес '
                    f'<code>{h(e.get("domain") or e.get("ip") or "?")}</code>. Ключи не меняются.',
                    [[btn('✅ Разослать', 'wgepmo:go'), btn('✖️ Отмена', 'wgep')]])
        proto_rt[('mass_back', uid)] = 'wgep'
        return wg_mass(uid, chat, mid, 'd' if wg_eps().get('domain') else None, only=fix)
    if cmd == 'wgadd':
        if arg not in KIND_RU:
            arg = 'phone'
        awaiting[uid] = ('wg_name', arg)
        ex = {'mikrotik': 'MikroTik дача', 'phone': 'Телефон Ивана', 'pc': 'Ноутбук Маши'}.get(arg, 'Телефон')
        return (f'➕ <b>Новый клиент: {KIND_RU[arg]}</b>\n\nКак его назвать? Например: <code>{ex}</code>'
                + '\n\nОтмена: /cancel', [[btn('✖️ Отмена', 'wg')]])
    pub = peer_by_tag(arg.split(":")[0])
    if not pub:
        return scr_wg(uid, '⚠️ Пир не найден, список обновлён.')
    p = w['peers'][pub]
    if cmd == 'wgp':
        return scr_wg_peer(uid, pub)
    if cmd == 'wgo':
        return handle_proto(uid, chat, mid, pub, arg.split(':', 1)[1] if ':' in arg else '')
    if cmd == 'wgk':
        edit(chat, mid, f'🩺 Проверяю «{h(p["name"])}»… (до 15 секунд)')
        return scr_peer_check(uid, pub)
    if cmd == 'wgmt' and p['kind'] == 'mikrotik' and p.get('priv'):
        ctx = mt_defaults(p['name'], pub)
        ctx['step'] = None
        awaiting[uid] = ('mt', ctx)
        return scr_mt(uid, ctx)
    t = tag(pub)
    via = arg.split(':')[1] if arg.count(':') else None
    fixed = p['kind'] == 'mikrotik' and ((p.get('mt') or {}).get('local') or (p.get('mt') or {}).get('via'))
    if cmd in ('wgc', 'wgq', 'wgf', 'wge', 'wges') and via is None and both_eps() and p.get('priv') and not fixed:
        what = {'wgq': 'QR-код', 'wgf': 'файл .conf', 'wgc': 'команды MikroTik'}.get(cmd, 'письмо с настройками')
        return via_choice(f'{KIND_ICON.get(p["kind"], "📱")} <b>{h(p["name"])}</b>: {what}', f'{cmd}:{t}', f'wgp:{t}')
    if cmd in ('wgc', 'wgq', 'wgf'):
        # файл — ниже, а свежее меню — уже под файлом (старое удаляется)
        return wg_issue(uid, chat, mid, pub, {'wgq': 'qr', 'wgf': 'file'}.get(cmd), t, via)
    if cmd in ('wge', 'wges'):
        e = email_cfg()
        if not p.get('priv'):
            return scr_wg_peer(uid, pub, '⚠️ Пир добавлен вручную, его конфиг бот выдать не может.')
        if not e['smtp'].get('host'):
            if not is_owner(uid):
                return scr_wg_peer(uid, pub, '📧 Почта для отправки ещё не настроена — попросите владельца бота '
                                             '(⚙️ Настройки → 📧 Почта).')
            return ('📧 <b>Почта ещё не настроена</b>\n\nЧтобы отправлять конфиги на почту, укажите ящик-отправитель: '
                    '⚙️ Настройки → 📧 Почта. Подойдут Яндекс, Mail.ru, Gmail или свой сервер.',
                    [[btn('📧 Настроить почту', 'em')], [btn('⬅️ Назад', f'wgp:{arg}')]])
        if cmd == 'wges' and p.get('mail'):
            edit(chat, mid, f'📧 Отправляю на {h(p["mail"])}…')
            return scr_wg_peer(uid, pub, wg_mail_send(uid, pub, p['mail'], via))
        awaiting[uid] = ('wg_mail', (pub, via))
        kb = [[btn(f'📨 {p["mail"]}'[:40], f'wges:{t}' + (f':{via}' if via else ''))]] if p.get('mail') else []
        kb.append([btn('✖️ Отмена', f'wgp:{t}')])
        return (f'📧 <b>Отправить «{h(p["name"])}» на почту</b>\n\nОтправьте адрес почты получателя. Ему придёт '
                'письмо с файлом настроек, QR-кодом и инструкцией для телефона и компьютера.'
                + (f'\n\nИли нажмите, чтобы отправить на прежний адрес.' if p.get('mail') else '')
                + '\n\nОтмена: /cancel', kb)
    if cmd == 'wgr':
        awaiting[uid] = ('wg_rename', pub)
        return (f'✏️ Новое имя для «{h(p["name"])}»?\n\nОтмена: /cancel', [[btn('✖️ Отмена', f'wgp:{arg}')]])
    if cmd == 'wgx':
        return scr_wg_exp(uid, pub)
    if cmd == 'wgl':
        return scr_wg_lim(uid, pub)
    if cmd == 'wgxd':
        awaiting[uid] = ('wg_exp_date', pub)
        return ('📅 До какой даты включительно действует доступ? Формат <code>ДД.ММ.ГГГГ</code>, '
                'например <code>01.12.2026</code>.\n\nОтмена: /cancel', [[btn('✖️ Отмена', f'wgx:{arg}')]])
    if cmd == 'wglc':
        awaiting[uid] = ('wg_limit', pub)
        return ('✏️ Лимит в гигабайтах в месяц (число), например <code>25</code>.\n\nОтмена: /cancel',
                [[btn('✖️ Отмена', f'wgl:{arg}')]])
    if cmd in ('wgxs', 'wgls'):
        val = int(data.rsplit(':', 1)[1])
        if cmd == 'wgxs':
            base = max(time.time(), p.get('expires') or 0)
            new = None if val == 0 else end_of_day(date.fromtimestamp(base) + timedelta(days=val))
            note = set_peer_expiry(pub, new, who)
            return scr_wg_peer(uid, pub, note)
        note = set_peer_limit(pub, val * GB if val else None, who)
        return scr_wg_peer(uid, pub, note)
    if cmd == 'wgt' and not p['enabled']:
        if p.get('expires') and p['expires'] < time.time():
            return scr_wg_exp(uid, pub, '⚠️ Срок доступа истёк — сначала продлите его, клиент включится сам.')
        if p.get('limit') and sum(peer_usage(p)['month']) >= p['limit']:
            return scr_wg_lim(uid, pub, '⚠️ Лимит этого месяца исчерпан — увеличьте или снимите лимит.')
    if cmd in ('wgt', 'wgm'):
        key = 'enabled' if cmd == 'wgt' else 'monitor'
        with lock:
            p[key] = not p.get(key)
            if key == 'enabled':
                p['off_reason'] = None
            save_state()
        if cmd == 'wgt':
            errs = peers_apply()
            if errs:
                note = '⚠️ ' + h('; '.join(errs))[:300]
            admin_note(uid, f'клиент «{p["name"]}» ' + ('включён' if p['enabled'] else 'выключен'))
            return scr_wg_peer(uid, pub, note if errs else '')
        return scr_wg_peer(uid, pub)
    if cmd == 'wgd':
        warn = ('\n\n⚠️ Похоже, это основной MikroTik: после удаления он потеряет VPN.'
                if p.get('monitor') and p['kind'] == 'mikrotik' else '')
        return (f'🗑 Удалить пир <b>{h(p["name"])}</b>? Подключиться с его ключами больше будет нельзя.{warn}',
                [[btn('✅ Удалить', f'wgdd:{arg}'), btn('✖️ Отмена', f'wgp:{arg}')]])
    if cmd == 'wgdd':
        with lock:
            w['peers'].pop(pub, None)
            save_state()
        peers_apply()
        add_event(f'{who} удалил клиента «{p["name"]}»')
        notify('actions', f'👤 {h(who)} удалил клиента VPN «{h(p["name"])}»', exclude=uid)
        return scr_wg(uid, f'🗑 Пир «{h(p["name"])}» удалён')
    return scr_wg(uid)


def handle_em(uid, data, chat, mid):
    e = email_cfg()
    parts = data.split(':')
    act = parts[1] if len(parts) > 1 else ''
    if act == 'on':
        with lock:
            e['enabled'] = not e['enabled']
            save_state()
        return scr_email(uid, '✅ Почта включена' if e['enabled'] else '⛔ Почта выключена')
    if act == 'k':
        with lock:
            e['kinds'][parts[2]] = not e['kinds'].get(parts[2])
            save_state()
        return scr_email(uid)
    if act == 'del':
        with lock:
            e['to'] = [a for a in e['to'] if tag(a) != parts[2]]
            save_state()
        return scr_email(uid, '🗑 Адрес удалён')
    if act == 'add':
        awaiting[uid] = ('add_email', None)
        return ('➕ <b>Новый получатель</b>\n\nОтправьте адрес почты сообщением. Можно несколько через пробел.'
                '\n\nОтмена: /cancel', [[btn('✖️ Отмена', 'em')]])
    if act == 'name':
        awaiting[uid] = ('mail_name', None)
        return (f'✏️ <b>Имя отправителя</b>\n\nСейчас: {h(e.get("from_name") or GW_NAME)}\n'
                'Так письма будут подписаны в почтовом ящике. Отправьте новое имя.\n\nОтмена: /cancel',
                [[btn('✖️ Отмена', 'em')]])
    if act == 'smtp':
        kb = [[btn(f'{v[0]}', f'em:pv:{k}') for k, v in MAIL_PRESETS.items()],
              [btn('✏️ Другой сервер', 'em:pv:custom')], [btn('⬅️ Назад', 'em')]]
        return ('🔧 <b>Отправитель</b>\n\nС какой почты отправлять уведомления? Пароль от почты не подойдёт — '
                'нужен специальный «пароль приложения», я подскажу, где его взять.', kb)
    if act == 'pv':
        if parts[2] == 'custom':
            awaiting[uid] = ('smtp_host', {})
            return ('🔧 <b>Свой SMTP-сервер</b>\n\nОтправьте адрес и порт, например '
                    '<code>smtp.example.com:465</code> (465 — SSL, 587 — STARTTLS).\n\nОтмена: /cancel',
                    [[btn('✖️ Отмена', 'em')]])
        name, host, port, hint = MAIL_PRESETS[parts[2]]
        awaiting[uid] = ('smtp_user', {'host': host, 'port': port, 'hint': hint})
        return (f'🔧 <b>{name}: шаг 1 из 2</b>\n\nОтправьте адрес ящика, с которого слать письма '
                f'(например <code>name@{host.split(".", 1)[1]}</code>).\n\nОтмена: /cancel',
                [[btn('✖️ Отмена', 'em')]])
    if act == 'test':
        edit(chat, mid, '✉️ Отправляю тестовое письмо…')
        try:
            send_mail(f'{GW_NAME}: тестовое письмо', 'Почтовые уведомления работают.\n\n'
                      f'Время: {time.strftime("%d.%m.%Y %H:%M:%S")}')
            with lock:
                e['last_error'] = ''
                save_state()
            return scr_email(uid, f'✅ Тестовое письмо отправлено на {h(", ".join(e["to"]))}')
        except Exception as ex:
            return scr_email(uid, f'🔴 Ошибка: <code>{h(str(ex))[:300]}</code>')
    return scr_email(uid)


def handle_callback(cq):
    uid = cq['from']['id']
    data = cq.get('data', '')
    msg = cq.get('message') or {}
    chat = msg.get('chat', {}).get('id')
    mid = msg.get('message_id')
    if data.startswith(('acc:', 'rej:')):
        handle_access_request(cq, uid, data, chat, mid)
        return
    if not is_admin(uid):
        tg('answerCallbackQuery', callback_query_id=cq['id'], text='⛔ Нет доступа')
        return
    if data.startswith(OWNER_ONLY) and not is_owner(uid):
        # раньше бот молча открывал главное меню — казалось, что кнопка не работает
        tg('answerCallbackQuery', callback_query_id=cq['id'], show_alert=True,
           text='🔒 Это может только владелец бота — тот, чей Telegram ID указан при установке шлюза.')
        return
    tg('answerCallbackQuery', callback_query_id=cq['id'])
    if data == 'noop':
        return
    touch_admin(cq['from'])
    CTX.chat = chat
    CTX.frm = cq['from']
    if data == 'ok':                      # «✔️ Понятно» под уведомлением
        tg_del(chat, mid)
        return
    if data in ('incre', 'ninc'):         # кнопки под карточкой сбоя
        card_press(cq, data)
        return
    if data == 'nmenu':                   # меню из уведомления: само уведомление остаётся
        t, kb = scr_menu(uid)
        send(chat, t, kb)
        return
    if mid and ui['menu'].get(str(chat)) != mid:
        set_menu(chat, mid)               # нажали кнопку в другом сообщении — теперь меню здесь
    if data not in ('adm:add', 'em:add', 'em:name', 'wgepd', 'wgepi') and not data.startswith(
            ('wgadd:', 'wgr:', 'swea:', 'wgxd:', 'wglc:', 'em:pv:', 'sub:', 'vsw:', 'mtw:')) \
            or data.startswith('sub:v:'):     # «✖️ Отмена» при вводе имени или ссылки подписки
        awaiting.pop(uid, None)
    who = h(admin_name(uid))
    live_stop(chat, keep_mon=data == 'mon')   # любая кнопка останавливает обновление прежнего экрана
    live_stop_remote(uid, chat)
    shown = False
    try:
        if data.startswith(OWNER_ONLY) and not is_owner(uid):
            text, kb = scr_menu(uid)
        elif data in SCREENS:
            text, kb = SCREENS[data](uid)
        elif data == 'mon':
            text, kb = mon_start(chat, mid)
        elif data == 'mon:stop':
            m = {'prev': mon_sample(), 'hist': {}, 'iface': mon_iface()}
            time.sleep(0.5)
            text, kb = mon_frame(m, 0), mon_kb(False)
        elif data.startswith('srv:'):
            want = data.split(':')[-1]
            match = [p['name'] for p in servers() if tag(p['name']) == want]
            if not match:
                text, kb = scr_servers(uid, '⚠️ Список серверов изменился, выберите ещё раз.')
                edit(chat, mid, text, kb)
                return
            name = match[0]
            last_manual[0] = time.time()
            if state.get('vpn'):
                with lock:
                    state['vpn']['manual'] = True
                    state['vpn']['manual_since'] = time.time()
                    state['vpn'].pop('svc_pin', None)
                    state['vpn'].pop('pin_since', None)
                    save_state()
            api(f'/proxies/{SELECT_GROUP}', 'PUT', {'name': name})
            add_event(f'{admin_name(uid)} выбрал сервер {name}')
            notify('actions', f'👤 {who} выбрал сервер <b>{h(name)}</b>', exclude=uid)
            text, kb = scr_servers(uid, f'✅ Выбран {h(name)}')
        elif data == 'auto':
            last_manual[0] = time.time()
            v = vpn()
            with lock:
                v['manual'] = False
                for k in ('svc_pin', 'pin_since', 'manual_since'):
                    v.pop(k, None)
                save_state()
            if v['mode'] == 'priority':
                prio_tick(force=True)
            else:
                api(f'/proxies/{SELECT_GROUP}', 'PUT', {'name': AUTO_GROUP})
            add_event(f'{admin_name(uid)} включил автовыбор')
            notify('actions', f'👤 {who} включил автовыбор сервера', exclude=uid)
            text, kb = scr_servers(uid, '✅ Включён автовыбор')
        elif data == 'ping':
            edit(chat, mid, '📶 Замеряю пинг всех серверов, до 15 секунд…')
            for sb in subs():
                api(f'/providers/proxies/{sb["id"]}/healthcheck', timeout=40)
            text, kb = scr_servers(uid, '📶 Пинг обновлён')
        elif data == 'speed':
            flow_speed(chat, mid)
            return
        elif data == 'do:update':
            edit(chat, mid, '🔄 Обновляю подписку…')
            errs = []
            for sb in subs():
                if sb.get('type') != 'file':
                    try:
                        api(f'/providers/proxies/{sb["id"]}', 'PUT', timeout=40)
                    except Exception as ex:
                        errs.append(f'{sb["name"]}: {ex}')
            add_event(f'{admin_name(uid)} обновил подписки')
            text, kb = scr_manage(uid, '✅ Подписки обновлены' if not errs else
                                  '⚠️ ' + h('; '.join(errs))[:300])
        elif data.startswith('ask:'):
            what = data[4:]
            if what not in CONFIRM or (CONFIRM[what][1] and not is_owner(uid)):
                return
            text = CONFIRM[what][0]
            kb = [[btn('✅ Да', f'yes:{what}'), btn('✖️ Отмена', 'manage')]]
        elif data == 'yes:reboot':
            if not is_owner(uid):
                return
            edit(chat, mid, '🖥 Сервер перезагружается. Бот вернётся через 1–2 минуты и пришлёт сообщение.')
            add_event(f'{admin_name(uid)}: перезагрузка сервера')
            notify('actions', f'👤 {who} перезагружает сервер', exclude=uid)
            os_reboot('manual', uid)
            return
        elif data.startswith('yes:') and data[4:] in UNITS:
            unit, label = UNITS[data[4:]]
            edit(chat, mid, f'⏳ Перезапускаю {label}…')
            r = run(['systemctl', 'restart', unit], 60)
            time.sleep(4)
            ok = r.returncode == 0
            add_event(f'{admin_name(uid)}: перезапуск {label}' + ('' if ok else ' (ошибка)'))
            notify('actions', f'👤 {who} перезапустил {label}', exclude=uid)
            text, kb = scr_manage(uid, f'✅ {label} перезапущен' if ok else
                                  f'🔴 Ошибка: <code>{h((r.stderr or "")[:300])}</code>')
        elif data.startswith('sub:'):
            text, kb = handle_sub(uid, data, chat, mid)
        elif data == 'site' or data.startswith('site:'):
            text, kb = handle_site(uid, data, chat, mid)
        elif data.startswith('mtw:'):
            res = handle_mtw(uid, data, chat, mid)
            if res is None:
                return
            text, kb = res
        elif data.startswith('bk:'):
            res = handle_bk(uid, data, chat, mid)
            if res is None:
                return
            text, kb = res
        elif data.startswith('cl:'):
            _, key, val = data.split(':')
            if key in CLEAN_DEFAULTS and int(val) in dict(CLEAN_TTLS):
                with lock:
                    clean_cfg(uid)[key] = int(val)
                    save_state()
            text, kb = scr_clean(uid, '✅ Сохранено. Действует для новых сообщений.')
        elif data == 'clean':
            text, kb = ('🧹 <b>Очистить чат?</b>\n\nУдалятся все сообщения этого чата за последние 48 часов: '
                        'уведомления, QR-коды, конфиги и файлы копий. Останется только меню. Сами настройки, '
                        'клиенты и копии на сервере не пострадают.',
                        [[btn('🧹 Очистить', 'clean:go'), btn('✖️ Отмена', 'menu')]])
        elif data == 'clean:go':
            edit(chat, mid, '🧹 Очищаю чат…')
            clean_chat(chat)
            text, kb = scr_menu(uid)
            text += '\n\n🧹 Чат очищен.'
        elif data.startswith('vsw:'):
            text, kb = handle_vsw(uid, data, chat, mid)
        elif data.startswith('vs:'):
            text, kb = handle_vs(uid, data, chat, mid)
        elif data.startswith('svc:') and data[4:] in SERVICES:
            text, kb = scr_svc_pick(uid, data[4:])
        elif data.startswith('svcs:'):
            _, key, pid = data.split(':', 2)
            v = vpn()
            if key in SERVICES:
                with lock:
                    v.setdefault('svc', {})
                    if pid == '-' or not sub_by_id(pid):
                        v['svc'].pop(key, None)
                    else:
                        v['svc'][key] = pid
                    save_state()
            text, kb = scr_svc(uid, '✅ Выбрано. Нажмите «Применить», чтобы заработало.' if vpn_dirty(v) else '')
        elif data.startswith('srvt:'):
            _, key, val = data.split(':')
            with lock:
                if key in SRV_DEFAULTS:
                    srv_cfg()[key] = int(float(val))
                save_state()
            text, kb = scr_srv_thr(uid, '✅ Сохранено')
        elif data == 'srvclean':
            text, kb = ('🧹 <b>Освободить место?</b>\n\nБудут сжаты журналы systemd (до 200 МБ), очищен кэш пакетов '
                        'apt и удалены старые копии конфигов. Настройки и клиенты не пострадают.',
                        [[btn('✅ Очистить', 'srvclean:go'), btn('✖️ Отмена', 'srv')]])
        elif data == 'srvclean:go':
            edit(chat, mid, '🧹 Освобождаю место…')
            freed, steps = srv_cleanup()
            add_event(f'{admin_name(uid)}: очистка диска, освобождено {fmt_bytes(max(freed, 0))}')
            text, kb = scr_srv(uid, f'✅ Освобождено {fmt_bytes(max(freed, 0))}: ' + '; '.join(steps))
        elif data.startswith('upd'):
            text, kb = scr_upd(uid) if data == 'upd' else handle_upd(uid, data, chat, mid)
        elif data.startswith('os:'):
            text, kb = handle_os(uid, data, chat, mid)
        elif data.startswith('tor:'):
            text, kb = handle_tor(uid, data, chat, mid)
        elif data.startswith('blk:'):
            text, kb = handle_blk(uid, data, chat, mid)
        elif data.startswith('pnl:'):
            text, kb = handle_pnl(uid, data, chat, mid)
        elif data.startswith(('exm:', 'box:')):
            res = (handle_exm if data[0] == 'e' else handle_box)(uid, data, chat, mid)
            if res is None:
                return
            text, kb = res
        elif data.startswith('svm:'):
            text, kb = handle_svm(uid, data, chat, mid)
        elif data.startswith('prt:'):
            text, kb = handle_prt(uid, data, chat, mid)
        elif data == 'wgfind':
            awaiting[uid] = ('wg_find', None)
            text, kb = ('🔎 <b>Поиск клиента</b>\n\nОтправьте часть имени, адрес в туннеле (например, <code>10.10.10.15</code>) '
                        'или почту.\n\nОтмена: /cancel', [[btn('✖️ Отмена', 'wg')]])
        elif data.startswith('wgidle'):
            text, kb = handle_wg_idle(uid, data, chat, mid)
        elif data.startswith('wg'):
            res = handle_wg(uid, data, chat, mid)
            if res is None:
                return
            text, kb = res
        elif data.startswith('sw'):
            text, kb = handle_sw(uid, data, chat, mid)
        elif data == 'zt' or data.startswith('zt:'):
            res = handle_zt(uid, data, chat, mid)
            if res is None:
                return
            text, kb = res
        elif data.startswith('diag:'):
            text, kb = handle_diag(uid, data, chat, mid)
        elif data == 'sty':
            text, kb = scr_style(uid)
        elif data.startswith('sty:'):
            text, kb = handle_style(uid, data)
        elif data == 'inc' or data.startswith('inc:'):
            text, kb = handle_inc(uid, data, chat, mid)
        elif data == 'gws':
            text, kb = scr_gws(uid)
        elif data.startswith('gw:'):
            res = handle_gw(uid, data, chat, mid)
            if res is None:
                return
            text, kb = res
        elif data.startswith('em:'):
            text, kb = handle_em(uid, data, chat, mid)
        elif data == 'ntq':
            if is_owner(uid):
                with lock:
                    state['quiet'] = not quiet_on()
                    save_state()
                add_event(f'{admin_name(uid)}: тихий режим ' + ('включён' if quiet_on() else 'выключен'))
            text, kb = scr_notif(uid)
        elif data.startswith('nt:'):
            with lock:
                n = state['admins'][str(uid)]['notify']
                k = data[3:]
                n[k] = not n.get(k, True)
                save_state()
            text, kb = scr_notif(uid)
        elif data.startswith('adm:') and is_owner(uid):
            parts = data.split(':')
            if parts[1] == 'add':
                awaiting[uid] = ('add_admin', None)
                text = ('➕ <b>Новый администратор</b>\n\nОтправьте сообщением его Telegram ID (число). '
                        'Узнать ID можно у @userinfobot.\n\nОтмена: /cancel')
                kb = [[btn('✖️ Отмена', 'admins')]]
            elif parts[1] == 'gws':
                text, kb = scr_adm_gw(uid, parts[2])
            elif parts[1] == 'gw':
                a = state['admins'].get(parts[2])
                if a and (parts[3] == 'm' or parts[3] in gw_nodes()):
                    with lock:
                        have = a.setdefault('gw', ['m'])
                        if parts[3] in have:
                            have.remove(parts[3])
                        else:
                            have.append(parts[3])
                        save_state()
                    gw_sync_all()
                text, kb = scr_adm_gw(uid, parts[2])
            elif parts[1] == 'del':
                text = f'🗑 Удалить администратора <b>{h(admin_name(parts[2]))}</b>?'
                kb = [[btn('✅ Удалить', f'adm:rm:{parts[2]}'), btn('✖️ Отмена', 'admins')]]
            else:
                aid = parts[2]
                removed = None
                if int(aid) != OWNER:
                    with lock:
                        removed = state['admins'].pop(aid, None)
                        save_state()
                if removed:
                    add_event(f'{admin_name(uid)} удалил администратора {removed["name"]}')
                    send(int(aid), '⛔ Ваш доступ к VPN-боту отозван.')
                text, kb = scr_admins(uid, '✅ Администратор удалён' if removed else '')
        else:
            text, kb = scr_menu(uid)
        shown = not (data.startswith(OWNER_ONLY) and not is_owner(uid))
    except Exception as e:
        log(traceback.format_exc())
        text, kb = f'⚠️ <b>Ошибка</b>\n<code>{h(str(e))[:300]}</code>', kb_back()
    _, mid = put_screen(chat, mid, text, kb)      # mid меняется, если экран переехал (текст ⇄ виджет)
    if shown:
        live_start(chat, mid, uid, data, (text, kb))


def set_peer_expiry(pub, ts, who):
    w = wg_state()
    p = w['peers'][pub]
    revived = False
    with lock:
        p['expires'] = ts
        p.setdefault('warned', {})['exp'] = None
        if not p['enabled'] and p.get('off_reason') == 'expired' and (ts is None or ts > time.time()):
            p['enabled'] = True
            p['off_reason'] = None
            revived = True
        save_state()
    if revived:
        peers_apply()
    txt = f'до {fmt_date(ts)}' if ts else 'бессрочно'
    add_event(f'{who}: срок доступа «{p["name"]}» — {txt}')
    return f'✅ Срок доступа: {txt}' + ('. Клиент снова включён.' if revived else '')


def set_peer_limit(pub, limit, who):
    w = wg_state()
    p = w['peers'][pub]
    revived = False
    with lock:
        p['limit'] = limit
        p.setdefault('warned', {})['lim'] = None
        used = sum(peer_usage(p)['month'])
        if not p['enabled'] and p.get('off_reason') == 'limit' and (limit is None or used < limit):
            p['enabled'] = True
            p['off_reason'] = None
            revived = True
        save_state()
    if revived:
        peers_apply()
    txt = f'{fmt_bytes(limit)} в месяц' if limit else 'без лимита'
    add_event(f'{who}: лимит «{p["name"]}» — {txt}')
    return f'✅ Лимит трафика: {txt}' + ('. Клиент снова включён.' if revived else '')


def handle_peer_input(uid, chat, kind, pub, text):
    if pub not in wg_state()['peers']:
        awaiting.pop(uid, None)
        send(chat, '⚠️ Клиент не найден.')
        return
    who = admin_name(uid)
    if kind == 'wg_exp_date':
        try:
            d = datetime.strptime(text.strip(), '%d.%m.%Y').date()
        except ValueError:
            send(chat, 'Нужна дата в формате <code>ДД.ММ.ГГГГ</code>. Ещё раз или /cancel.')
            return
        if end_of_day(d) < time.time():
            send(chat, 'Эта дата уже прошла. Ещё раз или /cancel.')
            return
        awaiting.pop(uid, None)
        note = set_peer_expiry(pub, end_of_day(d), who)
    else:
        try:
            gb = float(text.strip().replace(',', '.'))
            assert gb > 0
        except Exception:
            send(chat, 'Нужно положительное число гигабайт, например <code>25</code>. Ещё раз или /cancel.')
            return
        awaiting.pop(uid, None)
        note = set_peer_limit(pub, int(gb * GB), who)
    t, kb = scr_wg_peer(uid, pub, note)
    send(chat, t, kb)


def handle_rule_input(uid, chat, key, text):
    v = vpn()
    good, bad = [], []
    for part in re.split(r'[\s,]+', text.strip()):
        if part:
            (good if norm_target(part) else bad).append(norm_target(part) or part)
    if not good:
        send(chat, 'Не распознал ни одного домена или IP. Пример: <code>example.com</code> или '
                   '<code>1.2.3.0/24</code>. Ещё раз или /cancel.')
        return
    awaiting.pop(uid, None)
    other = 'rules_proxy' if key == 'rules_direct' else 'rules_direct'
    with lock:
        for t in good:
            if t in v[other]:
                v[other].remove(t)
            if t not in v[key]:
                v[key].append(t)
        save_state()
    add_event(f'{admin_name(uid)} добавил исключения: {", ".join(good)}')
    note = f'✅ Добавлено: {h(", ".join(good))}' + (f'\n⚠️ Не распознано: {h(", ".join(bad))}' if bad else '')
    t, kb = scr_sw_exc(uid, note + '\n\nНажмите «Применить», чтобы изменения заработали.')
    send(chat, t, kb)


def handle_wg_input(uid, chat, kind, wdata, text):
    w = wg_state()
    name = text.strip()[:40]
    if kind == 'wg_ep':
        host, port = split_hostport(name.lower())
        is_ip = bool(IP_RE.match(host)) and all(int(x) < 256 for x in host.split('.'))
        good = is_ip if wdata == 'i' else (bool(re.match(r'^(?=.{4,253}$)([a-z0-9-]{1,63}\.)+[a-z]{2,63}$', host))
                                           and not IP_RE.match(host))
        if not good or (port and not 0 < int(port) < 65536):
            send(chat, ('Нужен IP, например <code>203.0.113.10</code>.' if wdata == 'i' else
                        'Нужно доменное имя, например <code>vpn.example.ru</code>. IP задаётся отдельной кнопкой.')
                 + ' Ещё раз или /cancel.')
            return
        awaiting.pop(uid, None)
        wg_set_ep(wdata, host, port)
        add_event(f'{admin_name(uid)} задал ' + ('домен' if wdata == 'd' else 'IP') + f' WireGuard: {name}')
        note = '✅ Сохранено'
        if wdata == 'd':
            send(chat, '🔎 Проверяю домен…')
            note += '\n' + check_domain(host)[1]
        t, kb = scr_wg_ep(uid, note)
        send(chat, t, kb)
        return
    if not name:
        send(chat, 'Имя не может быть пустым. Ещё раз или /cancel.')
        return
    awaiting.pop(uid, None)
    if kind == 'wg_rename':
        if wdata in w['peers']:
            with lock:
                w['peers'][wdata]['name'] = name
                save_state()
            peers_apply(vl=False)
            t, kb = scr_wg_peer(uid, wdata, '✅ Переименован')
        else:
            t, kb = scr_wg(uid, '⚠️ Пир не найден')
        send(chat, t, kb)
        return
    if wdata == 'mikrotik':
        ctx = mt_defaults(name)
        awaiting[uid] = ('mt', ctx)
        t, kb = scr_mt(uid, ctx)
        send(chat, t, kb)
        return
    try:
        pub = wg_new_peer(name, wdata)
    except Exception as ex:
        t, kb = scr_wg(uid, f'🔴 Не удалось создать пир: <code>{h(str(ex))[:250]}</code>')
        send(chat, t, kb)
        return
    add_event(f'{admin_name(uid)} добавил клиента «{name}»')
    notify('actions', f'👤 {h(admin_name(uid))} добавил клиента VPN «{h(name)}»', exclude=uid)
    if awg_on() or vless_on():
        send(chat, *scr_new_proto(uid, pub))
        return
    wg_send_conf(chat, pub)
    tips = {'mikrotik': f'Вставь команды из файла в терминал MikroTik, затем проверь: <code>/ping {WG_NET}.1</code>.',
            'pc': 'Установи WireGuard на компьютер и импортируй файл. QR можно получить кнопкой ниже.',
            }.get(wdata, 'Отсканируй QR-код в приложении WireGuard на телефоне. Файл .conf — кнопкой ниже.')
    t, kb = scr_wg_peer(uid, pub, f'✅ Клиент создан. {tips}')
    send(chat, t, kb)


EMAIL_RE = re.compile(r'^[^@\s]+@[^@\s]+\.[^@\s]+$')


def wg_mail_send(uid, pub, addr, via=None):
    p = wg_state()['peers'][pub]
    try:
        wg_mail(pub, addr, via)
    except Exception as ex:
        log('wg_mail:', ex)
        return f'🔴 Письмо не отправлено: <code>{h(str(ex))[:250]}</code>'
    with lock:
        p['mail'] = addr
        save_state()
    admin_note(uid, f'отправил конфиг «{p["name"]}» на {addr}')
    return f'📧 Письмо с настройками отправлено на <b>{h(addr)}</b>.'


def handle_wg_mail_input(uid, chat, wdata, text):
    pub, via, proto = (tuple(wdata) + (None, None))[:3] if isinstance(wdata, (tuple, list)) else (wdata, None, None)
    addr = text.strip()
    if not EMAIL_RE.match(addr):
        send(chat, 'Это не похоже на адрес почты. Ещё раз или /cancel.')
        return
    awaiting.pop(uid, None)
    if pub not in wg_state()['peers']:
        t, kb = scr_wg(uid, '⚠️ Пир не найден')
        send(chat, t, kb)
        return
    r = send(chat, f'📧 Отправляю на {h(addr)}…')
    if proto in ('awg', 'vless'):
        t, kb = scr_peer_proto(uid, pub, proto, proto_mail_send(uid, pub, addr, proto, via))
    else:
        t, kb = scr_wg_peer(uid, pub, wg_mail_send(uid, pub, addr, via))
    if r:
        edit(chat, r['message_id'], t, kb)
    else:
        send(chat, t, kb)


def handle_email_input(uid, chat, m, kind, wdata, text):
    e = email_cfg()
    if kind == 'add_email':
        addrs = [x for x in re.split(r'[\s,;]+', text) if x]
        bad = [x for x in addrs if not EMAIL_RE.match(x)]
        if not addrs or bad:
            send(chat, f'Не похоже на адрес почты: {h(" ".join(bad) or text)}. Ещё раз или /cancel.')
            return
        awaiting.pop(uid, None)
        with lock:
            for a in addrs:
                if a not in e['to']:
                    e['to'].append(a)
            if e['smtp'].get('host'):
                e['enabled'] = True
            save_state()
        t, kb = scr_email(uid, f'✅ Добавлено: {h(", ".join(addrs))}')
    elif kind == 'mail_name':
        awaiting.pop(uid, None)
        with lock:
            e['from_name'] = text.strip()[:60]
            save_state()
        t, kb = scr_email(uid, f'✅ Имя отправителя: {h(e["from_name"])}')
    elif kind == 'smtp_host':
        host, _, port = text.strip().partition(':')
        if not re.match(r'^[A-Za-z0-9.-]+$', host) or (port and not port.isdigit()):
            send(chat, 'Нужно в виде <code>smtp.example.com:465</code>. Ещё раз или /cancel.')
            return
        awaiting[uid] = ('smtp_user', {'host': host, 'port': int(port or 465), 'hint': ''})
        send(chat, '🔧 <b>Шаг 1 из 2</b>\n\nОтправьте адрес ящика отправителя (логин).\n\nОтмена: /cancel')
        return
    elif kind == 'smtp_user':
        if not EMAIL_RE.match(text.strip()):
            send(chat, 'Это не похоже на адрес почты. Ещё раз или /cancel.')
            return
        awaiting[uid] = ('smtp_pass', dict(wdata, user=text.strip()))
        send(chat, '🔧 <b>Шаг 2 из 2</b>\n\nОтправьте <b>пароль приложения</b> для этого ящика. '
                   + (h(wdata.get('hint', '')) + ' ' if wdata.get('hint') else '')
                   + 'Сообщение с паролем я сразу удалю из чата.\n\nОтмена: /cancel')
        return
    else:
        tg('deleteMessage', chat_id=chat, message_id=m['message_id'])
        awaiting.pop(uid, None)
        cfg = {'host': wdata['host'], 'port': wdata['port'], 'user': wdata['user'], 'pass': text.strip()}
        send(chat, '⏳ Проверяю вход на почтовый сервер…')
        try:
            smtp_connect(cfg).quit()
            with lock:
                e['smtp'] = cfg
                e['last_error'] = ''
                if not e['to']:
                    e['to'] = [cfg['user']]
                e['enabled'] = True
                save_state()
            add_event(f'{admin_name(uid)} изменил отправителя почты')
            t, kb = scr_email(uid, '✅ Отправитель сохранён, вход прошёл успешно. Почта включена — '
                                   'проверьте кнопкой «✉️ Тестовое письмо».')
        except Exception as ex:
            t, kb = scr_email(uid, f'🔴 Не удалось войти, настройки не изменены: <code>{h(str(ex))[:250]}</code>\n'
                                   'Проверьте, что это именно пароль приложения, а не обычный пароль от почты.')
    send(chat, t, kb)


def handle_message(m):
    if (m.get('chat') or {}).get('type') != 'private':
        return
    u = m.get('from') or {}
    uid = u.get('id')
    chat = m['chat']['id']
    text = (m.get('text') or '').strip()
    if not is_admin(uid):
        if time.time() - state['rejected'].get(str(uid), 0) < 86400:
            return
        if text.startswith('/start'):
            with lock:
                already = str(uid) in state['pending']
                if not already:
                    state['pending'][str(uid)] = {'name': user_label(u), 'ts': time.time()}
                    save_state()
            send(chat, f'⛔ У вас нет доступа к этому боту.\n\nВаш Telegram ID: <code>{uid}</code>\n'
                       + ('Запрос уже отправлен владельцу, ожидайте.' if already
                          else 'Запрос на доступ отправлен владельцу.'))
            if not already:
                send(OWNER, f'🙋 <b>Запрос доступа к боту</b>\n\n{h(user_label(u))}\nID: <code>{uid}</code>',
                     [[btn('✅ Дать доступ', f'acc:{uid}'), btn('❌ Отклонить', f'rej:{uid}')]])
        return
    touch_admin(u)
    CTX.chat = chat
    live_stop(chat)                       # ввод текста — экран, открытый раньше, больше не обновляем
    has_file = bool(m.get('document') or m.get('photo'))
    if not has_file and m.get('message_id'):
        tg('deleteMessage', chat_id=chat, message_id=m['message_id'])   # чистый чат: ввод не остаётся
    try:
        handle_admin_message(m, uid, chat, text)
    finally:
        if has_file:
            tg('deleteMessage', chat_id=chat, message_id=m['message_id'])


def handle_admin_message(m, uid, chat, text):
    cmd = text.split()[0].split('@')[0].lower() if text.startswith('/') else ''
    kind, wdata = awaiting.get(uid, (None, None))
    if cmd == '/cancel':
        awaiting.pop(uid, None)
    elif kind in ('sub_name', 'sub_url', 'sub_rename') and not cmd and is_owner(uid):
        handle_sub_input(uid, chat, m, kind, wdata, text)
        return
    elif kind in ('vs_host', 'vs_user', 'vs_auth') and not cmd and is_owner(uid):
        handle_vs_input(uid, chat, m, kind, wdata, text)
        return
    elif kind and kind.startswith('bk_') and not cmd and is_owner(uid):
        handle_bk_input(uid, chat, kind, wdata, text)
        return
    elif kind == 'mt' and not cmd:
        handle_mt_input(uid, chat, wdata, text, m)
        return
    elif kind == 'wg_find' and not cmd:
        awaiting.pop(uid, None)
        res = peer_find(text)
        if len(res) == 1:
            send(chat, *scr_wg_peer(uid, res[0][0]))
        else:
            send(chat, *scr_wg_found(uid, text.strip(), res))
        return
    elif kind == 'wg_mail' and not cmd:
        handle_wg_mail_input(uid, chat, wdata, text)
        return
    elif kind in ('prt_port', 'prt_dest') and not cmd and is_owner(uid):
        handle_prt_input(uid, chat, kind, wdata, text)
        return
    elif kind == 'site' and not cmd:
        handle_site_input(uid, chat, text)
        return
    elif kind == 'rule_add' and not cmd:
        handle_rule_input(uid, chat, wdata, text)
        return
    elif kind in ('wg_exp_date', 'wg_limit') and not cmd:
        handle_peer_input(uid, chat, kind, wdata, text)
        return
    elif kind in ('wg_name', 'wg_rename') and not cmd or kind == 'wg_ep' and not cmd and is_owner(uid):
        handle_wg_input(uid, chat, kind, wdata, text)
        return
    elif kind in ('add_email', 'smtp_host', 'smtp_user', 'smtp_pass', 'mail_name') and not cmd and is_owner(uid):
        handle_email_input(uid, chat, m, kind, wdata, text)
        return
    elif kind in ('pnl_pw', 'pnl_totp', 'pnl_port') and not cmd and is_owner(uid):
        panel_input(uid, chat, m, kind, wdata, text)
        return
    elif kind in ('gw_mv_host', 'gw_mv_auth') and not cmd and is_owner(uid):
        mv_input(uid, chat, m, kind, wdata, text)
        return
    elif kind and kind.startswith('gw_') and not cmd and is_owner(uid):
        if kind == 'gw_code':
            gw_join(uid, chat, text)
        else:
            handle_gw_input(uid, chat, kind, wdata, text)
        return
    elif kind == 'add_admin' and not cmd:
        if not text.isdigit():
            send(chat, 'Нужно число — Telegram ID. Или /cancel для отмены.')
            return
        awaiting.pop(uid, None)
        info = tg('getChat', chat_id=int(text))
        name = user_label(info) if info else text
        sent = grant_access(text, name, uid)
        t, kb = scr_admins(uid, f'✅ Добавлен {h(name)}' + (
            '' if sent else '\n<i>Он ещё не писал боту: пусть откроет бота и нажмёт /start.</i>'))
        send(chat, t, kb)
        return
    if cmd == '/site':
        arg = text.split(None, 1)[1] if len(text.split(None, 1)) > 1 else ''
        if arg:
            handle_site_input(uid, chat, arg)
        else:
            t, kb = site_prompt(uid)
            send(chat, t, kb)
        return
    if cmd == '/speed':
        r = send(chat, '⚡ Готовлю тест скорости…')
        if r:
            flow_speed(chat, r['message_id'])
        return
    key = {'/status': 'status', '/servers': 'servers', '/traffic': 'traffic', '/log': 'log',
           '/server': 'srv'}.get(cmd, 'menu')
    try:
        t, kb = SCREENS[key](uid)
    except Exception as e:
        t, kb = f'⚠️ <b>Ошибка</b>\n<code>{h(str(e))[:300]}</code>', kb_back()
    send(chat, t, kb)


# ---------------- свои серверы: Xray, Ubuntu и ночное обслуживание ----------------
XRAY_RELEASES = 'https://api.github.com/repos/XTLS/Xray-core/releases?per_page=15'
XRAY_DELAY = 3 * 86400            # «ставить сам»: только версия, которой уже 3 дня (отозванные успевают убрать)
XRAY_MODES = [('notify', 'сообщать о новой версии'), ('auto', 'ставить сам ночью (версии от 3 дней)'),
              ('off', 'не следить')]
VS_BACK_WAIT = 600                # сколько ждать сервер после перезагрузки
vps_rt = {'night': False, 'last': 0.0, 'rel_last': 0.0}


def vpsm():
    with lock:
        c = state.setdefault('vpsm', {})
        c.setdefault('xray', 'notify')
        c.setdefault('os', True)
        return c


def vs_conn(x):
    return {'host': x['host'], 'port': x['port'], 'user': x['user']}


def vs_name(x):
    return x.get('name') or x['host']


def parse_iso(s):
    try:
        return calendar.timegm(time.strptime(s[:19], '%Y-%m-%dT%H:%M:%S'))
    except Exception:
        return 0


def xray_release(force=False):
    """Последняя стабильная версия Xray: не черновик, не пререлиз (отозванные XTLS переводит в пререлизы)."""
    c = vpsm()
    rel = c.get('rel') or {}
    if not force and time.time() - (rel.get('checked') or 0) < 6 * 3600:
        return rel
    try:
        data = json.loads(fetch(XRAY_RELEASES, 20))
        stable = [r for r in data if not r.get('draft') and not r.get('prerelease') and r.get('tag_name')]
        if stable:
            best = stable[0]
            rel = {'tag': best['tag_name'], 'pub': parse_iso(best.get('published_at') or ''), 'checked': time.time(),
                   'stable': [r['tag_name'] for r in stable[:6]]}
    except Exception as e:
        log('релизы Xray:', e)
        rel = dict(rel, checked=time.time(), err=str(e)[:200])
    with lock:
        c['rel'] = rel
        save_state()
    return rel


def xray_bad(tag):
    """Версия, которая уже не заработала из России на одном из наших серверов."""
    return bool(tag) and vtuple(tag) in {vtuple(t) for t in (vpsm().get('bad_ver') or {})}


def xray_mark_bad(tag, why):
    c = vpsm()
    with lock:
        c.setdefault('bad_ver', {})[tag if tag.startswith('v') else 'v' + tag] = {'ts': time.time(), 'why': why[:200]}
        save_state()


def xray_outdated(rel=None):
    """[(vid, x)] серверов, где Xray старше последней стабильной версии (неудачные версии не предлагаем)."""
    rel = rel or (vpsm().get('rel') or {})
    tag = rel.get('tag')
    if not tag or xray_bad(tag):
        return []
    return [(vid, x) for vid, x in sorted(vps_all().items())
            if (x.get('vless') or {}).get('ver') and vtuple((x['vless'] or {})['ver']) < vtuple(tag)]


def vs_parse_os(st):
    """Строки os_info из install-vless.sh → словарь для state."""
    o = {'ts': time.time()}
    if 'KERNEL' in st:
        o['kernel'] = st['KERNEL']
    if st.get('KNEW') and st['KNEW'] != '?':
        o['knew'] = st['KNEW']
    rb = st.get('REBOOT', '')
    o['reboot'] = rb.startswith('yes')
    o['pkgs'] = rb[4:].split()[:6] if o['reboot'] else []
    try:
        n, sec = (int(z) for z in st.get('OSUPD', '').split()[:2])
        o['upd'], o['sec'] = n, sec
    except Exception:
        pass
    if 'UU' in st:
        o['uu'] = st['UU'] == 'yes'
    if 'HARD' in st:
        o['hard'] = st['HARD'] == 'yes'
    if 'MPTCP' in st:
        o['mptcp'] = st['MPTCP'] == '1'
    return o


def vs_os_line(x):
    o = x.get('sysi') or {}
    if not o:
        return ''
    parts = []
    if 'upd' in o:
        parts.append(f'обновлений {o["upd"]}' + (f' (безопасности {o["sec"]})' if o.get('sec') else '') if o['upd']
                     else 'пакеты обновлены')
    if o.get('reboot'):
        parts.append('🔁 нужна перезагрузка')
    if 'uu' in o and not o['uu']:
        parts.append('⚠️ автообновления выключены')
    if o.get('mptcp'):
        parts.append('⚠️ MPTCP включён')
    kern = o.get('kernel')
    return 'Система: ' + (f'ядро {h(kern)}, ' if kern else '') + ', '.join(parts)


def vs_link(vs):
    return vs_call(vs, 'show', timeout=60).get('LINK', '')


def vs_xray_update(vid, tag=None, say=None):
    """Обновить Xray на сервере; если из России сервер перестал работать — вернуть прежнюю версию.
    → (ok, текст)."""
    x = vps_all()[vid]
    vs = vs_conn(x)
    say = say or (lambda t: None)
    link = ''
    before = None
    try:
        link = vs_link(vs)
        say('Проверяю сервер из России до обновления…')
        before = vless_check(link, geo=False).get('ok') if link else None
    except VsError:
        pass
    say('Ставлю новую версию Xray…')
    try:
        data = vs_call(vs, 'update', {'XRAY_VERSION': tag} if tag else None, timeout=600)
    except VsError as e:
        if tag and 'не прошёл самопроверку' in str(e):       # сервер уже вернул прежнюю версию: не повторять каждую ночь
            xray_mark_bad(tag, f'{x["host"]}: не прошёл самопроверку')
        raise
    old, new = data.get('OLDVER') or '', data.get('VER') or ''
    with lock:
        x['vless'] = dict(x.get('vless') or {}, ver=new)
        if old and old != new:
            x['vless']['prev_ver'] = old         # для «🛠 Починить»: к чему откатываться
        save_state()
    if old == new:
        return True, f'уже стоит Xray {new}'
    if link and before:
        say('Проверяю сервер из России после обновления…')
        chk = vless_check(link, geo=False)
        if not chk.get('ok'):
            time.sleep(10)                # разовый сбой сети не повод записывать версию в неудачные
            chk = vless_check(link, geo=False)
        if not chk.get('ok'):
            fixed = vs_after_update_fix(vid, vs, link, new, say)
            if fixed:
                return True, f'Xray {old} → {new}; {fixed}'
            xray_mark_bad(new, f'{x["host"]}: {chk.get("err") or "нет ответа из России"}')
            try:
                rb = vs_call(vs, 'xray-rollback', timeout=300)
                with lock:
                    x['vless'] = dict(x.get('vless') or {}, ver=rb.get('VER') or new)
                    save_state()
                if not rb.get('VER') or rb['VER'] == new:
                    return False, f'Xray {new} не работает из России, а вернуть прежнюю версию не удалось'
                chk2 = vless_check(link, geo=False)
                return False, (f'Xray {new} не работает из России ({chk.get("err") or "нет ответа"}) — '
                               f'возвращена версия {rb["VER"]}' + ('' if chk2.get('ok') else
                                                                  ', но и с ней сервер из России не отвечает'))
            except VsError as e:
                return False, f'Xray {new} не работает из России, а откатить не удалось: {e}'
    return True, f'Xray {old} → {new}'


def vs_after_update_fix(vid, vs, link, new, say):
    """Новый Xray не пускает шлюз: возможно, нужны новые параметры. Сначала совместимость (minClientVer),
    потом новые ключи на пробу (сервер сам вернёт прежние через 10 минут, если что-то пойдёт не так).
    Удалось — ссылка в шлюзе обновлена, → текст; нет — '' (дальше откат версии)."""
    x = vps_all()[vid]
    say(f'Xray {new} не пускает шлюз — проверяю совместимость…')
    try:
        vs_call(vs, 'harden', timeout=300)
        if vless_check(link, geo=False).get('ok'):
            return 'понадобилась настройка совместимости — добавлена'
    except VsError as e:
        log('после обновления: совместимость', e)
    say('Пробую новые ключи…')
    c = vs_keys_cand(x)
    if vs_trial(x, c, [], 0, (x.get('vless') or {}).get('sni')):
        try:
            vs_call(vs, 'sni-confirm', timeout=60)
            vs_attach(vid, x['snip']['cur']['link'])
            with lock:
                x.pop('snip', None)
                save_state()
            return 'со старыми ключами новая версия не работала — выданы новые, ссылка в шлюзе обновлена'
        except VsError as e:
            log('после обновления: ключи', e)
    try:
        vs_call(vs, 'sni-revert', timeout=120)
    except VsError:
        pass
    with lock:
        x.pop('snip', None)
        save_state()
    return ''


def vs_wait_back(x, since, timeout=VS_BACK_WAIT, say=None):
    """Ждёт, пока сервер вернётся после перезагрузки (новый SSH-вход и свежее время работы). → статус или None."""
    vs = vs_conn(x)
    t0 = time.time()
    time.sleep(40)
    while time.time() - t0 < timeout:
        if say:
            say(f'Жду, пока сервер загрузится… {fmt_dur(time.time() - since)}')
        if tcp_open(x['host'], x['port'], 5, 1):
            try:
                st = vs_call(vs, 'status', timeout=90)
                if int(st.get('UPTIME') or 1e9) < time.time() - since + 30:
                    return st
            except (VsError, ValueError):
                pass
        time.sleep(15)
    return None


def vs_reboot(vid, say=None):
    """Перезагрузить сервер и дождаться его. → (ok, текст)."""
    x = vps_all()[vid]
    vs = vs_conn(x)
    kern = (x.get('sysi') or {}).get('kernel')
    since = time.time()
    vs_call(vs, 'reboot', timeout=60)
    st = vs_wait_back(x, since, say=say)
    if not st:
        with lock:
            x['last'] = {'ok': False, 'err': f'не вернулся после перезагрузки за {VS_BACK_WAIT // 60} мин',
                         'ts': time.time()}
            save_state()
        return False, f'не вернулся после перезагрузки за {VS_BACK_WAIT // 60} минут — проверьте панель хостинга'
    down = time.time() - since
    with lock:
        x['sysi'] = vs_parse_os(st)
        save_state()
    if say:
        say('Проверяю VLESS из России…')
    vs_check(vid)
    last = vps_all().get(vid, {}).get('last') or {}
    newk = (x.get('sysi') or {}).get('kernel')
    txt = f'перезагружен за {fmt_dur(down)}' + (f', ядро {kern} → {newk}' if kern and newk and kern != newk else '')
    if x.get('vless'):
        txt += ', VLESS работает' if last.get('ok') else f', ⚠️ VLESS не отвечает: {last.get("err") or "?"}'
    return bool(last.get('ok')) or not x.get('vless'), txt


def vs_os_upgrade(vid, say=None):
    """Обновить пакеты на сервере (в фоне на сервере, бот следит за ходом). → (ok, текст)."""
    x = vps_all()[vid]
    vs = vs_conn(x)
    vs_call(vs, 'os-upgrade', timeout=120)
    t0 = time.time()
    st = {}
    while time.time() - t0 < 1800:
        time.sleep(15)
        if say:
            say(f'Обновляю пакеты на сервере… {fmt_dur(time.time() - t0)}')
        try:
            st = vs_call(vs, 'os-job', timeout=120)
        except VsError:
            continue
        if not st.get('JOB', '').startswith('running'):
            break
    with lock:
        if st:
            x['sysi'] = vs_parse_os(st)
        save_state()
    job = st.get('JOB', '')
    if job == 'done 0':
        o = x.get('sysi') or {}
        return True, 'пакеты обновлены' + ('; нужна перезагрузка' if o.get('reboot') else '')
    if job.startswith('running'):
        return False, 'обновление идёт дольше 30 минут — проверьте позже кнопкой «🔄 Проверить»'
    return False, f'обновление завершилось с ошибкой ({job or "нет ответа"}): {st.get("TAIL", "")[-200:]}'


# --- подбор маскировки: соседи по сети, проверка из России, применение после подтверждения ---
SNI_TRY_MAX = 6                   # сколько масок пробовать за один заход
SNI_TTL = 600                     # через столько секунд сервер сам вернёт прежнюю маску


def sni_kind(c):
    if c['kind'] == 'o':
        return 'прежняя маска'
    if c['kind'] == 'n':
        return '🏠 сосед по сети' if c['same'] else '🏘 сосед по сети (по IP)'
    return '🌐 из запасного списка'


def vs_sni_screen(vid):
    x = vps_all()[vid]
    pd = x['snip']
    c = pd['cur']
    left = max(int(SNI_TTL - (time.time() - pd['ts'])), 0)
    if c.get('keys'):
        text = ('🔑 <b>Заработало с новыми ключами</b>\n\nМаска и порт прежние, на сервере новые UUID и ключи '
                f'REALITY. Из России ответ за {c.get("ms_ru") or "?"} мс.\n\nПрименить и обновить ссылку в шлюзе? '
                f'Без ответа примерно через {max(left // 60, 1)} мин сервер сам вернёт прежние ключи.')
        return text, [[btn('✅ Применить', f'vs:snok:{vid}')], [btn('✖️ Вернуть прежние', f'vs:snno:{vid}')]]
    text = (f'🎭 <b>Нашлась рабочая маскировка</b>\n\n<b>{h(c["dom"])}</b> — {sni_kind(c)}'
            + (f', адрес {h(c["dest"])}' if c['dest'] != c['dom'] else '')
            + (f'\n<b>Порт {c["port"]}</b> вместо прежнего' if c.get('port') else '')
            + f'\nОт сервера до сайта {c["ms"]} мс; через сервер из России ответ за {c.get("ms_ru") or "?"} мс.'
            + f'\nПрежняя маска: {h(pd.get("orig") or "?")}.\n\nНовая маска уже стоит на сервере на пробу. '
            f'Применить её и обновить ссылку в шлюзе? Без ответа примерно через {max(left // 60, 1)} мин '
            'сервер сам вернёт прежнюю.')
    kb = [[btn('✅ Применить', f'vs:snok:{vid}')]]
    if pd.get('cands'):
        kb.append([btn(f'➡️ Попробовать другую (ещё {len(pd["cands"])})', f'vs:snnext:{vid}')])
    kb.append([btn('✖️ Вернуть прежнюю', f'vs:snno:{vid}')])
    return text, kb


def vs_sni_search(uid, vid, chat, mid, resume=False):
    x = vps_all()[vid]
    vs = vs_conn(x)

    def say(t):
        edit(chat, mid, f'🎭 <b>Подбор маскировки</b>\n\n{t}')
    pd = x.get('snip') or {}
    if resume and 'cands' in pd:
        cands, tried, orig = list(pd['cands']), pd.get('tried', 0), pd.get('orig')
    else:
        say('Ищу сайты-соседи в сети сервера и проверяю запасной список (до минуты)…')
        orig, cands, _ = vs_sni_scan(x)
        tried = 0
    limit = tried + SNI_TRY_MAX
    while cands and tried < limit:
        c = cands.pop(0)
        tried += 1
        say(f'Пробую {tried}-ю: <b>{h(c["dom"])}</b> — {sni_kind(c)}, {c["ms"]} мс от сервера.\n'
            'Проверяю из России… VPN через этот сервер сейчас может прерываться.')
        if vs_trial(x, c, cands, tried, orig):
            return vs_sni_screen(vid)
    try:
        vs_call(vs, 'sni-revert', timeout=120)
    except VsError as e:
        log('маска: откат', e)
    with lock:
        x.pop('snip', None)
        save_state()
    if not tried:
        note = ('⚠️ Подходящих сайтов для маскировки не нашлось (нужны TLS 1.3, HTTP/2 и настоящий сертификат). '
                f'Оставлена прежняя: {h(orig or "?")}.')
    else:
        note = (f'⚠️ Проверено масок: {tried} — ни одна не прошла проверку из России. Оставлена прежняя '
                f'({h(orig or "?")}).\n\nПохоже, дело не в маске: из России режут IP сервера или порт '
                f'{(x.get("vless") or {}).get("port") or "?"}. Попробуйте другой порт (лучше 443) или другой IP у хостинга.')
        if cands:
            note += f'\nНепроверенных вариантов осталось: {len(cands)} — «🎭 Другая маскировка» начнёт заново.'
    if x.get('p443') and (x.get('vless') or {}).get('port') != 443:
        note += f'\nℹ️ Порт 443 на сервере занят программой {h(x["p443"])}.'
    return scr_vs_one(uid, vid, note)


def vs_sni_scan(x):
    """Кандидаты в маски с сервера → (текущая маска, [кандидаты], [свободные порты])."""
    data = vs_call(vs_conn(x), 'sni-scan', timeout=300)
    orig = data.get('SNI') or (x.get('vless') or {}).get('sni')
    cands = []
    for line in data.get('CAND', []):
        f = line.split()
        if len(f) >= 5 and f[0] != orig:
            cands.append({'dom': f[0], 'dest': f[1], 'ms': int(f[2]) if f[2].isdigit() else 0,
                          'same': f[3] == '1', 'kind': f[4]})
    ports = [int(p) for p in (data.get('PORTS') or '').split() if p.isdigit()]
    with lock:
        x['p443'] = data.get('P443') or ''
        save_state()
    return orig, cands, ports


def vs_trial(x, c, cands, tried, orig):
    """Поставить маску (и, возможно, порт) на пробу и проверить из России. True — работает, ждёт подтверждения."""
    env = {k: v for k, v in (('DOMAIN', c.get('dom')), ('DEST', c.get('dest'))) if v}
    if c.get('port'):
        env['NEWPORT'] = c['port']
    if c.get('keys'):
        env['NEWKEYS'] = '1'
    try:
        d = vs_call(vs_conn(x), 'sni-try', env, timeout=180)
    except VsError as e:
        log('проба', c['dom'], c.get('port'), e)
        return False
    link = d.get('LINK', '')
    chk = vless_check(link, geo=False) if link else {'ok': False}
    if not chk.get('ok'):
        return False
    with lock:
        x['snip'] = {'cands': cands, 'tried': tried, 'orig': orig, 'ts': time.time(),
                     'cur': dict(c, link=link, ms_ru=chk.get('ms'))}
        save_state()
    return True


def vs_keys_cand(x):
    """Проба «только новые ключи»: маску, адрес сайта и порт сервер оставит свои."""
    return {'dom': '', 'dest': '', 'ms': 0, 'same': False, 'kind': 'o', 'keys': True}


def vs_fix(uid, vid, chat, mid):
    """🛠 Починить: версия Xray → маски → порты, каждый вариант — проверка из России."""
    x = vps_all()[vid]
    vs = vs_conn(x)
    log_lines = []

    def say(t):
        edit(chat, mid, '🛠 <b>Чиню сервер</b>\n\n' + '\n'.join(log_lines[-6:] + [f'⏳ {t}']))

    def note(t):
        log_lines.append(t)
    say('Проверяю сервер как есть…')
    try:
        link = vs_link(vs)
    except VsError as e:
        return scr_vs_one(uid, vid, f'🔴 Нет доступа по SSH: {h(str(e))}. Починить из бота не получится — '
                                    'проверьте сервер в панели хостинга.')
    chk = vless_check(link, geo=False) if link else {'ok': False}
    if chk.get('ok'):
        vs_attach(vid, link)
        with lock:
            x['last'] = dict(x.get('last') or {}, ok=True, ms=chk.get('ms'), ts=time.time(), stale=False)
            save_state()
        return scr_vs_one(uid, vid, '✅ Сервер из России работает. Ссылка в шлюзе сверена с сервером и при '
                                    'необходимости обновлена.')
    note(f'❌ Как есть: {h(chk.get("err") or "нет ответа")}')
    # 0) совместимость: Xray ≥ 26.7.11 без minClientVer не пускает mihomo
    say('Проверяю совместимость Xray с шлюзом (minClientVer)…')
    try:
        vs_call(vs, 'harden', timeout=300)
        if vless_check(link, geo=False).get('ok'):
            vs_attach(vid, link)
            with lock:
                x['last'] = dict(x.get('last') or {}, ok=True, ts=time.time(), stale=False)
                save_state()
            add_event(f'{admin_name(uid)}: {x["host"]} починен — совместимость Xray с шлюзом')
            return scr_vs_one(uid, vid, '✅ <b>Починено:</b> Xray на сервере не пускал клиента шлюза (новые версии '
                                        'требуют minClientVer). Настройка добавлена, сервер добавлен в шлюз.')
        note('❌ Совместимость в порядке, дело не в ней')
    except VsError as e:
        note(f'❌ Совместимость: {h(str(e))[:120]}')
    # 1) версия Xray
    cur = (x.get('vless') or {}).get('ver') or ''
    rel = xray_release(force=True)
    vers = []
    for t in [(x.get('vless') or {}).get('prev_ver')] + [t for t in rel.get('stable') or [] if vtuple(t) < vtuple(cur)]:
        if t and vtuple(t) != vtuple(cur) and not xray_bad(t) and vtuple(t) not in {vtuple(v) for v in vers}:
            vers.append(t if t.startswith('v') else 'v' + t)
    for t in vers[:2]:
        say(f'Пробую Xray {h(t)} (сейчас {h(cur)})…')
        try:
            d = vs_call(vs, 'update', {'XRAY_VERSION': t}, timeout=600)
        except VsError as e:
            note(f'❌ Xray {h(t)}: не встал ({h(str(e))[:120]})')
            continue
        ok = vless_check(link, geo=False).get('ok')
        if ok:
            xray_mark_bad(cur, f'{x["host"]}: заработал только после возврата на {t}')
            with lock:
                x['vless'] = dict(x.get('vless') or {}, ver=d.get('VER') or t, prev_ver=cur)
                save_state()
            vs_attach(vid, link)
            add_event(f'{admin_name(uid)}: {x["host"]} починен возвратом Xray {cur} → {t}')
            return scr_vs_one(uid, vid, f'✅ <b>Починено:</b> возвращён Xray {h(t)}. Версия {h(cur)} с шлюзом не '
                                        'работает — бот запомнил её и сам больше не поставит. '
                                        'Пока режим Xray лучше держать «сообщать».')
        note(f'❌ Xray {h(t)}: тоже не отвечает')
        try:
            vs_call(vs, 'update', {'XRAY_VERSION': cur if cur.startswith('v') else 'v' + cur}, timeout=600)
        except VsError as e:
            log('починка: возврат версии', e)
    # 2) новые ключи при прежних маске и порте: старые могли попасть в фильтры или не подходить новой версии
    say('Пробую новые ключи REALITY при прежней маске и порте…')
    if vs_trial(x, vs_keys_cand(x), [], 0, (x.get('vless') or {}).get('sni')):
        return vs_sni_screen(vid)
    note('❌ Новые ключи: не помогли')
    # 3) маски, 4) порты
    say('Ищу маски: соседи по сети и запасной список…')
    try:
        orig, cands, ports = vs_sni_scan(x)
    except VsError as e:
        return scr_vs_one(uid, vid, '🔴 Поиск масок не удался: ' + h(str(e)))
    cur_port = (x.get('vless') or {}).get('port')
    trials = list(cands)
    best = [c for c in cands[:2]]
    for p in sorted(ports, key=lambda q: (q != 443, q)):
        trials.append({'dom': orig, 'dest': orig, 'ms': 0, 'same': False, 'kind': 'o', 'port': p})
        trials += [dict(c, port=p) for c in best]
    tried = 0
    while trials and tried < 25:
        c = trials.pop(0)
        tried += 1
        what = f'маска {h(c["dom"])}' + (f', порт {c["port"]}' if c.get('port') else '')
        say(f'Пробую {tried}: {what}…')
        if vs_trial(x, c, trials, tried, orig):
            return vs_sni_screen(vid)
        note(f'❌ {what}')
    try:
        vs_call(vs, 'sni-revert', timeout=120)
    except VsError as e:
        log('починка: откат', e)
    with lock:
        x.pop('snip', None)
        save_state()
    return scr_vs_one(uid, vid, f'⚠️ <b>Починить не удалось.</b> Перепробовано вариантов: {tried + len(vers[:2])}, '
                                f'оставлены прежние настройки (порт {cur_port}, маска {h(orig or "?")}).\n\n'
                                'Порт с сервера открыт, а VLESS не проходит ни с одной маской и портом — похоже, '
                                'блокируют IP сервера целиком. Обычно помогает новый IP у хостинга.')


def vs_sni_apply(uid, vid):
    x = vps_all()[vid]
    pd = x.get('snip')
    if not pd:
        return scr_vs_one(uid, vid, '⚠️ Нет маски на пробе — запустите подбор заново.')
    if time.time() - pd['ts'] > SNI_TTL - 15:
        with lock:
            x.pop('snip', None)
            save_state()
        return scr_vs_one(uid, vid, '⌛ Время пробы вышло — сервер вернул прежнюю маску. Запустите подбор заново.')
    c = pd['cur']
    vs_call(vs_conn(x), 'sni-confirm', timeout=60)
    vs_attach(vid, c['link'])
    with lock:
        x['vless'] = dict(x.get('vless') or {}, ts=time.time())
        if c.get('dom'):
            x['vless']['sni'] = c['dom']
        if c.get('port'):
            x['vless']['port'] = int(c['port'])
        x.pop('snip', None)
        x['last'] = dict(x.get('last') or {}, ok=True, ms=c.get('ms_ru'), ts=time.time(), stale=False)
        save_state()
    if c.get('keys'):
        add_event(f'{admin_name(uid)}: {x["host"]} — новые ключи REALITY')
        return scr_vs_one(uid, vid, '✅ На сервере новые ключи, ссылка в шлюзе обновлена — VPN мог прерваться на '
                                    '5–10 секунд.')
    add_event(f'{admin_name(uid)}: {x["host"]} — маскировка {pd.get("orig")} → {c["dom"]}')
    return scr_vs_one(uid, vid, f'✅ Маскировка: <b>{h(c["dom"])}</b> ({sni_kind(c)})'
                                + (f', порт {c["port"]}' if c.get('port') else '') + '. Ссылка в шлюзе обновлена — '
                                'VPN мог прерваться на 5–10 секунд.')


def vs_update_all(uid, chat, mid):
    """Кнопка «Обновить Xray на всех»: по одному, с проверкой из России и откатом."""
    rel = xray_release(force=True)
    old = xray_outdated(rel)
    if not old:
        return scr_vs(uid, '✅ На всех серверах уже последний Xray' + (f' ({h(rel["tag"])})' if rel.get('tag') else ''))
    res = []
    for i, (vid, x) in enumerate(old, 1):
        key = (x['host'], int(x['port']))
        name = vs_name(x)
        if key in VS_BUSY:
            res.append(f'⏳ {h(name)}: с сервером идёт другая операция')
            continue
        VS_BUSY.add(key)
        try:
            ok, txt = vs_xray_update(vid, rel['tag'], say=lambda t, n=name, i=i: edit(
                chat, mid, f'⬆️ Обновляю Xray до {h(rel["tag"])} — {i} из {len(old)}: {h(n)}\n\n<i>{h(t)}</i>'))
        except VsError as e:
            ok, txt = False, f'не обновлён: {e}'
        finally:
            VS_BUSY.discard(key)
        res.append(f'{"✅" if ok else "⚠️"} {h(name)}: {h(txt)}')
        add_event(f'{admin_name(uid)}: {x["host"]} — {txt}')
    return scr_vs(uid, '\n'.join(res))


def vs_night():
    """Ночью по одному: Xray (если «ставить сам»), затем перезагрузка, если её просит система."""
    c = vpsm()
    rel = xray_release()
    report = []
    stop_reboots = False
    for vid, x in sorted(vps_all().items()):
        key = (x['host'], int(x['port']))
        if key in VS_BUSY:
            continue
        VS_BUSY.add(key)
        name = h(vs_name(x))
        try:
            vs = vs_conn(x)
            try:
                st = vs_call(vs, 'status', {'APTUPDATE': 1}, timeout=400)
            except VsError as e:
                report.append(f'🔴 {name}: нет доступа по SSH — {h(str(e))[:150]}')
                continue
            with lock:
                x['sysi'] = vs_parse_os(st)
                if st.get('VER') and x.get('vless'):
                    x['vless']['ver'] = st['VER']      # версию могли поменять вручную на сервере
                save_state()
            if st.get('HARD') == 'no':
                try:
                    vs_call(vs, 'harden', timeout=300)
                except VsError as e:
                    log('harden', x['host'], e)
            ver = (x.get('vless') or {}).get('ver')
            if c.get('xray') == 'auto' and ver and rel.get('tag') and vtuple(rel['tag']) > vtuple(ver) \
                    and not xray_bad(rel['tag']) and time.time() - (rel.get('pub') or time.time()) >= XRAY_DELAY:
                try:
                    ok, txt = vs_xray_update(vid, rel['tag'])
                except VsError as e:
                    ok, txt = False, f'Xray не обновлён: {e}'
                report.append(f'{"⬆️" if ok else "⚠️"} {name}: {h(txt)}')
            if c.get('os') and (x.get('sysi') or {}).get('reboot') and not stop_reboots:
                try:
                    ok, txt = vs_reboot(vid)
                except VsError as e:
                    ok, txt = False, f'перезагрузить не удалось: {e}'
                report.append(f'{"🔁" if ok else "🔴"} {name}: {h(txt)}')
                if not ok:
                    stop_reboots = True           # что-то не так — остальные сегодня не трогаем
        except Exception:
            log('vs_night:', traceback.format_exc())
        finally:
            VS_BUSY.discard(key)
    if report:
        text = '🌙 <b>Ночное обслуживание своих серверов</b>\n\n' + '\n'.join(report)
        add_event('Ночное обслуживание своих серверов')
        bad = any(r.startswith(('🔴', '⚠️')) for r in report)
        notify('os', text, keep=bad, auto=not bad)


def vs_rel_tick():
    """Раз в сутки: вышел ли новый Xray. Сообщить один раз на версию."""
    c = vpsm()
    if c.get('xray') == 'off' or not any((x.get('vless') or {}).get('ver') for x in vps_all().values()):
        return
    if time.time() - vps_rt['rel_last'] < 6 * 3600:
        return
    vps_rt['rel_last'] = time.time()
    rel = xray_release(force=True)
    old = xray_outdated(rel)
    if not old or c.get('notified') == rel.get('tag'):
        return
    with lock:
        c['notified'] = rel['tag']
        save_state()
    lst = ', '.join(f'{h(vs_name(x))} ({h(x["vless"]["ver"])})' for _, x in old)
    text = f'⬆️ <b>Вышел Xray {h(rel["tag"])}</b>\nНа ваших серверах старее: {lst}.'
    if c.get('xray') == 'auto':
        when = max(rel.get('pub') or 0, time.time() - XRAY_DELAY) + XRAY_DELAY
        text += f'\n\nПоставлю сам ночью, начиная с {time.strftime("%d.%m", time.localtime(when))}, ' \
                'с проверкой из России и откатом, если что-то сломается.'
    owner_on = (state['admins'].get(str(OWNER)) or {}).get('notify', {}).get('os', True)
    add_event(f'Вышел Xray {rel["tag"]}')
    if c.get('xray') == 'auto' and quiet_on():
        quiet_log(text)                       # поставит сам ночью — беспокоить незачем
        return
    if owner_on:
        send(OWNER, gw_prefix(text), [[btn('⬆️ Обновить сейчас', 'vs:updall'), btn('🛰 Серверы', 'vs')]])
    notify('os', text, exclude=OWNER)


def vs_tick():
    if not vps_all():
        return
    try:
        vs_rel_tick()
    except Exception:
        log('vs_rel_tick:', traceback.format_exc())
    c = vpsm()
    today = time.strftime('%Y-%m-%d')
    if vps_rt['night'] or c.get('night_day') == today or not in_window(OS_SLOT_VPS):
        return
    with lock:
        c['night_day'] = today
        save_state()
    vps_rt['night'] = True

    def job():
        try:
            vs_night()
        finally:
            vps_rt['night'] = False
    threading.Thread(target=job, daemon=True).start()


def maint_loop():
    """Обслуживание: обновления Ubuntu, ночные перезагрузки, свои серверы."""
    time.sleep(90)
    while True:
        try:
            mh_tick()
        except Exception:
            log('mh_tick:', traceback.format_exc())
        try:
            os_tick()
        except Exception:
            log('os_tick:', traceback.format_exc())
        try:
            vs_tick()
        except Exception:
            log('vs_tick:', traceback.format_exc())
        try:
            clock_tick()
        except Exception:
            log('clock_tick:', traceback.format_exc())
        time.sleep(30)


# ---------------- консоль: vpngw <команда> и меню без Telegram ----------------
# Если Telegram недоступен, шлюзом управляют с самого сервера. Консоль ходит в запущенного бота через
# локальный сокет (только root), поэтому всё, что умеет меню бота, умеет и консоль, а состояние не
# расходится. Если бот не запущен, vpngw выполняет то же самое сам (vpnbot.py --cli-direct).
CLI_CHAT = 0                       # «чат» консоли: Telegram таких не выдаёт
CLI_SOCK = '/run/vpngw/cli.sock'
CLI_FILES = '/root/vpngw-files'    # сюда консоль кладёт файлы, которые бот отправил бы в чат (копии, конфиги)
cli_sink = {'w': None}
cli_lock = threading.Lock()
cli_mid = [1000]


def cli_emit(kind, **kw):
    w = cli_sink['w']
    if w:
        try:
            w(dict(kw, t=kind))
        except Exception:
            pass


def cli_kb(kb):
    return [[{'text': b.get('text', ''), 'data': b.get('callback_data'), 'url': b.get('url')} for b in row]
            for row in (kb or [])]


def cli_tg(method, params):
    """Ответ «Telegram» для консоли: экраны уходят в терминал, остальное — молча «успешно»."""
    if method in ('sendMessage', 'editMessageText'):
        cli_emit('screen', text=params.get('text') or '',
                 kb=cli_kb((params.get('reply_markup') or {}).get('inline_keyboard')))
        if method == 'sendMessage':
            cli_mid[0] += 1
            return {'message_id': cli_mid[0]}
        return {'message_id': params.get('message_id') or cli_mid[0]}
    return True


def cli_file(filename, content, caption=None, kb=None):
    os.makedirs(CLI_FILES, mode=0o700, exist_ok=True)
    data = content if isinstance(content, bytes) else content.encode()
    path = os.path.join(CLI_FILES, os.path.basename(filename) or 'file')
    try:
        if open(path, 'rb').read() != data:              # другой файл с тем же именем не затираем
            stem, ext = os.path.splitext(path)
            path = f'{stem}-{time.strftime("%Y%m%d-%H%M%S")}{ext}'
    except OSError:
        pass
    with open(path, 'wb') as f:
        f.write(data)
    os.chmod(path, 0o600)
    cli_emit('screen', text=(caption or '') + f'\n\n📎 Файл сохранён: {path}', kb=cli_kb(kb))
    cli_mid[0] += 1
    return {'message_id': cli_mid[0]}


def cli_from():
    return {'id': OWNER, 'first_name': (state['admins'].get(str(OWNER)) or {}).get('name') or 'console'}


def cli_press(data):
    dispatch({'update_id': 0, 'callback_query': {
        'id': 'cli', 'from': cli_from(), 'data': data,
        'message': {'message_id': cli_mid[0], 'chat': {'id': CLI_CHAT, 'type': 'private'}}}})


def cli_text(text):
    cli_mid[0] += 1
    dispatch({'update_id': 0, 'message': {'message_id': cli_mid[0], 'from': cli_from(), 'text': text,
                                          'chat': {'id': CLI_CHAT, 'type': 'private'}}})


def cli_out(text):
    cli_emit('out', text=text)


def cli_find_server(q):
    names = [p['name'] for p in servers()]
    exact = [n for n in names if n.lower() == q.lower()]
    part = [n for n in names if q.lower() in n.lower()]
    if exact:
        return exact[0]
    if len(part) == 1:
        return part[0]
    raise SystemExit('Нет такого сервера' if not part else 'Подходит несколько: ' + '; '.join(part))


def cli_direct(on):
    """Аварийно: трафик клиентов WireGuard (и второго порта) напрямую, мимо mihomo (если VPN лёг совсем)."""
    rules = run(['ip', 'rule', 'show'], 5).stdout
    net = f'{WG_NET}.0/24'
    l2 = lan2_conf()
    ifs = [WG_IF] + ([l2['if']] if l2 else [])
    who = 'клиенты WireGuard' + (' и сеть за вторым портом' if l2 else '')
    if on:
        for i in ifs:
            if not re.search(rf'iif {re.escape(i)} lookup main', rules):
                run(['ip', 'rule', 'add', 'iif', i, 'lookup', 'main', 'priority', '99'], 5)
        run(['nft', 'add', 'table', 'ip', 'vpngw_direct'], 5)
        run(['nft', 'add', 'chain', 'ip', 'vpngw_direct', 'post',
             '{ type nat hook postrouting priority 100 ; }'], 5)
        run(['nft', 'flush', 'chain', 'ip', 'vpngw_direct', 'post'], 5)
        run(['nft', 'add', 'rule', 'ip', 'vpngw_direct', 'post', 'ip', 'saddr', net, 'oifname', '!=', WG_IF,
             'masquerade'], 5)
        with lock:
            state['direct_mode'] = time.time()
            save_state()
        add_event(f'Консоль: аварийный режим — {who} напрямую, без VPN')
        return f'Аварийный режим включён: {who} идут в интернет напрямую, без VPN.\n' \
               'Выключить: vpngw direct off. Режим сбросится и при перезагрузке сервера.'
    for i in ifs:
        while re.search(rf'iif {re.escape(i)} lookup main', run(['ip', 'rule', 'show'], 5).stdout):
            if run(['ip', 'rule', 'del', 'iif', i, 'lookup', 'main', 'priority', '99'], 5).returncode != 0:
                break
    run(['nft', 'delete', 'table', 'ip', 'vpngw_direct'], 5)
    with lock:
        state.pop('direct_mode', None)
        save_state()
    add_event('Консоль: аварийный режим выключен, клиенты снова через VPN')
    return f'Аварийный режим выключен: {who} снова идут через VPN.'


def cli_tg_test():
    lines = []
    for name, opener in (('через VPN', proxy_opener), ('напрямую', direct_opener)):
        t0 = time.time()
        try:
            with opener.open(f'https://api.telegram.org/bot{TOKEN}/getMe', timeout=10) as r:
                me = json.load(r).get('result') or {}
            lines.append(f'✅ Telegram {name}: отвечает за {int((time.time() - t0) * 1000)} мс, бот @{me.get("username")}')
        except urllib.error.HTTPError as e:
            lines.append(f'⚠️ Telegram {name}: отвечает, но токен не принят (HTTP {e.code})')
        except Exception as e:
            lines.append(f'❌ Telegram {name}: {str(e)[:120]}')
    return '\n'.join(lines)


def cli_set_owner(uid):
    """Сменить владельца бота (если прежний недоступен). Меняет ADMIN_ID в /etc/vpnbot.env."""
    try:
        txt = open(ENV_FILE, encoding='utf-8').read()
    except OSError as e:
        raise SystemExit(f'не прочитать {ENV_FILE}: {e}')
    txt = re.sub(r'^ADMIN_ID=.*$', f'ADMIN_ID={uid}', txt, flags=re.M) if re.search(r'^ADMIN_ID=', txt, re.M) \
        else txt.rstrip('\n') + f'\nADMIN_ID={uid}\n'
    with open(ENV_FILE + '.tmp', 'w', encoding='utf-8') as f:
        f.write(txt)
    os.chmod(ENV_FILE + '.tmp', 0o600)
    os.replace(ENV_FILE + '.tmp', ENV_FILE)
    return (f'Владелец бота теперь {uid}. Бот перезапустится; новому владельцу нужно написать боту /start.\n'
            'Прежний владелец остаётся админом — убрать: 👥 Админы.')


def cli_backup_check(path, pw=''):
    import io
    import tarfile
    pw = pw or bk_auto_pw()
    try:
        ct, signed = bk_open(open(path, 'rb').read(), pw)
        dec = openssl_enc(ct, pw, decrypt=True)
        with tarfile.open(fileobj=io.BytesIO(dec), mode='r:gz') as tar:
            names = tar.getnames()
            man = json.load(tar.extractfile('manifest.json'))
    except Exception as e:
        raise SystemExit(f'❌ Копию не прочитать: {e}')
    if not signed and vtuple(str(man.get('version') or '0')) >= (2, 6, 1):
        raise SystemExit(f'❌ У копии версии {man.get("version")} нет подписи — файл изменён, восстанавливать нельзя.')
    files = [n[len('files'):] for n in names if n.startswith('files/')]
    groups = {}
    for p in files:
        key = next((b for b in BK_PATHS if p == b or p.startswith(b.rstrip('/') + '/')), 'прочее')
        groups[key] = groups.get(key, 0) + 1
    out = [f'✅ Копия читается: {path}',
           '🔏 Подпись сходится — копию не меняли.' if signed else
           'ℹ️ Копия без подписи (сделана до версии 2.6.1): прочитать можно, но проверить, что её не меняли, нельзя.',
           f'Сделана {man.get("created_text")} на {man.get("host")} («{man.get("gw_name")}»), версия {man.get("version")}',
           f'Клиентов WireGuard: {man.get("peers")}, подписок: {man.get("subs")}, своих VPS: {man.get("vps")}, '
           f'админов: {man.get("admins")}']
    if man.get('vps_list'):
        out.append('Свои серверы: ' + ', '.join(map(str, man['vps_list'])))
    if man.get('nodes'):
        out.append('Подключённые шлюзы: ' + ', '.join(map(str, man['nodes'])))
    out += ['', 'Внутри:']
    out += [f'  {k}: {n} файл(ов)' for k, n in sorted(groups.items())]
    missing = [b for b in ('/etc/vpnbot.env', '/etc/wireguard', '/etc/mihomo/config.yaml', STATE_FILE) if b not in groups]
    if missing:
        out += ['', '⚠️ Нет в копии: ' + ', '.join(missing)]
    return '\n'.join(out)


CLI_HELP = {
    'menu': ('', 'меню бота прямо в консоли: те же экраны и кнопки, выбор цифрой'),
    'status': ('', 'службы и IP через VPN'),
    'top': ('', 'живая панель: процессор, память, сеть, соединения, сервер (обновляется каждую секунду)'),
    'diag': ('', 'самодиагностика: сервер, устойчивость, Telegram/YouTube, очередь mihomo, страховка обновления'),
    'servers': ('', 'серверы VPN и их пинг'),
    'use': ('<сервер|auto>', 'выбрать сервер вручную (можно часть названия) или вернуть автовыбор'),
    'mode': ('<fast|stable|priority>', 'режим переключения серверов'),
    'route': ('[smart|list|blocked|all]', 'показать или сменить маршрутизацию'),
    'site': ('<адрес>', 'куда идёт сайт: правило, сервер, открывается ли'),
    'direct': ('<on|off>', 'АВАРИЙНО: клиенты WireGuard и второй порт напрямую, мимо VPN'),
    'restart': ('<mihomo|bot|wg|all>', 'перезапустить службу'),
    'logs': ('<bot|mihomo|wg|install|os> [строк]', 'журнал службы'),
    'peers': ('', 'клиенты WireGuard'),
    'add': ('"Имя" <phone|pc>', 'новый клиент WireGuard'),
    'qr': ('"Имя"|номер', 'QR-код и файл клиента'),
    'del': ('"Имя"|номер', 'удалить клиента WireGuard'),
    'mikrotik': ('"Имя" <сеть_офиса> [внешний_интерфейс]',
                 'MikroTik: ключ и готовые команды (офис через шлюз, при сбое — напрямую, проброс портов не ломается)'),
    'vps': ('[list|check N|fix N|xray N|reboot N]', 'свои серверы VLESS'),
    'tg': ('<test|owner ID>', 'проверить связь с Telegram; сменить владельца бота'),
    'backup': ('<now|list|check файл>', 'резервные копии'),
    'update': ('[check|mihomo]', 'обновить шлюз или mihomo (со страховкой и автооткатом)'),
    'rollback': ('', 'вернуть версию до последнего обновления'),
    'os': ('<check|upgrade|reboot>', 'обновления Ubuntu, перезагрузка'),
    'help': ('[команда]', 'эта справка'),
}


def cli_help(cmd=None):
    if cmd and cmd in CLI_HELP:
        a, d = CLI_HELP[cmd]
        return f'vpngw {cmd} {a}\n  {d}'
    w = max(len(f'{k} {a}') for k, (a, _) in CLI_HELP.items())
    lines = ['Управление VPN-шлюзом из консоли (нужен sudo). Без команды — меню.', '']
    lines += [f'  vpngw {(k + " " + a).ljust(w)}  {d}' for k, (a, d) in CLI_HELP.items()]
    lines += ['', 'Если Telegram недоступен, всё, что есть в боте, есть в «vpngw menu».']
    return '\n'.join(lines)


def cli_cmd(argv):
    """Команды консоли, которые выполняются внутри бота. Экраны — через cli_press."""
    c, a = (argv[0] if argv else 'help'), argv[1:]
    if c == 'help':
        return cli_out(cli_help(a[0] if a else None))
    if c == 'diag':
        return cli_press('diag')
    if c == 'servers':
        return cli_press('servers')
    if c == 'use':
        if not a:
            raise SystemExit('vpngw use <сервер|auto>')
        if a[0].lower() == 'auto':
            v = state.get('vpn')
            if v:
                back_to_auto(v, 'Консоль: автовыбор сервера')
            return cli_out('Автовыбор включён.')
        return cli_press(f'srv:0:{tag(cli_find_server(" ".join(a)))}')
    if c == 'mode':
        if not a or a[0] not in MODES:
            raise SystemExit('vpngw mode <' + '|'.join(MODES) + '>')
        cli_press(f'swm:{a[0]}')
        if vpn_dirty(vpn()):
            cli_press('swapply')
        return
    if c == 'route':
        if not a:
            return cli_press('swr')
        if a[0] not in ROUTING:
            raise SystemExit('vpngw route <' + '|'.join(ROUTING) + '>')
        cli_press(f'swr:{a[0]}')
        if vpn_dirty(vpn()):
            cli_press('swapply:r')
        return
    if c == 'site':
        if not a:
            raise SystemExit('vpngw site <адрес>')
        return cli_text('/site ' + a[0])
    if c == 'direct':
        if not a or a[0] not in ('on', 'off'):
            raise SystemExit('vpngw direct <on|off>')
        return cli_out(cli_direct(a[0] == 'on'))
    if c == 'tg':
        if a[:1] == ['test']:
            return cli_out(cli_tg_test())
        if a[:1] == ['owner'] and len(a) == 2 and a[1].isdigit():
            out = cli_set_owner(int(a[1]))
            threading.Timer(1.5, lambda: run(['systemctl', 'restart', 'vpnbot'], 30)).start()
            return cli_out(out)
        raise SystemExit('vpngw tg test | vpngw tg owner <Telegram ID>')
    if c == 'backup':
        if a[:1] == ['now']:
            path, man = bk_make(bk_auto_pw(), why='из консоли')
            return cli_out(f'✅ Копия: {path} ({man["size"] // 1024} КБ, файлов {man["files"]}). '
                           'Пароль — как у автокопий (Резервные копии в боте).')
        if a[:1] == ['list']:
            lst = bk_list()
            return cli_out('\n'.join(f'{x["name"]}  {x.get("size", 0) // 1024} КБ' for x in lst) or 'Копий нет.')
        if a[:1] == ['check'] and len(a) == 2:
            return cli_out(cli_backup_check(a[1], cli_sink.get('pw') or ''))
        raise SystemExit('vpngw backup now | list | check <файл>')
    if c == 'update':
        if a[:1] == ['mihomo']:
            ok, txt = mihomo_update(say=lambda t: cli_out('⏳ ' + t))
            return cli_out(('✅ ' if ok else '↩️ ') + txt)
        if a[:1] == ['check']:
            u = check_update()
            return cli_out(f'Сейчас {BOT_VERSION}, на GitHub {u.get("latest")}.'
                           + (' Обновить: vpngw update' if update_available() else ' Обновлять нечего.'))
        cli_press('upd:check')
        if not update_available():
            return cli_out('Уже последняя версия.')
        start_self_update(CLI_CHAT)
        return cli_out('Обновление запущено. Бот перезапустится через минуту; 15 минут новая версия под страховкой — '
                       'если станет хуже, вернётся прежняя. Итог: vpngw logs install')
    if c == 'os':
        sub = a[0] if a else 'check'
        if sub == 'check':
            os_check(True)
            return cli_press('os')
        if sub == 'upgrade':
            err = os_start_upgrade(OWNER)
            return cli_out(f'🔴 {err}' if err else 'Обновление Ubuntu запущено в фоне. Ход: vpngw logs os')
        if sub == 'reboot':
            cli_out('Перезагружаю сервер. VPN пропадёт примерно на минуту.')
            threading.Thread(target=os_reboot, args=('manual', OWNER), daemon=True).start()
            return
        raise SystemExit('vpngw os check | upgrade | reboot')
    if c == 'vps':
        lst = sorted(vps_all().items())
        if not a or a[0] == 'list':
            return cli_press('vs')
        if len(a) == 2 and a[1].isdigit() and 1 <= int(a[1]) <= len(lst):
            vid = lst[int(a[1]) - 1][0]
            act = {'check': 'chk', 'fix': 'fix!', 'xray': 'upd!', 'reboot': 'rb!'}.get(a[0])
            if act:
                return cli_press(f'vs:{act}:{vid}')
        raise SystemExit('vpngw vps list | check N | fix N | xray N | reboot N  (N — номер в списке)')
    if c == 'mikrotik':
        if len(a) not in (2, 3):
            raise SystemExit('vpngw mikrotik "Имя" <сеть_офиса> [внешний_интерфейс]')
        try:
            net = str(ipaddress.ip_network(a[1], strict=False))
        except ValueError:
            raise SystemExit(f'Не понял сеть: {a[1]} (пример: 192.168.88.0/24)')
        if any(p['name'].lower() == a[0].lower() for p in wg_state()['peers'].values()):
            raise SystemExit(f'Клиент «{a[0]}» уже есть. Изменить его — в «vpngw menu» → WireGuard.')
        ctx = mt_defaults(a[0])
        ctx.update(step=None, route='lan', nets=[net], wan=a[2] if len(a) == 3 else None,
                   local=bool(lan_ip()) and ipaddress.ip_address(lan_ip()) in ipaddress.ip_network(net))
        if ctx['local'] and int(ctx['port']) == gw_ext_port():
            ctx['port'] = mt_free_port(set(), {gw_ext_port()})
        bad = [x for x in mt_warnings(ctx) if x.startswith('🔴')]
        if bad:
            raise SystemExit(re.sub(r'<[^>]+>', '', '\n'.join(bad)))
        pub = mt_save(OWNER, ctx)
        wg_send_conf(CLI_CHAT, pub)
        return cli_out('Офис пойдёт в интернет через шлюз; если шлюз или VPN перестанут пропускать трафик — напрямую, '
                       'и обратно сам. Проброшенные снаружи порты работают как раньше.\n'
                       'На MikroTik: Safe Mode (Ctrl+X), затем вставьте содержимое файла в New Terminal '
                       '(или загрузите файл в Files и выполните /import file-name=ИМЯ.rsc).')
    if c == 'press':                   # служебное: нажать кнопку меню (для меню консоли)
        return cli_press(a[0] if a else 'menu')
    raise SystemExit(f'Неизвестная команда: {c}. Справка: vpngw help')


def cli_handle(req, writer):
    with cli_lock:
        cli_sink['w'] = writer
        cli_sink['pw'] = req.get('pw')
        CTX.cli_bg = True
        try:
            if 'press' in req:
                cli_press(req['press'])
            elif 'text' in req:
                cli_text(req['text'])
            else:
                cli_cmd(req.get('argv') or [])
        except SystemExit as e:
            writer({'t': 'err', 'text': str(e)})
        except Exception as e:
            log('консоль:', traceback.format_exc())
            writer({'t': 'err', 'text': f'ошибка: {e}'})
        finally:
            CTX.cli_bg = False
            cli_sink['w'] = None
            cli_sink['pw'] = None


def cli_server():
    import socket
    os.makedirs(os.path.dirname(CLI_SOCK), mode=0o700, exist_ok=True)
    os.chmod(os.path.dirname(CLI_SOCK), 0o700)
    try:
        os.unlink(CLI_SOCK)
    except FileNotFoundError:
        pass
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(CLI_SOCK)
    os.chmod(CLI_SOCK, 0o600)
    srv.listen(4)

    def serve(conn):
        f = conn.makefile('rwb')
        try:
            req = json.loads(f.readline() or b'{}')

            def writer(ev):
                f.write(json.dumps(ev, ensure_ascii=False).encode() + b'\n')
                f.flush()
            cli_handle(req, writer)
            writer({'t': 'done'})
        except Exception:
            pass
        finally:
            try:
                f.close()
                conn.close()
            except Exception:
                pass
    while True:
        try:
            conn, _ = srv.accept()
            threading.Thread(target=serve, args=(conn,), daemon=True).start()
        except Exception:
            time.sleep(1)


def cli_direct_run(req):
    """Бот не запущен: выполнить запрос консоли прямо здесь. Telegram не трогаем — он может быть недоступен."""
    global CLI_NO_TG
    CLI_NO_TG = True
    load_state()

    def writer(ev):
        sys.stdout.write(json.dumps(ev, ensure_ascii=False) + '\n')
        sys.stdout.flush()
    cli_handle(req, writer)
    writer({'t': 'done'})


CLI_NO_TG = False


# ---------------- обновления ----------------
def vtuple(v):
    return tuple(int(x) for x in re.findall(r'\d+', v or '0'))


def raw_url(path):
    return f'https://raw.githubusercontent.com/{UPDATE_REPO}/{UPDATE_BRANCH}/{path}'


def fetch(url, timeout=30, binary=False):
    last = None
    for opener in (proxy_opener, direct_opener):
        try:
            req = urllib.request.Request(url + ('&' if '?' in url else '?') + f't={int(time.time())}',
                                         headers={'User-Agent': 'vpngw/' + BOT_VERSION, 'Cache-Control': 'no-cache'})
            with opener.open(req, timeout=timeout) as r:
                data = r.read()
            return data if binary else data.decode('utf-8', 'replace')
        except Exception as e:
            last = e
    raise RuntimeError(f'не удалось скачать {url}: {last}')


def check_update():
    txt = fetch(raw_url('VERSION')).split()
    latest, sha = txt[0], (txt[1] if len(txt) > 1 else '')
    changes = ''
    try:
        cl = fetch(raw_url('CHANGELOG.md'))
        parts = re.split(r'^## ', cl, flags=re.M)
        keep = [x for x in parts[1:] if vtuple(x.split()[0]) > vtuple(BOT_VERSION)]
        changes = '\n'.join('## ' + x.strip() for x in keep)
    except Exception:
        pass
    with lock:
        state['upd'] = {'latest': latest, 'sha': sha, 'changes': changes, 'checked': time.time(),
                        'notified': (state.get('upd') or {}).get('notified')}
        save_state()
    return state['upd']


def update_available():
    u = state.get('upd') or {}
    return bool(u.get('latest')) and vtuple(u['latest']) > vtuple(BOT_VERSION)


MH_PREV = '/var/lib/vpngw/backup/mihomo.prev'     # прежний бинарник: к нему откатываемся
MH_SETTLE = 3 * 86400                               # сам ставлю только релиз, которому уже 3 дня
MH_CHECK_EVERY = 12 * 3600
MH_GUARD = (20, 30, 40, 60, 60)                     # проверки после обновления, с; две плохие подряд — откат


def mh_cfg():
    with lock:
        c = state.setdefault('mh', {})
        c.setdefault('auto', True)
        c.setdefault('bad', {})
        return c


def mihomo_bin():
    return shutil.which('mihomo') or '/usr/bin/mihomo'


def mihomo_cur():
    out = run([mihomo_bin(), '-v'], 10).stdout
    m = re.search(r'v\d+\.\d+\.\d+', out)
    return m.group(0) if m else None


def mihomo_release(force=False):
    """Последний релиз mihomo (кэш на 12 ч) → {'tag', 'ts', 'url'}."""
    c = mh_cfg()
    r = c.get('rel') or {}
    if not force and r.get('checked', 0) > time.time() - MH_CHECK_EVERY:
        return r
    rel = json.loads(fetch('https://api.github.com/repos/MetaCubeX/mihomo/releases/latest', 20))
    arch = {'x86_64': 'amd64-v1', 'aarch64': 'arm64'}.get(platform.machine())
    tagname = rel['tag_name']
    url = next((x['browser_download_url'] for x in rel.get('assets', [])
                if arch and x['name'] == f'mihomo-linux-{arch}-{tagname}.deb'), None)
    try:
        ts = datetime.strptime(rel.get('published_at', ''), '%Y-%m-%dT%H:%M:%SZ').replace(
            tzinfo=timezone.utc).timestamp()
    except Exception:
        ts = time.time()
    r = {'tag': tagname, 'ts': ts, 'url': url, 'checked': time.time()}
    with lock:
        c['rel'] = r
        save_state()
    return r


def mihomo_versions():
    cur, latest = mihomo_cur(), None
    try:
        latest = mihomo_release(force=True)['tag']
    except Exception as e:
        log('mihomo latest:', e)
    return cur, latest


def mihomo_put_prev():
    """Вернуть прежний бинарник: копия рядом и атомарная замена (поверх работающего файла cp не пишет)."""
    dst = mihomo_bin()
    tmp = dst + '.vpngw-rb'
    shutil.copy2(MH_PREV, tmp)
    os.chmod(tmp, 0o755)
    os.replace(tmp, dst)


def mihomo_update(say=None, auto=False):
    """Обновить mihomo; если стало хуже (mihomo молчит, VPN перестал проходить) — вернуть прежний.
    → (ok, текст). Неудачная версия запоминается и сама больше не ставится."""
    say = say or (lambda t: None)
    c = mh_cfg()
    rel = mihomo_release(force=True)
    cur, tagname = mihomo_cur(), rel['tag']
    if cur and vtuple(cur) >= vtuple(tagname):
        return True, f'уже стоит {cur}'
    if not rel.get('url'):
        raise RuntimeError('в релизе нет пакета для этой архитектуры: ' + platform.machine())
    say(f'Скачиваю mihomo {tagname}…')
    data = fetch(rel['url'], 300, binary=True)
    os.makedirs(UPDATE_DIR, exist_ok=True)
    os.makedirs(os.path.dirname(MH_PREV), exist_ok=True)
    deb = os.path.join(UPDATE_DIR, 'mihomo.deb')
    with open(deb, 'wb') as f:
        f.write(data)
    say('Проверяю, как работает сейчас…')
    base = health_snapshot()
    shutil.copy2(mihomo_bin(), MH_PREV)
    with lock:
        c['prev'] = cur
        c['busy'] = {'to': tagname, 'ts': time.time()}
        save_state()

    def back(why, restart=True):
        mihomo_put_prev()
        if restart:
            run(['systemctl', 'restart', 'mihomo'], 60)
        with lock:
            c['bad'][tagname] = {'ts': time.time(), 'why': why}
            c.pop('busy', None)
            save_state()
        add_event(f'mihomo {tagname}: {why} — возвращён {cur}')
        alive = False
        for _ in range(10):
            time.sleep(3)
            try:
                alive = bool(api('/version', timeout=5))
                break
            except Exception:
                pass
        return False, (f'mihomo {tagname}: {why} — возвращён {cur}' +
                       ('' if alive else '. ⚠️ Но и прежний mihomo не отвечает — проверьте: vpngw logs mihomo'))
    say(f'Ставлю mihomo {tagname}…')
    r = run(['apt-get', 'install', '-y', '-qq', '--allow-downgrades', deb], 300)
    if r.returncode != 0:
        return back('не установился: ' + (r.stderr or r.stdout)[-200:].strip(), restart=False)
    t = run([mihomo_bin(), '-d', GEO_DIR, '-t'], 120)
    if t.returncode != 0:
        return back('не принимает конфиг: ' + (t.stdout + t.stderr)[-200:].strip(), restart=False)
    say(f'Перезапускаю mihomo {tagname}, VPN прервётся на 10–20 секунд…')
    run(['systemctl', 'restart', 'mihomo'], 60)
    streak, why = 0, ''
    for i, pause in enumerate(MH_GUARD, 1):
        time.sleep(pause)
        say(f'Проверяю mihomo {tagname} после обновления: {i} из {len(MH_GUARD)}…')
        why = guard_worse(base, health_snapshot())
        streak = streak + 1 if why else 0
        if streak >= 2:
            return back(why)
    with lock:
        c.pop('busy', None)
        c['last'] = {'ts': time.time(), 'from': cur, 'to': tagname, 'auto': auto}
        save_state()
    add_event(f'mihomo обновлён {cur} → {tagname}' + (' (ночью)' if auto else ''))
    return True, f'mihomo {cur} → {tagname}'


def mh_tick():
    """Раз в 12 ч узнаёт о новом mihomo; если «ставить сам» — ночью, после 3 дней от выхода, со страховкой."""
    c = mh_cfg()
    if c.get('busy') and time.time() - c['busy'].get('ts', 0) > 1800:
        with lock:
            c.pop('busy', None)                 # бот перезапустился посреди обновления
            save_state()
    try:
        rel = mihomo_release()
    except Exception as e:
        log('mihomo: релиз', e)
        return
    cur = mihomo_cur()
    tagname = rel.get('tag')
    if not cur or not tagname or vtuple(tagname) <= vtuple(cur) or tagname in c['bad']:
        return
    if c.get('told') != tagname:
        with lock:
            c['told'] = tagname
            save_state()
        notify('os', f'🧱 Вышел mihomo <b>{h(tagname)}</b> (у вас {h(cur)}). ' + (
            f'Поставлю сам ночью ({os_slot_text(os_slot())}), когда релизу будет 3 дня; если станет хуже — '
            'верну прежний.' if c['auto'] else 'Обновить: 🔧 Управление → 🆕 Обновления → 🧱 mihomo.'), auto=c['auto'])
    today = time.strftime('%Y-%m-%d')
    if not c['auto'] or time.time() - rel.get('ts', 0) < MH_SETTLE or c.get('night_day') == today:
        return
    if not in_window(os_slot()) or state.get('upd_guard') or (state.get('os') or {}).get('job'):
        return
    if run(['pgrep', '-x', 'dpkg|apt-get|apt|unattended-upgr'], 5).returncode == 0:
        return
    with lock:
        c['night_day'] = today
        save_state()
    try:
        ok, txt = mihomo_update(auto=True)
    except Exception as e:
        ok, txt = False, f'mihomo {tagname} не обновлён: {e}'
    notify('os', ('🧱 ' if ok else '⚠️ ') + h(txt) + ('' if ok else
                  '\nПрежняя версия работает; эту версию сам больше ставить не буду.'), keep=not ok, auto=True)


def start_self_update(chat):
    # Сумму берём свежую: с прошлой проверки на GitHub могли выложить новую версию. Сразу после выкладки GitHub
    # несколько минут может отдавать VERSION и install.sh от разных версий — тогда ждём и пробуем ещё.
    for n in range(4):
        if n:
            time.sleep(20)
        u = check_update()
        data = fetch(raw_url('install.sh'), 120, binary=True)
        if not u.get('sha') or hashlib.sha256(data).hexdigest() == u['sha']:
            break
    else:
        raise RuntimeError('GitHub ещё отдаёт файлы от разных версий (так бывает минут пять после выкладки). '
                           'Нажмите «Обновить» ещё раз через несколько минут')
    if vtuple(u['latest']) <= vtuple(BOT_VERSION):
        raise RuntimeError(f'на GitHub {u["latest"]}, у вас {BOT_VERSION} — обновлять нечего')
    os.makedirs(UPDATE_DIR, exist_ok=True)
    path = os.path.join(UPDATE_DIR, 'install.sh')
    with open(path, 'wb') as f:
        f.write(data)
    os.chmod(path, 0o700)
    r = run(['bash', '-n', path], 20)
    if r.returncode != 0:
        raise RuntimeError('скачанный install.sh с ошибкой: ' + r.stderr[-200:])
    try:
        base = health_snapshot()
    except Exception:
        base = None
    with lock:
        state['upd_pending'] = {'to': u.get('latest'), 'chat': chat, 'from': BOT_VERSION, 'ts': time.time()}
        state['upd_guard'] = {'from': BOT_VERSION, 'to': u.get('latest'), 'ts': time.time() + 60, 'base': base}
        save_state()
    unit = f'vpngw-update-{int(time.time())}'
    r = run(['systemd-run', f'--unit={unit}', '--collect', '/bin/bash', path, '--self-update'], 30)
    if r.returncode != 0:
        raise RuntimeError('не удалось запустить обновление: ' + r.stderr[-200:])


def notify_to(uids, kind, text, keep=False):
    """Важное сообщение конкретным людям — независимо от их настроек уведомлений (результат обновления и т. п.).
    Остальные админы получают его как обычно, если у них включена эта категория."""
    text = keep_doc(gw_prefix(text), text)
    with lock:
        admins = state['admins']
        want = {int(u) for u, a in admins.items() if a['notify'].get(kind, True)}
        must = {int(u) for u in uids if u and str(int(u)) in admins}
    sent = 0
    for uid in sorted(must | want):
        if raw_send(uid, text, [[btn('✔️ Понятно', 'ok'), btn('🏠 Меню', 'nmenu')]],
                    ttl_kind='keep' if keep else 'notif'):
            sent += 1
        else:
            outbox_add(uid, kind, text)
    mail_async(kind, text)
    return sent


def health_brief():
    """Что проверено после обновления: «бот ✓ · mihomo ✓ · туннель ✓ (Рига 42 мс) · WireGuard ✓ (5)»."""
    parts = ['бот ✓']
    try:
        snap = health_snapshot()
    except Exception:
        snap = {}
    parts.append('mihomo ' + ('✓' if snap.get('api') else '✗'))
    tun = 'туннель ' + ('✓' if snap.get('vpn') else '✗')
    try:
        _, cur = mode_and_current()
        d = delay_of(server_info(cur))
        tun += f' ({cur}' + (f' {d} мс)' if d else ')')
    except Exception:
        pass
    parts.append(tun)
    try:
        live = wg_live()['peers']
        on = sum(1 for x in live.values() if x.get('age') is not None and x['age'] < WG_STALE)
        parts.append('WireGuard ' + ('✓' if snap.get('wg', True) else '✗') + f' ({on} на связи)')
    except Exception:
        parts.append('WireGuard ' + ('✓' if snap.get('wg') else '✗'))
    ok = all(snap.get(k, True) for k in ('api', 'vpn', 'wg'))
    return ok, ' · '.join(parts)


def report_update_result():
    if not os.path.exists(UPDATE_RESULT):
        return
    try:
        res = open(UPDATE_RESULT, encoding='utf-8').read().strip()
        os.remove(UPDATE_RESULT)
    except Exception:
        return
    with lock:
        pend = state.pop('upd_pending', None) or {}
        save_state()
    status, _, rest = res.partition(' ')
    who = [OWNER, pend.get('chat')]
    took = f' за {fmt_dur(time.time() - pend["ts"])}' if pend.get('ts') else ''
    if status == 'ok':
        was = pend.get('from')
        head = (f'✅ <b>Шлюз обновлён: {h(was)} → {h(BOT_VERSION)}</b>{took}' if was and was != BOT_VERSION
                else f'✅ <b>Шлюз обновлён до версии {h(BOT_VERSION)}</b>{took}')
        ok, brief = health_brief()
        text = head + f'\nПроверено: {h(brief)}'
        if not ok:
            text += '\n⚠️ Не всё в порядке — страховка следит 15 минут и откатит версию, если станет хуже, чем до обновления.'
        ch = (state.get('upd') or {}).get('changes')
        if ch:
            text += '\n\n<b>Что нового:</b>\n' + h(ch[:1400])
        text = styled(text, mkdoc('Обновление', plain(head).lstrip('✅ '), 'ok' if ok else 'warn',
                                  'Новая версия запущена и проверена.' if ok else
                                  'Не всё в порядке — страховка 15 минут следит и откатит версию, если станет хуже.',
                                  [[x.split(' ')[0], x.split(' ', 1)[1] if ' ' in x else '', 'ok' if '✓' in x else 'bad']
                                   for x in brief.split(' · ')],
                                  (ch or '').split('\n')[0][:150]))
    else:
        text = (f'⚠️ <b>Обновление до {h(pend.get("to") or "новой версии")} не удалось</b>{took}\n'
                f'Причина: <code>{h(rest[:400])}</code>\n'
                f'Возвращена прежняя версия {h(BOT_VERSION)}, она работает.')
        ok, brief = health_brief()
        text += f'\nПроверено: {h(brief)}'
        text = styled(text, mkdoc('Обновление', f'Не удалось обновиться до {pend.get("to") or "новой версии"}', 'bad',
                                  f'Причина: {rest[:200]}. Возвращена прежняя версия {BOT_VERSION}, она работает.',
                                  [[x.split(' ')[0], x.split(' ', 1)[1] if ' ' in x else '', 'ok' if '✓' in x else 'bad']
                                   for x in brief.split(' · ')]))
    sent = notify_to(who, 'actions', text, keep=status != 'ok')
    if not sent and upd_retry[0] < 20 and not tg_reachable():
        upd_retry[0] += 1                 # Telegram недоступен — сообщим позже, а не потеряем
        with open(UPDATE_RESULT, 'w', encoding='utf-8') as f:
            f.write(res)
        with lock:
            state['upd_pending'] = pend or {'to': BOT_VERSION}
            save_state()
        return
    add_event(plain(text).split('\n')[0])


upd_retry = [0]


# --- страховка обновления: новая версия должна работать не хуже прежней, иначе откат ---
GUARD_WINDOW = 15 * 60            # сколько минут после обновления следить
GUARD_EVERY = 30
GUARD_BAD = 5                     # столько проверок подряд хуже, чем до обновления (~2,5 мин) → откат
INSTALLER = '/usr/local/lib/vpngw/install.sh'


def health_snapshot():
    """Основные признаки жизни шлюза: mihomo отвечает, VPN проходит, интернет напрямую есть, WireGuard поднят."""
    snap = {}
    try:
        snap['api'] = bool(api('/version', timeout=5))
    except Exception:
        snap['api'] = False
    snap['vpn'] = False
    if snap['api']:
        for _ in range(2):
            try:
                d = (api(f'/proxies/{q(SELECT_GROUP)}/delay?url={q(TEST_URL)}&timeout=6000', timeout=10) or {}).get('delay')
                if d:
                    snap['vpn'] = True
                    break
            except Exception:
                pass
    snap['direct'] = False
    for url in ('https://ya.ru', 'https://www.gosuslugi.ru'):
        try:
            with direct_opener.open(urllib.request.Request(url, headers={'User-Agent': CHROME_UA}), timeout=8) as r:
                snap['direct'] = r.status < 500
                break
        except urllib.error.HTTPError as e:
            snap['direct'] = e.code < 500
            break
        except Exception:
            continue
    try:
        snap['wg'] = unit_info(f'wg-quick@{WG_IF}')[0] == 'active'
    except Exception:
        snap['wg'] = True
    return snap


def f2b_line():
    """Строка о защите SSH от подбора пароля (fail2ban ставит установщик с 2.10.2). '' — SSH-сервера нет."""
    if not (shutil.which('sshd') or os.path.exists('/usr/sbin/sshd')):
        return ''
    if not shutil.which('fail2ban-client'):
        return '🛡 Защита SSH от подбора пароля (fail2ban): не установлена — появится при обновлении шлюза'
    try:
        r = run(['fail2ban-client', 'status', 'sshd'], 10)
    except Exception:
        r = None
    if not r or r.returncode != 0:
        return '⚠️ Защита SSH (fail2ban) установлена, но не работает: <code>systemctl status fail2ban</code>'
    now = re.search(r'Currently banned:\s*(\d+)', r.stdout)
    tot = re.search(r'Total banned:\s*(\d+)', r.stdout)
    return (f'🛡 Защита SSH (fail2ban): заблокировано сейчас {now.group(1) if now else "?"}, '
            f'всего {tot.group(1) if tot else "?"} адресов')


def guard_worse(base, now):
    """Чем текущее состояние хуже снимка до обновления. Пустая строка — не хуже."""
    base = base or {}
    if not now['api'] and base.get('api', True):
        return 'mihomo не отвечает'
    if base.get('wg', True) and not now['wg']:
        return 'WireGuard остановлен'
    # VPN: только если до обновления он работал и интернет напрямую сейчас есть (иначе виноват не бот)
    if base.get('vpn') and not now['vpn'] and now['direct']:
        return 'VPN перестал работать'
    return ''


def guard_rollback(g, why):
    with lock:
        state.setdefault('upd_bad', {})[g['to']] = {'ts': time.time(), 'why': why}
        state.pop('upd_guard', None)
        save_state()
    add_event(f'Версия {g["to"]}: {why} — откат на {g.get("from")}')
    log('страховка обновления: откат —', why)
    if not os.path.exists(INSTALLER):
        notify('actions', f'⚠️ <b>Версия {h(g["to"])} работает хуже прежней</b> ({h(why)}), а откатиться нечем: '
                          'нет установщика. Обновите шлюз заново: <code>sudo vpngw-setup</code>.')
        return
    run(['systemd-run', f'--unit=vpngw-rollback-{int(time.time())}', '--collect', '/bin/bash', INSTALLER,
         '--rollback', f'версия {g["to"]}: {why} — возвращена {g.get("from")}'], 30)


def upd_guard_loop():
    g = state.get('upd_guard')
    if not g:
        return
    bad = 0
    while time.time() - g['ts'] < GUARD_WINDOW:
        time.sleep(GUARD_EVERY)
        try:
            why = guard_worse(g.get('base'), health_snapshot())
        except Exception:
            log('страховка обновления:', traceback.format_exc())
            continue
        bad = bad + 1 if why else 0
        if bad >= GUARD_BAD:
            guard_rollback(g, why)
            return
    with lock:
        state.pop('upd_guard', None)
        save_state()
    add_event(f'Версия {BOT_VERSION} работает стабильно {GUARD_WINDOW // 60} мин — страховка снята')


def upd_guard_start():
    """При запуске новой версии: взять страховку из снимка, сделанного прежней версией перед обновлением."""
    g = state.get('upd_guard')
    pend = state.get('upd_pending') or {}
    if not g and pend.get('to') == BOT_VERSION and pend.get('from') and pend['from'] != BOT_VERSION:
        g = {'from': pend['from'], 'to': BOT_VERSION, 'ts': time.time(), 'base': None}   # прежняя версия снимка не делала
        with lock:
            state['upd_guard'] = g
            save_state()
    if not g:
        return
    if g.get('to') != BOT_VERSION:          # уже откатились или обновились дальше
        with lock:
            state.pop('upd_guard', None)
            save_state()
        return
    threading.Thread(target=upd_guard_loop, daemon=True).start()




def scr_upd(uid, note=''):
    u = state.get('upd') or {}
    lines = ['🆕 <b>Обновления</b>', '', f'Установлена версия: <b>{h(BOT_VERSION)}</b>']
    if u.get('latest'):
        lines.append(f'На GitHub: <b>{h(u["latest"])}</b> (проверено {time.strftime("%d.%m %H:%M", time.localtime(u["checked"]))})')
    lines.append(f'Источник: <code>{h(UPDATE_REPO)}</code>, ветка {h(UPDATE_BRANCH)}')
    bad = (state.get('upd_bad') or {}).get(u.get('latest'))
    if bad:
        lines += ['', f'↩️ Версия {h(u["latest"])} уже ставилась и была откатана автоматически: {h(bad.get("why", ""))}. '
                      'Можно попробовать ещё раз, но лучше дождаться следующей.']
    g = state.get('upd_guard')
    if g and g.get('to') == BOT_VERSION:
        lines += ['', f'🛡 Страховка обновления: ещё {max(int((GUARD_WINDOW - (time.time() - g["ts"])) // 60), 0)} мин '
                      'слежу, что всё работает не хуже, чем до обновления; если нет — верну прежнюю версию сам.']
    if update_available():
        lines += ['', '<b>Что нового:</b>', h((u.get('changes') or 'описание изменений не найдено')[:1500])]
    elif u.get('latest'):
        lines += ['', '✅ У вас последняя версия.']
    if note:
        lines += ['', note]
    kb = [[btn('🔍 Проверить сейчас', 'upd:check')]]
    if update_available():
        kb.insert(0, [btn(f'⬇️ Обновить до {u["latest"]}', 'upd:ask')])
    kb.append([btn('🧱 mihomo', 'upd:mh')])
    kb.append([btn('⬅️ Управление', 'manage'), btn('🏠 Меню', 'menu')])
    return '\n'.join(lines), kb


def handle_upd(uid, data, chat, mid):
    act = data.split(':', 1)[1]
    if act == 'check':
        edit(chat, mid, '🔍 Проверяю GitHub…')
        try:
            check_update()
            return scr_upd(uid)
        except Exception as e:
            return scr_upd(uid, f'🔴 {h(str(e))[:300]}')
    if act == 'ask':
        u = state.get('upd') or {}
        return (f'⬇️ <b>Обновить шлюз до {h(u.get("latest", "?"))}?</b>\n\nОбновятся бот и утилита vpngw. '
                'Настройки, клиенты, админы и статистика сохранятся. Бот перезапустится и примерно через '
                'минуту пришлёт результат. Если новая версия не запустится или в первые 15 минут VPN, mihomo или '
                'WireGuard будут работать хуже, чем до обновления, сама вернётся прежняя.\n\n'
                'VPN и WireGuard при этом не прерываются.',
                [[btn('✅ Обновить', 'upd:go'), btn('✖️ Отмена', 'upd')]])
    if act == 'go':
        edit(chat, mid, '⏳ Скачиваю обновление…')
        try:
            start_self_update(chat)
            add_event(f'{admin_name(uid)} запустил обновление до {state["upd"]["latest"]}')
            return ('⏳ <b>Обновление запущено.</b> Бот перезапустится и пришлёт результат примерно через минуту.',
                    [[btn('🏠 Меню', 'menu')]])
        except Exception as e:
            return scr_upd(uid, f'🔴 {h(str(e))[:400]}')
    if act == 'mhauto':
        c = mh_cfg()
        with lock:
            c['auto'] = not c['auto']
            save_state()
        act = 'mh'
    if act == 'mh':
        edit(chat, mid, '🔍 Проверяю версию mihomo…')
        cur, latest = mihomo_versions()
        c = mh_cfg()
        text = f'🧱 <b>mihomo</b>\n\nУстановлена: {h(cur or "?")}\nПоследняя: {h(latest or "не удалось узнать")}'
        kb = []
        if latest and latest in c['bad']:
            text += (f'\n\n↩️ {h(latest)} уже ставилась и была откатана: {h(c["bad"][latest].get("why", ""))}. '
                     'Сам ставить не буду; вручную — можно.')
        if cur and latest and vtuple(latest) > vtuple(cur):
            text += ('\n\nПри обновлении VPN прервётся на 10–20 секунд. Потом 3–4 минуты проверяю, что VPN работает '
                     'не хуже прежнего; если хуже — верну прежнюю версию сам.')
            kb.append([btn(f'⬆️ Обновить до {latest}', 'upd:mhgo')])
        elif latest:
            text += '\n\n✅ Последняя версия.'
        if c.get('last'):
            l_ = c['last']
            text += f'\n\nПоследнее обновление: {h(l_["from"])} → {h(l_["to"])}, {fmt_date(l_["ts"])}' + (
                ' (ночью, само)' if l_.get('auto') else '')
        text += ('\n\n🌙 Ставить само: ' + ('<b>да</b> — ночью, когда релизу 3 дня, со страховкой и откатом.'
                                           if c['auto'] else '<b>нет</b> — только сообщу о новой версии.'))
        kb.append([btn('🌙 Ставить само: ' + ('да' if c['auto'] else 'нет'), 'upd:mhauto')])
        kb.append([btn('⬅️ Обновления', 'upd')])
        return text, kb
    if act == 'mhgo':
        try:
            ok, txt = mihomo_update(say=lambda t: edit(chat, mid, f'⏳ <b>Обновление mihomo</b>\n\n{h(t)}'))
            add_event(f'{admin_name(uid)}: {txt}')
            return scr_upd(uid, ('✅ ' if ok else '↩️ ') + h(txt))
        except Exception as e:
            return scr_upd(uid, f'🔴 {h(str(e))[:400]}')
    return scr_upd(uid)


# ---------------- клиенты: учёт трафика, сроки, лимиты ----------------
def peers_tick(live):
    w = state.get('wg')
    if not w:
        return
    now = time.time()
    today = date.today().isoformat()
    mk = month_key()
    cutoff = (date.today() - timedelta(days=100)).isoformat()
    changed_wg = False
    msgs = []
    try:
        alive = awg_by_wg()
    except Exception:
        alive = {}
    with lock:
        for pub, p in w['peers'].items():
            d = [0, 0]
            for src, key in ((live.get(pub), 'last'), (alive.get(pub), 'last_awg')):
                if key == 'last_awg' and not p.get('awg'):
                    continue
                if not src:
                    continue          # статистики нет (опрос не удался, клиент выключен) — прежние показания храним
                raw = [src['tx'], src['rx']]                           # tx шлюза = скачал клиент
                last = p.get(key) or [0, 0]
                for i in (0, 1):
                    d[i] += raw[i] - last[i] if raw[i] >= last[i] else raw[i]
                p[key] = raw
            by_ = {k: x for k, x in (('wg', live.get(pub)), ('awg', alive.get(pub))) if x}
            ep_note(p, by_)
            try:
                share_note(pub, p, by_)
            except Exception:
                log('share_note:', traceback.format_exc())
            if d[0] or d[1]:
                st = p.setdefault('stats', {})
                t = st.setdefault(today, [0, 0])
                t[0] += d[0]
                t[1] += d[1]
                for k in [k for k in st if k < cutoff]:
                    del st[k]
            if p['kind'] == 'mikrotik':
                continue
            warned = p.setdefault('warned', {})
            used = sum(peer_usage(p)['month'])
            name = h(p['name'])
            if p['enabled'] and p.get('expires') and p['expires'] <= now:
                p['enabled'], p['off_reason'] = False, 'expired'
                changed_wg = True
                msgs.append(f'⌛ <b>Срок доступа истёк: {name}</b>\nКлиент отключён. Продлить: 👥 Клиенты → {name} → ⏳ Срок доступа.')
            elif p['enabled'] and p.get('expires') and p['expires'] - now <= 3 * 86400 and warned.get('exp') != p['expires']:
                warned['exp'] = p['expires']
                msgs.append(f'⏳ <b>{name}</b>: доступ закончится {fmt_date(p["expires"])} (через {days_word(days_left(p["expires"]))})')
            if p['enabled'] and p.get('limit') and used >= p['limit']:
                p['enabled'], p['off_reason'] = False, 'limit'
                changed_wg = True
                msgs.append(f'🚫 <b>Лимит трафика исчерпан: {name}</b>\n{fmt_bytes(used)} из {fmt_bytes(p["limit"])}. '
                            'Клиент отключён до 1-го числа следующего месяца.')
            elif p['enabled'] and p.get('limit') and used >= 0.8 * p['limit'] and warned.get('lim') != mk:
                warned['lim'] = mk
                msgs.append(f'📊 <b>{name}</b>: израсходовано {fmt_bytes(used)} из {fmt_bytes(p["limit"])} (80%)')
            if not p['enabled'] and p.get('off_reason') == 'limit' and (not p.get('limit') or used < p['limit']):
                if not (p.get('expires') and p['expires'] <= now):
                    p['enabled'], p['off_reason'] = True, None
                    changed_wg = True
                    msgs.append(f'🟢 <b>{name}</b>: новый месяц, лимит обнулён — клиент снова включён.')
        save_state()
    if changed_wg or (apply_rt['pending'] and time.time() - apply_rt['try'] > 300):
        peers_apply()
    for m in msgs:
        add_event(plain(m).split('\n')[0])
        notify('billing', m)


# pending=True при запуске: первая же проверка клиентов сверяет WireGuard, AmneziaWG и VLESS с базой — так
# подхватываются и правки из консоли vpngw (она меняет базу, пока бот остановлен)
apply_rt = {'pending': True, 'since': 0, 'told': 0, 'try': 0}


def peers_apply(vl=True):
    """Клиенты изменились (включили, выключили, удалили): обновить все протоколы. Сбой одного не мешает другим."""
    errs = []
    apply_rt['try'] = time.time()
    # AmneziaWG без установленной программы (после переезда) чинит awg_heal — здесь не дёргаем
    for name, fn, need in (('WireGuard', wg_write, True), ('AmneziaWG', awg_write, awg_on() and shutil.which('awg')),
                           ('VLESS', vless_reload, vl and vless_on())):
        if not need:
            continue
        try:
            fn()
        except Exception as e:
            log(f'{name}:', e)
            errs.append(f'{name}: {e}')
    # не применилось — клиент мог остаться с доступом (или без него): повторяем раз в 5 минут из peers_tick
    if errs:
        if not apply_rt['pending']:
            apply_rt.update(pending=True, since=time.time())
        # одна осечка — не повод беспокоить: через 5 минут повтор, и только если снова не вышло — пишем
        if time.time() - apply_rt['since'] >= 240 and time.time() - apply_rt['told'] > 6 * 3600:
            apply_rt['told'] = time.time()
            notify('actions', '⚠️ <b>Изменения клиентов не применились</b>\n' + h('\n'.join(errs))[:600]
                   + '\n\nВключение/выключение/удаление клиентов может не действовать. Повторяю раз в 5 минут.')
    elif apply_rt['pending']:
        if apply_rt['told']:
            notify('actions', f'✅ Изменения клиентов применились (не получалось {fmt_dur(time.time() - apply_rt["since"])}).')
        apply_rt.update(pending=False, told=0)
    return errs


def sub_tick():
    allw = state.setdefault('subwarn', {})
    if 'sent' in allw:                       # старый формат: одна подписка
        allw = state['subwarn'] = {subs()[0]['id']: allw}
    many = len(subs()) > 1
    msgs = []
    for sb in subs():
        try:
            si = provider(sb['id']).get('subscriptionInfo') or {}
        except Exception:
            continue
        nm = f' «{h(sb["name"])}»' if many else ''
        exp = si.get('Expire') or 0
        sw = allw.setdefault(sb['id'], {'expire': exp, 'sent': []})
        if exp and sw.get('expire') and exp > sw['expire'] + 3600:
            msgs.append(f'✅ <b>Подписка VPN{nm} продлена</b> до {fmt_date(exp)}')
            sw['sent'] = []
        sw['expire'] = exp
        if exp:
            left = days_left(exp)
            if exp <= time.time() and 'expired' not in sw['sent']:
                sw['sent'].append('expired')
                msgs.append(f'❌ <b>Подписка VPN{nm} закончилась!</b>\nЕё серверы перестанут работать. Продлите подписку у провайдера.')
            else:
                for thr in SUB_REMIND:
                    if left <= thr and str(thr) not in sw['sent']:
                        sw['sent'] += [str(x) for x in SUB_REMIND if x >= thr]
                        msgs.append(f'📅 <b>Подписка VPN{nm} заканчивается</b> {fmt_date(exp)} — осталось {days_word(left)}')
                        break
        total = si.get('Total') or 0
        used = (si.get('Upload') or 0) + (si.get('Download') or 0)
        if total and used >= 0.9 * total and f'traffic-{exp}' not in sw['sent']:
            sw['sent'].append(f'traffic-{exp}')
            msgs.append(f'📊 <b>Трафик подписки{nm} почти исчерпан</b>: {fmt_bytes(used)} из {fmt_bytes(total)}')
    save_state()
    for m in msgs:
        add_event(plain(m).split('\n')[0])
        notify('billing', m)


def update_tick():
    u = state.get('upd') or {}
    if time.time() - u.get('checked', 0) < 86400:
        return
    try:
        u = check_update()
    except Exception as e:
        log('проверка обновлений:', e)
        with lock:
            state.setdefault('upd', {})['checked'] = time.time()
            save_state()
        return
    if LINK_MODE:
        return
    if u['latest'] in (state.get('upd_bad') or {}):
        return                            # эта версия у нас уже откатывалась — ждём следующую
    if (update_available() or gw_outdated(u['latest'])) and u.get('notified') != u['latest']:
        with lock:
            state['upd']['notified'] = u['latest']
            save_state()
        old = gw_outdated(u['latest'])
        text = (f'🆕 <b>Доступна новая версия шлюза: {h(u["latest"])}</b> (у вас {h(BOT_VERSION)})'
                if update_available() else f'🆕 <b>Ведомые шлюзы можно обновить до {h(u["latest"])}</b>')
        if old:
            text += '\nВедомые шлюзы на старой версии: ' + h(', '.join(gw_name(x) for x in old))
        if u.get('changes'):
            text += '\n\n' + h(u['changes'][:1200])
        with lock:
            owner_on = state['admins'].get(str(OWNER), {}).get('notify', {}).get('actions', True)
        if owner_on:
            kb = [[btn('⬇️ Обновить все шлюзы', 'gw:updall')]] if gw_nodes() else \
                [[btn('⬇️ Обновить', 'upd:ask'), btn('Подробнее', 'upd')]]
            send(OWNER, text, kb)


# ---------------- фоновый наблюдатель ----------------
def watcher():
    prev = None
    dead_cnt = 0
    dead_alert = False
    api_bad = 0
    api_alert = False
    tun_cnt = {}
    tun_alert = {}
    last_tr = 0
    last_sub = 0
    last_srv = 0
    started = time.time()
    while True:
        beat('watcher')
        if state.get('outbox'):
            outbox_flush()
        try:
            mode, cur = mode_and_current()
            if api_alert:
                add_event('mihomo снова отвечает')
                inc_ev('mihomo снова отвечает')
                api_alert = False
            api_bad = 0
            if mode == 'manual' and time.time() - last_manual[0] > 20 and not probe(cur):
                fallback_to_auto(cur)
                mode, cur = mode_and_current()
                prev = cur
                dead_cnt = 0
            if prev is not None and cur != prev:
                why = switch_reason(prev, cur)
                time.sleep(3)
                info = server_info(cur)
                add_event(f'Переключение: {prev} → {cur} ({why})')
                if inc():
                    inc_ev(f'переключился на {cur}: {why}')
                elif time.time() - last_manual[0] > WATCH_EVERY * 2:
                    notify('switch', f'🔁 <b>Переключился на {h(cur)}</b>, потому что {h(why)}.\n\n'
                                     f'Было: {h(prev)} · режим: {MODE_RU[mode]}\n'
                                     f'Пинг: {fmt_delay(info)} · внешний IP: <code>{h(exit_ip())}</code>', auto=True)
                    flap_hit()
            prev = cur
            alive = server_info(cur).get('alive', True)
            dead_cnt = 0 if alive else dead_cnt + 1
            if dead_cnt >= 2 and not dead_alert:
                inc_open('vpn', cur, mode)        # проверка всех слоёв, причина и карточка сбоя
                dead_alert = True
            elif alive and (dead_alert or (inc() and not inc().get('closing'))):
                threading.Thread(target=inc_close, daemon=True).start()   # итог: что было, почему, как ожило
                dead_alert = False
            good_cfg_tick(alive)
            inc_tick()
            if time.time() - last_tr >= TRAFFIC_EVERY:
                sample_traffic()
                last_tr = time.time()
            srvq_tick()
            prio_tick()
        except Exception as e:
            api_bad += 1
            log('ошибка наблюдателя:', e)
            good_cfg_tick(False)
            if api_bad >= 3 and not api_alert:
                inc_open('mihomo')                # причина (ошибка в настройках, нехватка памяти…) и починка
                api_alert = True
            inc_tick()
        try:
            mh_loop_tick()
        except Exception:
            log('mh_loop_tick:', traceback.format_exc())
        try:
            live = wg_live()['peers']
        except Exception:
            live = {}
        try:
            peers_tick(live)
        except Exception:
            log('peers_tick:', traceback.format_exc())
        try:
            route_tick()
        except Exception:
            log('route_tick:', traceback.format_exc())
        try:
            del_tick()
            backup_tick()
        except Exception:
            log('del/backup tick:', traceback.format_exc())
        if time.time() - last_srv >= 60:
            last_srv = time.time()
            try:
                srv_tick()
            except Exception:
                log('srv_tick:', traceback.format_exc())
        if time.time() - last_sub >= 3600:
            last_sub = time.time()
            try:
                sub_tick()
            except Exception:
                log('sub_tick:', traceback.format_exc())
        if os.path.exists(UPDATE_RESULT):
            report_update_result()
        if state.get('upd_pending') and time.time() - started > 300 and not os.path.exists(UPDATE_RESULT):
            with lock:
                pend = state.pop('upd_pending', None) or {}
                save_state()
            if pend.get('to') and pend.get('to') != BOT_VERSION:
                notify_to([OWNER, pend.get('chat')], 'actions',
                          f'⚠️ <b>Обновление до {h(pend["to"])} не прислало результата</b>\n'
                          f'Сейчас работает версия {h(BOT_VERSION)}. Журнал установки: '
                          '<code>sudo tail -n 40 /var/log/vpngw-install.log</code>', keep=True)
        if time.time() - started > 120:
            try:
                update_tick()
            except Exception:
                log('update_tick:', traceback.format_exc())
        try:
            watched = [(pub, p) for pub, p in wg_state()['peers'].items() if p.get('monitor') and p['enabled']]
        except Exception:
            watched = []
        try:
            storm_tick()
        except Exception:
            log('storm_tick:', traceback.format_exc())
        for pub, p in watched:
            lv = live.get(pub)
            if p['kind'] == 'mikrotik':
                try:
                    tun_ping_tick(pub, p, lv)
                except Exception:
                    log('tun_ping_tick:', traceback.format_exc())
            down = not lv or lv['age'] is None or lv['age'] > WG_STALE
            tun_cnt[pub] = tun_cnt.get(pub, 0) + 1 if down else 0
            if tun_cnt[pub] >= 2 and not tun_alert.get(pub):
                extra = ('\nЕсли на MikroTik настроен резервный канал, он должен переключиться на него.'
                         if p['kind'] == 'mikrotik' else '')
                notify('tunnel', f'🔌 <b>Нет связи: {h(p["name"])}</b>\n\nТуннель WireGuard молчит.{extra}')
                add_event(f'Пропала связь: {p["name"]}')
                tun_alert[pub] = True
            elif not down and tun_alert.get(pub):
                notify('tunnel', f'🟢 <b>Связь восстановлена: {h(p["name"])}</b>')
                add_event(f'Связь восстановлена: {p["name"]}')
                tun_alert[pub] = False
        time.sleep(WATCH_EVERY)


# Нажатия и сообщения одного человека обрабатываются по порядку: быстрые ответы и ввод не обгоняют друг друга
# и не попадают не в тот шаг диалога. Если предыдущее действие долгое (развёртывание, «Починить»), следующее
# ждёт не дольше UPD_WAIT и выполняется параллельно — иначе меню «зависало» бы на минуты.
UPD_WAIT = 5
upd_cv = threading.Condition()
upd_next, upd_turn = {}, {}


def upd_user(u):
    x = u.get('callback_query') or u.get('message') or {}
    return (x.get('from') or {}).get('id')


def upd_ticket(u):
    k = upd_user(u)
    if k is None:
        return None
    with upd_cv:
        n = upd_next.get(k, 0)
        upd_next[k] = n + 1
        upd_turn.setdefault(k, n)
        return k, n


def dispatch(u, ticket=None):
    if ticket:
        k, n = ticket
        with upd_cv:
            upd_cv.wait_for(lambda: upd_turn.get(k, 0) >= n, timeout=UPD_WAIT)
    try:
        dispatch1(u)
    finally:
        if ticket:
            with upd_cv:
                upd_turn[k] = max(upd_turn.get(k, 0), n + 1)     # по записи на админа — словари не растут
                upd_cv.notify_all()


def dispatch1(u):
    try:
        if not LINK_MODE and gw_nodes() and gw_route(u):
            return
        if 'callback_query' in u:
            handle_callback(u['callback_query'])
        elif 'message' in u:
            handle_message(u['message'])
    except Exception:
        log(traceback.format_exc())


# ---------------- несколько шлюзов в одном боте ----------------
# Главный шлюз держит бота Telegram и сам подключается по SSH к ведомым шлюзам. На ведомом его ключ разрешён
# только для одной команды (restrict + forced command): переходник, который соединяет SSH-сессию с ботом ведомого.
# По этой сессии главный передаёт ведомому нажатия и сообщения тех, кто выбрал этот шлюз, а ведомый просит главного
# отправить ответы в Telegram. Своего бота ведомый не опрашивает.
LINK_DIR = '/var/lib/vpnbot/link'          # главный: свой ключ и ключи серверов ведомых (входит в бэкап)
LINK_SOCK = '/run/vpngw/link.sock'         # ведомый: сюда подключается переходник
LINK_USER = 'vpngw-link'
LINK_HOME = '/var/lib/vpngw-link'
LINK_PIPE = '/usr/local/lib/vpngw/link-pipe.py'
LINK_PIPE_SRC = r'''#!/usr/bin/python3
# Запускается sshd ведомого шлюза по ключу главного: соединяет SSH-сессию с ботом этого шлюза.
import os, select, socket, sys
s = socket.socket(socket.AF_UNIX)
try:
    s.connect('/run/vpngw/link.sock')
except OSError:
    sys.stderr.write('vpngw-link: бот шлюза не запущен\n')
    sys.exit(1)
while True:
    r, _, _ = select.select([0, s], [], [])
    if 0 in r:
        d = os.read(0, 65536)
        if not d:
            break
        s.sendall(d)
    if s in r:
        d = s.recv(65536)
        if not d:
            break
        os.write(1, d)
'''
LINK_CALLS = {'sendMessage', 'editMessageText', 'editMessageReplyMarkup', 'deleteMessage', 'deleteMessages',
              'answerCallbackQuery', 'sendChatAction', 'getChat', 'sendWidget', 'editMessageWidgetData'}
CODE_PREFIX = 'VPNGW2-'
LINK_MODE = False             # этот бот — ведомый шлюз
links = {}                    # на главном: nid → живое соединение
links_lock = threading.Lock()
connectors = {}               # на главном: nid → поток, который держит соединение
link_cli = {'conn': None, 'up': False, 'n': 0, 'pending': {}, 'wlock': threading.Lock(),
            'nlock': threading.Lock(), 'since': 0}


# --- общее ---
def gw_nodes():
    return state.setdefault('nodes', {})


def gw_allowed(uid):
    """Какие шлюзы видит человек: 'm' — главный (этот), остальное — id ведомых."""
    ids = ['m'] + list(gw_nodes())
    if is_owner(uid):
        return ids
    a = state['admins'].get(str(uid)) or {}
    have = a.get('gw', ['m'])
    return [x for x in ids if x in have]


def gw_name(nid):
    return GW_NAME if nid == 'm' else (gw_nodes().get(nid) or {}).get('name', nid)


def gw_sel(uid):
    sel = ui.setdefault('gw', {}).get(str(uid), 'm')
    allowed = gw_allowed(uid)
    if sel not in allowed:
        sel = allowed[0] if allowed else 'm'
    return sel


def gw_set_sel(uid, nid):
    with ui_lock:
        ui.setdefault('gw', {})[str(uid)] = nid
    ui_save()


def gw_online(nid):
    with links_lock:
        return nid in links


def gw_row(uid):
    """Строка «шлюз» в главном меню: у ведомого всегда, у главного — если человеку доступно больше одного шлюза."""
    if LINK_MODE or len(gw_allowed(uid)) > 1:
        return [btn(f'🏢 Шлюз: {GW_NAME} ⇄'[:40], 'gws')]
    return None


def gw_prefix(text):
    """Уведомления помечаются шлюзом, когда шлюзов несколько."""
    if LINK_MODE or gw_nodes():
        return f'🏢 <i>{h(GW_NAME)}</i>\n' + text
    return text


def ssh_port():
    try:
        r = run(['sshd', '-T'], 10)
        m = re.search(r'^port (\d+)', r.stdout, re.M)
        return int(m.group(1)) if m else 22
    except Exception:
        return 22


def touch_alive():
    try:
        os.makedirs(os.path.dirname(ALIVE_FILE), exist_ok=True)
        with open(ALIVE_FILE, 'w') as f:
            f.write(str(time.time()))
    except Exception:
        pass


# --- главный: соединения с ведомыми ---
class Link:
    def __init__(self, nid, proc):
        self.nid, self.proc, self.wlock = nid, proc, threading.Lock()
        self.info, self.since, self.synced = {}, time.time(), None

    def send(self, obj):
        data = (json.dumps(obj, ensure_ascii=False) + '\n').encode()
        with self.wlock:
            self.proc.stdin.write(data)
            self.proc.stdin.flush()

    def close(self):
        try:
            self.proc.kill()
        except Exception:
            pass


def main_key():
    """Ключ главного шлюза: один на все ведомые. Возвращает открытую часть."""
    os.makedirs(LINK_DIR, mode=0o700, exist_ok=True)
    os.chmod(LINK_DIR, 0o700)
    key = f'{LINK_DIR}/id_ed25519'
    if not os.path.exists(key):
        r = run(['ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-C', f'vpngw-main@{platform.node()}',
                 '-f', key], 30)
        if r.returncode != 0:
            raise RuntimeError('ssh-keygen: ' + (r.stderr or r.stdout)[-200:])
    return ' '.join(open(key + '.pub').read().split()[:2])


def gw_argv(nid, n):
    return ['ssh', '-T', '-i', f'{LINK_DIR}/id_ed25519', '-p', str(n['port']), '-o', 'BatchMode=yes',
            '-o', 'IdentitiesOnly=yes', '-o', 'StrictHostKeyChecking=accept-new',
            '-o', f'UserKnownHostsFile={LINK_DIR}/known_{nid}', '-o', 'ConnectTimeout=15',
            '-o', 'ServerAliveInterval=15', '-o', 'ServerAliveCountMax=3', '-o', 'LogLevel=ERROR',
            f'{LINK_USER}@{n["host"]}']


def gw_err_text(err):
    if not err:
        return ''
    if 'REMOTE HOST IDENTIFICATION HAS CHANGED' in err or 'Host key verification failed' in err:
        return ('ключ SSH сервера изменился (сервер переустановлен или по этому адресу теперь другой сервер). '
                'Если вы его переустанавливали — нажмите «🔁 Принять новый ключ сервера».')
    if 'Permission denied' in err:
        return ('сервер не принял ключ главного: код подключения ещё не вставлен в бота этого шлюза '
                'или шлюз отключён от главного.')
    if re.search(r'timed out|No route|Network is unreachable', err):
        return 'сервер не отвечает по SSH: выключен, нет интернета или порт закрыт (проброс порта на роутере?).'
    if 'refused' in err:
        return 'на этом адресе и порту не запущен SSH.'
    if 'Could not resolve' in err:
        return 'не удалось найти адрес (ошибка в домене?).'
    if 'бот шлюза не запущен' in err:
        return 'бот на том шлюзе не запущен (systemctl status vpnbot).'
    return err[-200:]


def gw_connector(nid):
    """Держит соединение с одним ведомым шлюзом, пока он есть в списке."""
    delay = 5
    while LINK_MODE is False and nid in gw_nodes():
        n = dict(gw_nodes()[nid])
        err, ok = '', False
        try:
            p = subprocess.Popen(gw_argv(nid, n), stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                 stderr=subprocess.PIPE)
            lk = Link(nid, p)
            errs = []
            et = threading.Thread(target=lambda: errs.append(p.stderr.read().decode(errors='ignore')),
                                  daemon=True)
            et.start()
            try:
                lk.send({'t': 'welcome', 'nid': nid, 'name': n['name'], 'main': GW_NAME})
            except Exception:
                pass
            first = p.stdout.readline()
            msg = json.loads(first) if first.strip() else None
            if msg and msg.get('t') == 'hello' and msg.get('nid') == nid:
                ok = True
                gw_session(lk, msg)
            elif msg and msg.get('t') == 'hello':
                err = 'на этом адресе другой шлюз (код подключения от другого шлюза)'
            p.kill()
            p.wait(10)
            et.join(5)
            if not err:
                err = (errs[0] if errs else '').strip() or ('' if ok else 'соединение закрылось')
        except Exception as e:
            err = str(e)
        if nid not in gw_nodes():
            break
        with lock:
            gw_nodes()[nid]['err'] = '' if ok else err
            save_state()
        if not ok:
            delay = min(delay * 2, 60)
        else:
            delay = 5
        time.sleep(delay)
    with links_lock:
        connectors.pop(nid, None)


def gw_session(lk, hello):
    nid = lk.nid
    n = gw_nodes()[nid]
    with links_lock:
        old = links.get(nid)
        links[nid] = lk
    if old:
        old.close()
    lk.info = hello.get('info') or {}
    first = not n.get('paired')
    with lock:
        if lk.info.get('ver'):
            n['ver'] = lk.info['ver']
        n['paired'] = True
        n['seen'] = time.time()
        n['err'] = ''
        save_state()
    try:
        gw_sync(lk)
        if first:
            add_event(f'Подключён шлюз {n["name"]}')
            notify('actions', f'🏢 Шлюз <b>{h(n["name"])}</b> подключён к этому боту.')
        elif n.get('alerted'):
            with lock:
                n['alerted'] = False
                save_state()
            notify('server', f'🟢 Шлюз <b>{h(n["name"])}</b> снова на связи.')
        for line in lk.proc.stdout:
            try:
                msg = json.loads(line)
            except Exception:
                continue
            t = msg.get('t')
            if t == 'info':
                lk.info = msg
                with lock:
                    n['seen'] = time.time()
                    n['ver'] = msg.get('ver')
            elif t in ('call', 'file', 'dl'):
                threading.Thread(target=link_exec, args=(lk, msg), daemon=True).start()
            elif t == 'bkdata':
                slot = node_bk_wait.get(msg.get('id'))
                if slot:
                    slot[1] = msg
                    slot[0].set()
    except Exception as e:
        log('связь шлюзов:', e)
    finally:
        with links_lock:
            if links.get(nid) is lk:
                links.pop(nid)
        with lock:
            if nid in gw_nodes():
                gw_nodes()[nid]['seen'] = time.time()
                save_state()


def gw_chats(nid):
    return {int(a) for a in state['admins'] if nid in gw_allowed(int(a))}


def link_exec(lk, msg):
    """Вызов Telegram от ведомого шлюза — только разрешённые методы и только в чаты его админов."""
    res = None
    try:
        chats = gw_chats(lk.nid)
        t = msg['t']
        if t == 'call':
            m, p = msg.get('m'), msg.get('p') or {}
            if m == 'answerCallbackQuery' or (m in LINK_CALLS and 'chat_id' in p and int(p['chat_id']) in chats):
                res = tg(m, **p)
        elif t == 'file':
            if msg.get('m') in ('sendDocument', 'sendPhoto') and int(msg['chat']) in chats:
                res = tg_file(msg['m'], msg['chat'], msg['field'], msg['filename'],
                              base64.b64decode(msg['b64']), msg.get('caption'), msg.get('kb'), ttl_kind=None)
        elif t == 'dl':
            data = tg_download(msg['file_id'], min(int(msg.get('limit') or 65536), 20 << 20))
            res = base64.b64encode(data).decode() if data is not None else None
    except Exception as e:
        log('связь шлюзов: вызов', msg.get('m') or msg.get('t'), e)
    try:
        lk.send({'t': 'r', 'id': msg.get('id'), 'r': res})
    except Exception:
        pass


def gw_sync(lk):
    nid = lk.nid
    payload = {'t': 'sync', 'owner': OWNER, 'name': gw_name(nid), 'main': GW_NAME,
               'admins': {a: x['name'] for a, x in state['admins'].items() if nid in gw_allowed(int(a))},
               'styles': {a: x.get('style', 'plain') for a, x in state['admins'].items() if nid in gw_allowed(int(a))}}
    if payload != lk.synced:
        lk.send(payload)
        lk.synced = payload


def gw_sync_all():
    with links_lock:
        cur = list(links.values())
    for lk in cur:
        try:
            gw_sync(lk)
        except Exception:
            pass


def gw_ensure_connectors():
    with links_lock:
        for nid in gw_nodes():
            if nid not in connectors:
                t = threading.Thread(target=gw_connector, args=(nid,), daemon=True)
                connectors[nid] = t
                t.start()


def gw_tick():
    """Главный: держит соединения, синхронизирует админов, тревожит, если ведомый пропал."""
    while True:
        try:
            gw_ensure_connectors()
            gw_sync_all()
            for nid, n in list(gw_nodes().items()):
                if not n.get('paired') or gw_online(nid) or n.get('alerted'):
                    continue
                if time.time() - (n.get('seen') or 0) > 180:
                    with lock:
                        n['alerted'] = True
                        save_state()
                    why = gw_err_text(n.get('err'))
                    notify('server', f'🔴 Шлюз <b>{h(n["name"])}</b> не на связи больше 3 минут.\n'
                                     'VPN на нём может работать, но управлять им сейчас нельзя.'
                                     + (f'\nПричина: {h(why)}' if why else ''))
        except Exception as e:
            log('связь шлюзов:', e)
        time.sleep(10)


def gw_route(u):
    """Главный: передать нажатие или сообщение выбранному ведомому шлюзу. True — передано."""
    cq = u.get('callback_query')
    m = u.get('message')
    src = (cq or m or {}).get('from') or {}
    uid = src.get('id')
    if not uid or not is_admin(uid):
        return False
    if cq:
        data = cq.get('data', '')
        if data in ('gws', 'ok', 'admins') or data.startswith(('gw:', 'acc:', 'rej:', 'adm:')):
            return False
        msg = cq.get('message') or {}
        with ui_lock:                     # кнопка в сообщении, которое прислал сам главный (его уведомление и т.п.)
            mine = str(msg.get('message_id')) in ui['msgs'].get(str(msg.get('chat', {}).get('id')), {})
        if mine:
            return False
    else:
        if (m.get('chat') or {}).get('type') != 'private' or uid in awaiting:
            return False
    sel = gw_sel(uid)
    if sel == 'm':
        return False
    if cq:
        awaiting.pop(uid, None)           # ввод, начатый на главном, больше не ждём
    with links_lock:
        lk = links.get(sel)
    if not lk:
        n = gw_nodes().get(sel) or {}
        why = gw_err_text(n.get('err'))
        text = (f'🔴 <b>Шлюз «{h(n.get("name", sel))}» не на связи</b>\n\n'
                + (f'Последняя связь: {fmt_ago(n["seen"])}.\n' if n.get('seen') else 'Он ещё ни разу не подключался.\n')
                + (f'Причина: {h(why)}\n' if why else '')
                + '\nВыберите другой шлюз или подождите — главный подключится к нему сам, как только сможет.')
        kb = [[btn('🏢 Шлюзы', 'gws')]]
        if cq:
            tg('answerCallbackQuery', callback_query_id=cq['id'])
            msg = cq.get('message') or {}
            CTX.chat = msg.get('chat', {}).get('id')
            edit(CTX.chat, msg.get('message_id'), text, kb)
        else:
            CTX.chat = m['chat']['id']
            if m.get('message_id'):
                tg('deleteMessage', chat_id=m['chat']['id'], message_id=m['message_id'])
            send(m['chat']['id'], text, kb)
        return True
    try:
        lk.send({'t': 'upd', 'u': u})
    except Exception as e:
        log('связь шлюзов: не передано', e)
        return False
    return True


# --- обновление ведомых шлюзов с главного ---
gwu_rt = {'busy': False}
GWU_WAIT = 360                    # сколько ждать, пока ведомый обновится и снова выйдет на связь


def gw_latest():
    return (state.get('upd') or {}).get('latest')


def gw_outdated(latest=None):
    latest = latest or gw_latest()
    if not latest:
        return []
    return [nid for nid, n in gw_nodes().items() if n.get('ver') and vtuple(n['ver']) < vtuple(latest)]


def gw_push_update(nid, frm):
    """Нажать на ведомом «🔍 Проверить» и «⬇️ Обновить» от имени владельца. Так обновляются и шлюзы 2.0,
    которые не знают особых команд. Экраны ведомого никуда не выводятся (сообщения 0 нет) — ход
    показывает главный, а итог ведомый присылает сам после перезапуска."""
    with links_lock:
        lk = links.get(nid)
    if not lk:
        raise RuntimeError('не на связи')

    def press(data):
        lk.send({'t': 'upd', 'u': {'update_id': 0, 'callback_query': {
            'id': '0', 'from': frm, 'data': data, 'message': {'message_id': 0, 'chat': {'id': frm['id'], 'type': 'private'}}}}})
    press('upd:check')
    time.sleep(20)                         # ведомый успевает узнать версию и контрольную сумму на GitHub
    press('upd:go')


def gw_update_run(uid, chat, mid, only=None):
    """Ведомые по одному (ждём, пока каждый вернётся с новой версией), главный — последним."""
    frm = {'id': OWNER, 'first_name': (state['admins'].get(str(OWNER)) or {}).get('name') or 'owner'}
    try:
        latest = check_update().get('latest')
    except Exception:
        latest = gw_latest()
    if not latest:
        edit(chat, mid, '🔴 Не удалось узнать последнюю версию на GitHub.', [[btn('🏢 Шлюзы', 'gw:adm')]])
        return
    todo = [only] if only else gw_outdated(latest)
    res, stop = [], False
    head = f'⬆️ <b>Обновление шлюзов до {h(latest)}</b>\n\n'
    for i, nid in enumerate(todo, 1):
        n = gw_nodes().get(nid) or {}
        name = h(n.get('name') or nid)
        old = n.get('ver') or '?'
        if not gw_online(nid):
            res.append(f'🔴 {name}: не на связи — пропущен')
            continue
        edit(chat, mid, head + '\n'.join(res + [f'⏳ {name} ({i} из {len(todo)}): {h(old)} → {h(latest)}…']))
        try:
            gw_push_update(nid, frm)
        except Exception as e:
            res.append(f'🔴 {name}: {h(str(e))}')
            stop = True
            break
        t0, ver = time.time(), old
        while time.time() - t0 < GWU_WAIT:
            time.sleep(5)
            ver = (gw_nodes().get(nid) or {}).get('ver') or ver
            if vtuple(ver) >= vtuple(latest) and gw_online(nid):
                break
        if vtuple(ver) >= vtuple(latest):
            res.append(f'✅ {name}: {h(old)} → {h(ver)}')
            add_event(f'Шлюз {n.get("name")} обновлён: {old} → {ver}')
        else:
            res.append(f'⚠️ {name}: за {GWU_WAIT // 60} минут не обновился (сейчас {h(ver)}). '
                       'Остальные шлюзы не трогаю — посмотрите сообщение от этого шлюза.')
            stop = True
            break
    if not res:
        res.append('Все ведомые шлюзы уже на последней версии.')
    if not only and not stop and update_available():
        edit(chat, mid, head + '\n'.join(res + ['', '⏳ Теперь главный: бот перезапустится и пришлёт результат.']))
        try:
            start_self_update(chat)
            add_event(f'{admin_name(uid)}: обновление всех шлюзов до {latest}')
            return
        except Exception as e:
            res.append(f'🔴 Главный: {h(str(e))[:300]}')
    edit(chat, mid, head + '\n'.join(res), [[btn('🏢 Шлюзы', 'gw:adm'), btn('🏠 Меню', 'menu')]])


def gw_update_start(uid, chat, mid, only=None):
    if gwu_rt['busy']:
        return scr_gw_adm(uid, '⏳ Обновление шлюзов уже идёт.')
    gwu_rt['busy'] = True

    def job():
        try:
            gw_update_run(uid, chat, mid, only)
        except Exception:
            log('обновление шлюзов:', traceback.format_exc())
            edit(chat, mid, '🔴 Обновление шлюзов прервалось с ошибкой, подробности в журнале бота.',
                 [[btn('🏢 Шлюзы', 'gw:adm')]])
        finally:
            gwu_rt['busy'] = False
    threading.Thread(target=job, daemon=True).start()
    edit(chat, mid, '⏳ Начинаю обновление шлюзов…')
    return None


# --- экраны главного ---
def scr_gws(uid, note=''):
    if LINK_MODE:                         # сюда ведомый не попадает: «gws» обрабатывает главный
        return scr_menu(uid)
    sel = gw_sel(uid)
    lines = ['🏢 <b>Шлюзы</b>', '', 'Какой шлюз открыть:', '']
    kb = []
    for nid in gw_allowed(uid):
        on = nid == 'm' or gw_online(nid)
        mark = '✅ ' if nid == sel else ''
        lines.append(f'{"🟢" if on else "🔴"} {mark}<b>{h(gw_name(nid))}</b>' + (' — главный' if nid == 'm' else ''))
        kb.append([btn(f'{mark}{"🟢" if on else "🔴"} {gw_name(nid)}'[:40], f'gw:s:{nid}')])
    if note:
        lines += ['', note]
    if is_owner(uid):
        kb.append([btn('⚙️ Управление шлюзами', 'gw:adm')])
    kb.append([btn('🏠 Меню', 'menu')])
    return '\n'.join(lines), kb


def scr_gw_adm(uid, note=''):
    lines = ['🏢 <b>Управление шлюзами</b>', '',
             'Этот шлюз — главный: у него бот Telegram. К ведомым шлюзам он сам подключается по SSH, '
             'их собственные боты молчат.', '',
             f'👑 <b>{h(GW_NAME)}</b> — главный, {h(platform.node())}']
    kb = []
    latest = gw_latest()
    old = gw_outdated(latest)
    lines[-1] += f' · {h(BOT_VERSION)}' + (' ⬆️' if update_available() else '')
    for nid, n in gw_nodes().items():
        on = gw_online(nid)
        st = ('🟢 на связи' if on else ('🔴 не на связи' if n.get('paired') else '⏳ ждёт кода'))
        ver = f' · {h(n["ver"])}' + (' ⬆️' if nid in old else '') if n.get('ver') else ''
        lines.append(f'{"🟢" if on else "🔴"} <b>{h(n["name"])}</b> — {st}{ver} · <code>{h(n["host"])}:{n["port"]}</code>')
        kb.append([btn(f'{"🟢" if on else "🔴"} {n["name"]}'[:40], f'gw:n:{nid}')])
    lines += ['', 'Доступ админов к шлюзам: 👥 Админы → 🏢 у каждого админа.']
    if old or update_available():
        lines += ['', f'⬆️ Есть версия {h(latest)}: обновится ведомых — {len(old)}' +
                  (', затем главный.' if update_available() else '.')]
        kb.append([btn(f'⬆️ Обновить все шлюзы до {latest}', 'gw:updall')])
    if note:
        lines += ['', note]
    kb.append([btn('➕ Подключить шлюз', 'gw:new')])
    kb.append([btn('⬅️ Шлюзы', 'gws'), btn('🏠 Меню', 'menu')])
    return '\n'.join(lines), kb


def scr_gw_node(uid, nid, note=''):
    n = gw_nodes().get(nid)
    if not n:
        return scr_gw_adm(uid, '⚠️ Шлюз не найден')
    with links_lock:
        lk = links.get(nid)
    info = lk.info if lk else {}
    lines = [f'🏢 <b>{h(n["name"])}</b>', '', f'Адрес: <code>{h(n["host"])}:{n["port"]}</code> (SSH)']
    if lk:
        lines.append(f'🟢 На связи {fmt_dur(time.time() - lk.since)}')
        if info:
            lines.append(f'Сервер: {h(str(info.get("host", "?")))}, версия {h(str(info.get("ver", "?")))}')
            lines.append(f'Клиентов WireGuard: {info.get("peers", "?")} · mihomo: '
                         + ('🟢' if info.get('mihomo') else '🔴'))
    else:
        lines.append(f'🔴 Не на связи, последняя связь {fmt_ago(n.get("seen"))}' if n.get('paired') else
                     '⏳ Ждёт кода: вставьте код подключения в бота этого шлюза.')
        why = gw_err_text(n.get('err'))
        if why:
            lines.append(f'Причина: {h(why)}')
    admins = [x['name'] for a, x in state['admins'].items() if int(a) != OWNER and nid in gw_allowed(int(a))]
    lines.append('Админы: ' + (h(', '.join(admins)) if admins else 'только владелец'))
    if note:
        lines += ['', note]
    lines.append(node_bk_line(nid))
    mr = mv_rt.get(nid)
    if mr and not mr.get('done') and mr.get('ctx', {}).get('auth') is None and mr.get('step') != 'жду подтверждения':
        lines.append(f'🚚 Идёт переезд: {h(mr.get("step", ""))}')
    kb = [[btn('✏️ Переименовать', f'gw:ren:{nid}'), btn('🌐 Адрес', f'gw:addr:{nid}')],
          [btn('🔑 Код подключения', f'gw:code:{nid}'), btn('🚚 Переезд', f'gw:mv:{nid}')],
          [btn('💾 Копию сейчас', f'gw:bk:{nid}')]]
    if nid in gw_outdated() and lk:
        kb.insert(0, [btn(f'⬆️ Обновить до {gw_latest()}', f'gw:upd:{nid}')])
    if 'IDENTIFICATION HAS CHANGED' in (n.get('err') or '') or 'Host key verification' in (n.get('err') or ''):
        kb.append([btn('🔁 Принять новый ключ сервера', f'gw:hk:{nid}')])
    kb += [[btn('🔌 Отключить шлюз', f'gw:del:{nid}')], [btn('⬅️ Шлюзы', 'gw:adm'), btn('🏠 Меню', 'menu')]]
    return '\n'.join(lines), kb


def gw_make_code(nid):
    n = gw_nodes()[nid]
    me = tg('getMe') or {}
    payload = {'v': 2, 'id': nid, 'name': n['name'], 'pub': main_key(), 'o': OWNER, 'bot': me.get('username', ''),
               'main': GW_NAME}
    return CODE_PREFIX + base64.urlsafe_b64encode(zlib.compress(json.dumps(payload).encode(), 9)).decode()


def gw_parse_code(text):
    t = re.sub(r'\s+', '', text or '')
    if not t.startswith(CODE_PREFIX):
        return None
    t = t[len(CODE_PREFIX):]
    try:
        c = json.loads(zlib.decompress(base64.urlsafe_b64decode(t + '=' * (-len(t) % 4))))
    except Exception:
        return None
    if not isinstance(c, dict) or not all(isinstance(c.get(k), str) for k in ('id', 'pub', 'name')):
        return None
    if not re.fullmatch(r'ssh-ed25519 [A-Za-z0-9+/=]+', c['pub']) or not re.fullmatch(r'[0-9a-f]{8}', c['id']):
        return None
    return c


def gw_code_text(nid, code):
    n = gw_nodes()[nid]
    lines = [f'🔑 <b>Код подключения шлюза «{h(n["name"])}»</b>', '',
             '1. Откройте бота <b>того</b> шлюза, который подключаете.',
             '2. ⚙️ Настройки → 🏢 Шлюзы → 🔗 Подключить этот шлюз к главному боту.',
             '3. Отправьте ему этот код целиком (нажмите на код — он скопируется):', '',
             f'<code>{code}</code>', '',
             f'Потом этот бот сам подключится к тому серверу по SSH (<code>{h(n["host"])}:{n["port"]}</code>), '
             'бот того шлюза замолчит, а шлюз появится здесь: 🏢 Шлюз ⇄.', '',
             'Если тот сервер за роутером, на его роутере нужен проброс TCP-порта на SSH сервера. Для MikroTik:',
             f'<code>/ip firewall nat add chain=dstnat protocol=tcp dst-port={n["port"]} in-interface-list=WAN '
             f'action=dst-nat to-addresses=IP-сервера to-ports=22 comment="vpn-gateway: связь шлюзов"</code>', '',
             'В коде нет секретов: только открытый ключ этого бота. Подключиться по нему может лишь этот сервер. '
             'Сообщение удалится через час.']
    return '\n'.join(lines)


def gw_send_code(chat, nid):
    try:
        code = gw_make_code(nid)
    except Exception as e:
        raw_send(chat, f'🔴 Не удалось создать код: <code>{h(str(e))[:300]}</code>', ttl_kind='notif')
        return
    r = raw_send(chat, gw_code_text(nid, code))
    if r:
        track(chat, r['message_id'], 3600)


def gw_drop_node(nid):
    with lock:
        n = gw_nodes().pop(nid, None)
        for a in state['admins'].values():
            if nid in a.get('gw', []):
                a['gw'].remove(nid)
        save_state()
    with links_lock:
        lk = links.pop(nid, None)
    if lk:
        lk.close()
    try:
        os.remove(f'{LINK_DIR}/known_{nid}')
    except Exception:
        pass
    with ui_lock:
        for k, x in list(ui.get('gw', {}).items()):
            if x == nid:
                ui['gw'][k] = 'm'
    ui_save()
    return n


def handle_gw(uid, data, chat, mid):
    parts = data.split(':')
    act = parts[1] if len(parts) > 1 else ''
    nid = parts[2] if len(parts) > 2 else ''
    if act == 's':
        if nid not in gw_allowed(uid):
            return scr_gws(uid, '⚠️ Нет доступа к этому шлюзу')
        gw_set_sel(uid, nid)
        if nid == 'm':
            return scr_menu(uid)
        if not gw_online(nid):
            return scr_gws(uid, f'🔴 Шлюз «{h(gw_name(nid))}» сейчас не на связи. '
                                + h(gw_err_text(gw_nodes()[nid].get('err'))))
        # меню выбранного шлюза присылает он сам; старое меню убираем
        with ui_lock:
            if ui['menu'].get(str(chat)) == mid:
                ui['menu'].pop(str(chat), None)
        tg_del(chat, mid)
        gw_route({'message': {'chat': {'id': chat, 'type': 'private'},
                              'from': getattr(CTX, 'frm', None) or {'id': uid},
                              'text': '/start', 'message_id': 0, 'date': int(time.time())}})
        return None
    if not is_owner(uid):
        return scr_gws(uid)
    if act == 'set':
        if LINK_MODE:
            return scr_menu(uid)
        return scr_gw_adm(uid) if gw_nodes() else scr_gw_solo(uid)
    if act == 'solo':
        return scr_gw_solo(uid)
    if act == 'join':
        awaiting[uid] = ('gw_code', None)
        return ('🔗 <b>Подключение к главному боту</b>\n\nОтправьте код подключения из главного бота '
                '(🏢 Шлюзы → ⚙️ Управление шлюзами → ➕ Подключить шлюз).\n\nОтмена: /cancel',
                [[btn('✖️ Отмена', 'gw:solo')]])
    if act == 'adm':
        return scr_gw_adm(uid)
    if act == 'updall':
        old = gw_outdated()
        return (f'⬆️ <b>Обновить все шлюзы до {h(gw_latest() or "?")}?</b>\n\n'
                + (f'Ведомые ({len(old)}): ' + h(', '.join(gw_name(x) for x in old)) + ' — по одному: следующий начнёт '
                   'обновляться, только когда предыдущий вернётся на связь с новой версией.\n' if old else '')
                + ('Главный — последним.\n' if update_available() else '')
                + '\nVPN и WireGuard при этом не прерываются, перезапускаются только боты. Если шлюз не обновится '
                'за 6 минут, остальные трогать не буду.',
                [[btn('✅ Обновить', 'gw:updall!'), btn('✖️ Отмена', 'gw:adm')]])
    if act == 'updall!':
        return gw_update_start(uid, chat, mid)
    if act == 'new':
        awaiting[uid] = ('gw_name', None)
        return ('➕ <b>Новый шлюз</b>\n\nКак его назвать? Например <code>Офис</code> или <code>Москва-2</code>.'
                '\n\nОтмена: /cancel', [[btn('✖️ Отмена', 'gw:adm')]])
    if act == 'n':
        return scr_gw_node(uid, nid)
    if nid not in gw_nodes():
        return scr_gw_adm(uid, '⚠️ Шлюз не найден')
    n = gw_nodes()[nid]
    if act == 'ren':
        awaiting[uid] = ('gw_rename', nid)
        return (f'✏️ Новое имя для «{h(n["name"])}»?\n\nОтмена: /cancel', [[btn('✖️ Отмена', f'gw:n:{nid}')]])
    if act == 'addr':
        awaiting[uid] = ('gw_addr', nid)
        return (f'🌐 <b>Адрес шлюза «{h(n["name"])}»</b>\n\nСейчас: <code>{h(n["host"])}:{n["port"]}</code>.\n'
                'Отправьте новый: <code>адрес</code> или <code>адрес:порт</code>.\n\nОтмена: /cancel',
                [[btn('✖️ Отмена', f'gw:n:{nid}')]])
    if act == 'upd':
        return (f'⬆️ <b>Обновить шлюз «{h(n["name"])}» до {h(gw_latest() or "?")}?</b>\n\nСейчас у него '
                f'{h(n.get("ver") or "?")}. Перезапустится только его бот, VPN не прервётся. Итог шлюз пришлёт сам.',
                [[btn('✅ Обновить', f'gw:upd!:{nid}'), btn('✖️ Отмена', f'gw:n:{nid}')]])
    if act == 'upd!':
        return gw_update_start(uid, chat, mid, only=nid)
    if act == 'code':
        gw_send_code(chat, nid)
        return scr_gw_node(uid, nid, '🔑 Код отправлен отдельным сообщением.')
    if act == 'mv':
        return mv_screen_start(uid, nid)
    if act == 'mvno':
        mv_forget(nid)
        mv_rt.pop(nid, None)
        return scr_gw_node(uid, nid, 'Переезд отменён.')
    if act == 'mvgo':
        r = mv_rt.get(nid)
        if not r or not (r.get('ctx') or {}).get('auth') or r.get('running'):
            return scr_gw_node(uid, nid, '⚠️ Переезд устарел — начните заново.')
        r['running'] = True
        r['step'] = 'начинаю'
        edit(chat, mid, '🚚 Начинаю переезд…')
        threading.Thread(target=mv_job, args=(uid, chat, mid, nid), daemon=True).start()
        return None
    if act == 'bk':
        edit(chat, mid, f'💾 Прошу шлюз «{h(n["name"])}» сделать копию…')
        try:
            path, man = node_bk_pull(nid)
        except Exception as e:
            return scr_gw_node(uid, nid, f'🔴 {h(str(e))[:300]}')
        return scr_gw_node(uid, nid, f'✅ Копия сохранена у главного: {h(os.path.basename(path))} ({fmt_bytes(man.get("size", 0))})')
    if act == 'hk':
        try:
            os.remove(f'{LINK_DIR}/known_{nid}')
        except Exception:
            pass
        with lock:
            n['err'] = ''
            save_state()
        add_event(f'{admin_name(uid)}: принят новый ключ сервера шлюза {n["name"]}')
        return scr_gw_node(uid, nid, '🔁 Ключ сброшен: при следующем подключении будет принят новый.')
    if act == 'del':
        return (f'🔌 <b>Отключить шлюз «{h(n["name"])}»?</b>\n\nНа нём ничего не сломается: VPN продолжит работать, '
                'а его собственный бот снова заработает (если шлюз сейчас на связи). Если он не на связи, '
                'выполните на нём: <code>sudo python3 /usr/local/bin/vpnbot.py --unlink</code>',
                [[btn('🔌 Да, отключить', f'gw:dd:{nid}'), btn('✖️ Отмена', f'gw:n:{nid}')]])
    if act == 'dd':
        with links_lock:
            lk = links.get(nid)
        sent = False
        if lk:
            try:
                lk.send({'t': 'unlink'})
                sent = True
                time.sleep(1)
            except Exception:
                pass
        gw_drop_node(nid)
        add_event(f'Шлюз {n["name"]} отключён от бота')
        return scr_gw_adm(uid, f'🔌 Шлюз «{h(n["name"])}» отключён.' + (
            '' if sent else '\nОн был не на связи: выполните на нём '
                            '<code>sudo python3 /usr/local/bin/vpnbot.py --unlink</code>.'))
    return scr_gw_adm(uid)


HOST_PORT_RE = re.compile(r'^\s*(\[[0-9A-Fa-f:]+\]|[A-Za-z0-9][A-Za-z0-9.-]*)(?::(\d{1,5}))?\s*$')


def parse_host_port(text):
    mt = HOST_PORT_RE.match(text or '')
    if not mt:
        return None
    port = int(mt.group(2) or 22)
    if not 1 <= port <= 65535:
        return None
    return mt.group(1).strip('[]'), port


def handle_gw_input(uid, chat, kind, wdata, text):
    if kind == 'gw_name':
        name = re.sub(r'\s+', ' ', text).strip()[:30]
        if not name:
            send(chat, 'Имя не может быть пустым. Или /cancel.')
            return
        awaiting[uid] = ('gw_host', name)
        send(chat, f'🌐 <b>Адрес шлюза «{h(name)}»</b>\n\nПо какому адресу этот бот будет подключаться к тому '
                   'серверу по SSH? Отправьте <code>IP</code>, <code>домен</code> или <code>адрес:порт</code>, '
                   'например <code>203.0.113.10</code> или <code>vpn2.example.com:2222</code>.\n\n'
                   'Если тот сервер в этой же сети — подойдёт его локальный IP. Если за роутером в другой сети — '
                   'внешний IP роутера и проброшенный порт.\n\nОтмена: /cancel',
             [[btn('✖️ Отмена', 'gw:adm')]])
        return
    if kind in ('gw_host', 'gw_addr'):
        hp = parse_host_port(text)
        if not hp:
            send(chat, 'Нужен адрес вида <code>203.0.113.10</code>, <code>vpn.example.com</code> '
                       'или <code>адрес:порт</code>. Или /cancel.')
            return
        awaiting.pop(uid, None)
        host, port = hp
        if kind == 'gw_host':
            nid = uuid.uuid4().hex[:8]
            with lock:
                gw_nodes()[nid] = {'v': 2, 'name': wdata, 'created': time.time(), 'host': host, 'port': port,
                                   'paired': False, 'err': ''}
                save_state()
            add_event(f'{admin_name(uid)} добавил шлюз {wdata} ({host}:{port})')
            t, kb = scr_gw_node(uid, nid, '🔑 Код подключения — в следующем сообщении.')
            send(chat, t, kb)
            gw_send_code(chat, nid)
            gw_ensure_connectors()
        else:
            if wdata in gw_nodes():
                with lock:
                    gw_nodes()[wdata].update(host=host, port=port, err='')
                    save_state()
                with links_lock:
                    lk = links.get(wdata)
                if lk:
                    lk.close()                 # переподключится уже по новому адресу
                try:
                    os.remove(f'{LINK_DIR}/known_{wdata}')
                except Exception:
                    pass
            t, kb = scr_gw_node(uid, wdata, '✅ Адрес изменён')
            send(chat, t, kb)
        return
    if kind == 'gw_rename':
        name = re.sub(r'\s+', ' ', text).strip()[:30]
        awaiting.pop(uid, None)
        if name and wdata in gw_nodes():
            with lock:
                gw_nodes()[wdata]['name'] = name
                save_state()
            gw_sync_all()
        t, kb = scr_gw_node(uid, wdata, '✅ Переименовано' if name else '')
        send(chat, t, kb)


def scr_adm_gw(uid, aid, note=''):
    a = state['admins'].get(aid)
    if not a:
        return scr_admins(uid, '⚠️ Админ не найден')
    have = a.get('gw', ['m'])
    lines = [f'🏢 <b>Шлюзы для {h(a["name"])}</b>', '', 'Отметьте, какими шлюзами этот админ может управлять:']
    if note:
        lines += ['', note]
    kb = [[btn((('✅ ' if nid in have else '▫️ ') + gw_name(nid))[:40], f'adm:gw:{aid}:{nid}')]
          for nid in ['m'] + list(gw_nodes())]
    kb.append([btn('⬅️ Админы', 'admins')])
    return '\n'.join(lines), kb


# --- ведомый ---
def link_write(obj):
    c = link_cli['conn']
    if not c or not link_cli['up']:
        raise RuntimeError('нет связи с главным ботом')
    data = (json.dumps(obj, ensure_ascii=False) + '\n').encode()
    with link_cli['wlock']:
        c.sendall(data)


def link_call(obj, timeout=60):
    with link_cli['nlock']:
        link_cli['n'] += 1
        i = link_cli['n']
    ev = threading.Event()
    link_cli['pending'][i] = [ev, None]
    obj['id'] = i
    try:
        link_write(obj)
        ev.wait(timeout)
        return link_cli['pending'][i][1]
    except Exception as e:
        log('связь с главным:', e)
        return None
    finally:
        link_cli['pending'].pop(i, None)


def link_info():
    try:
        ok = bool(api('/version'))
    except Exception:
        ok = False
    try:
        peers = len(wg_state()['peers'])
    except Exception:
        peers = '?'
    return {'t': 'info', 'ver': BOT_VERSION, 'host': platform.node(), 'peers': peers, 'mihomo': ok}


def link_apply_sync(msg):
    global OWNER, GW_NAME
    if not state.get('link'):
        return
    with lock:
        cfg = state['link']
        if msg.get('owner'):
            cfg['owner'] = OWNER = int(msg['owner'])
        if msg.get('name'):
            cfg['name'] = GW_NAME = msg['name']
        want = {str(a): n for a, n in (msg.get('admins') or {}).items()}
        want.setdefault(str(OWNER), str(OWNER))
        adm = state['admins']
        for a in list(adm):
            if a not in want:
                adm.pop(a)
        styles = msg.get('styles') or {}
        for a, name in want.items():
            x = adm.setdefault(a, {'name': name, 'notify': default_notify()})
            x['name'] = name
            if a in styles:
                x['style'] = styles[a]       # вид экранов выбирают на главном боте
        save_state()


def ensure_link_user(main_pub):
    """Ведомый: пользователь для входа главного, переходник и разрешённый ключ главного."""
    os.makedirs(os.path.dirname(LINK_PIPE), exist_ok=True)
    with open(LINK_PIPE + '.tmp', 'w') as f:
        f.write(LINK_PIPE_SRC)
    os.chmod(LINK_PIPE + '.tmp', 0o755)
    os.replace(LINK_PIPE + '.tmp', LINK_PIPE)
    if run(['id', LINK_USER], 5).returncode != 0:
        r = run(['useradd', '-r', '-m', '-d', LINK_HOME, '-s', '/bin/sh', LINK_USER], 30)
        if r.returncode != 0:
            raise RuntimeError('не удалось создать пользователя: ' + (r.stderr or '')[-200:])
    run(['usermod', '-p', '*', LINK_USER], 10)          # без пароля, но не заблокирован: вход только по ключу
    ssh = f'{LINK_HOME}/.ssh'
    os.makedirs(ssh, exist_ok=True)
    keys = f'{ssh}/authorized_keys'
    line = (f'restrict,command="/usr/bin/python3 {LINK_PIPE}" {main_pub}\n' if main_pub else '')
    with open(keys + '.tmp', 'w') as f:
        f.write(line)
    os.replace(keys + '.tmp', keys)
    for p, mode in ((LINK_HOME, 0o750), (ssh, 0o700), (keys, 0o600)):
        shutil.chown(p, LINK_USER, LINK_USER)
        os.chmod(p, mode)


def sshd_problem():
    """Почему главный не сможет войти по SSH на этот сервер (или '' если всё в порядке)."""
    if not shutil.which('sshd') and not os.path.exists('/usr/sbin/sshd'):
        return 'на сервере не установлен SSH-сервер: sudo apt install -y openssh-server'
    try:
        r = run(['sshd', '-T', '-C', f'user={LINK_USER},host=main,addr=127.0.0.1'], 10)
        cfg = r.stdout.lower()
        if re.search(r'^pubkeyauthentication no', cfg, re.M):
            return 'в настройках SSH выключен вход по ключам (PubkeyAuthentication no)'
        m = re.search(r'^allowusers (.+)$', cfg, re.M)
        if m and not any(x.split('@')[0] == LINK_USER for x in m.group(1).split()):
            return f'в настройках SSH стоит AllowUsers без {LINK_USER} — добавьте его в /etc/ssh/sshd_config'
        m = re.search(r'^denyusers (.+)$', cfg, re.M)
        if m and LINK_USER in m.group(1).split():
            return f'в настройках SSH пользователь {LINK_USER} запрещён (DenyUsers)'
    except Exception:
        pass
    return ''


def link_listener():
    """Ведомый: ждёт главного (переходник подключается к сокету) и обрабатывает его сообщения."""
    try:
        os.makedirs(os.path.dirname(LINK_SOCK), exist_ok=True)
        os.chmod(os.path.dirname(LINK_SOCK), 0o755)
        if os.path.exists(LINK_SOCK):
            os.remove(LINK_SOCK)
        srv = socket.socket(socket.AF_UNIX)
        srv.bind(LINK_SOCK)
        shutil.chown(LINK_SOCK, 'root', LINK_USER)
        os.chmod(LINK_SOCK, 0o660)
        srv.listen(4)
    except Exception as e:
        log('связь с главным: сокет не открыт:', e)
        return
    while LINK_MODE:
        conn, _ = srv.accept()
        threading.Thread(target=link_conn, args=(conn,), daemon=True).start()


def link_conn(conn):
    f = conn.makefile('rb')
    try:
        first = json.loads(f.readline() or b'{}')
        cfg = state.get('link') or {}
        if first.get('t') != 'welcome':
            return
        if first.get('nid') != cfg.get('nid'):
            conn.sendall((json.dumps({'t': 'hello', 'nid': cfg.get('nid')}) + '\n').encode())
            return
        old = link_cli['conn']
        link_cli['conn'] = conn
        if old:
            try:
                old.shutdown(socket.SHUT_RDWR)
            except Exception:
                pass
        link_cli['up'] = True
        link_cli['since'] = time.time()
        touch_alive()
        link_write({'t': 'hello', 'nid': cfg['nid'], 'info': link_info()})
        for line in f:
            try:
                msg = json.loads(line)
            except Exception:
                continue
            t = msg.get('t')
            if t == 'r':
                slot = link_cli['pending'].get(msg.get('id'))
                if slot:
                    slot[1] = msg.get('r')
                    slot[0].set()
            elif t == 'sync':
                link_apply_sync(msg)
            elif t == 'upd':
                threading.Thread(target=dispatch, args=(msg['u'],), daemon=True).start()
            elif t == 'live_stop':
                live_stop(msg.get('chat'))
            elif t == 'bkreq':
                threading.Thread(target=link_bk_reply, args=(msg,), daemon=True).start()
            elif t == 'unlink':
                link_off('главный бот отключил этот шлюз')
                return
    except Exception as e:
        log('связь с главным:', e)
    finally:
        if link_cli['conn'] is conn:
            link_cli['up'] = False
            link_cli['conn'] = None
            for slot in list(link_cli['pending'].values()):
                slot[0].set()
        try:
            conn.close()
        except Exception:
            pass


def link_heartbeat():
    while LINK_MODE:
        time.sleep(60)
        touch_alive()                     # для проверки обновления: бот жив, даже если главный недоступен
        if link_cli['up']:
            try:
                link_write(link_info())
            except Exception:
                pass


def link_off(why):
    """Стать снова самостоятельным: вернуть своих админов и перезапуститься со своим ботом."""
    with lock:
        cfg = state.pop('link', None) or {}
        if cfg.get('admins_local'):
            state['admins'] = cfg['admins_local']
        save_state()
    try:
        ensure_link_user('')                  # ключ главного больше не действует
    except Exception as e:
        log('связь с главным:', e)
    log('этот шлюз больше не ведомый:', why)
    add_event(f'Шлюз отключён от главного бота: {why}')
    subprocess.Popen(['systemctl', 'restart', 'vpnbot'])


def scr_gw_solo(uid, note=''):
    lines = ['🏢 <b>Шлюзы</b>', '',
             'Один бот может управлять несколькими шлюзами. Главный шлюз сам подключается к ведомым по SSH, '
             'боты ведомых молчат.', '',
             '➕ <b>Подключить другой шлюз сюда</b> — этот бот станет главным. Понадобится адрес того сервера, '
             'по которому до него можно достучаться по SSH отсюда.', '',
             '🔗 <b>Подключить этот шлюз к главному боту</b> — нужен код из главного бота. '
             'Этот бот после этого замолчит.']
    if note:
        lines += ['', note]
    kb = [[btn('➕ Подключить другой шлюз сюда', 'gw:new')],
          [btn('🔗 Подключить этот шлюз к главному', 'gw:join')],
          [btn('⬅️ Настройки', 'set'), btn('🏠 Меню', 'menu')]]
    return '\n'.join(lines), kb


def gw_join(uid, chat, text):
    awaiting.pop(uid, None)
    c = gw_parse_code(text)
    if not c:
        t, kb = scr_gw_solo(uid, '⚠️ Это не код подключения. Скопируйте его из главного бота целиком.')
        send(chat, t, kb)
        return
    if gw_nodes():
        t, kb = scr_gw_solo(uid, '⚠️ К этому боту уже подключены другие шлюзы — он главный. '
                                 'Сначала отключите их в «Управление шлюзами».')
        send(chat, t, kb)
        return
    if c.get('o') and int(c['o']) != OWNER:
        log('код подключения от другого владельца:', c.get('o'))
    prob = sshd_problem()
    if prob:
        t, kb = scr_gw_solo(uid, f'⚠️ Главный не сможет подключиться: {h(prob)}.')
        send(chat, t, kb)
        return
    try:
        ensure_link_user(c['pub'])
    except Exception as e:
        t, kb = scr_gw_solo(uid, f'🔴 Не удалось подготовить сервер: <code>{h(str(e))[:300]}</code>')
        send(chat, t, kb)
        return
    cfg = {'nid': c['id'], 'name': c['name'], 'owner': int(c.get('o') or OWNER), 'bot': c.get('bot', ''),
           'main': c.get('main', ''), 'main_pub': c['pub']}
    with lock:
        cfg['admins_local'] = json.loads(json.dumps(state['admins']))
        state['link'] = cfg
        save_state()
    add_event('Шлюз подключён к главному боту' + (f' @{cfg["bot"]}' if cfg['bot'] else ''))
    lan, pub = lan_ip(), public_ip()
    send(chat, '✅ <b>Готово: этот шлюз ждёт главного бота</b>' + (f' @{h(cfg["bot"])}' if cfg['bot'] else '') + '.\n\n'
         'В течение минуты главный подключится сюда по SSH, и шлюз появится в главном боте: 🏢 Шлюз ⇄ → '
         f'«{h(cfg["name"])}». Этот бот сейчас замолчит.\n\n'
         f'Адреса этого сервера: локальный <code>{h(lan or "?")}</code>, внешний <code>{h(pub or "?")}</code>, '
         f'SSH-порт {ssh_port()}. В главном боте должен быть указан адрес, по которому этот сервер доступен '
         'с главного (при необходимости — с пробросом порта на роутере).\n\n'
         'Если шлюз так и не появился: в главном боте откройте его — там будет причина. Вернуть этот бот: '
         '<code>sudo python3 /usr/local/bin/vpnbot.py --unlink</code>')
    time.sleep(1)
    subprocess.Popen(['systemctl', 'restart', 'vpnbot'])


RESTORED_FILE = '/var/lib/vpngw/restored.json'


def restore_cleanup():
    """После переезда из копии: временные отметки старого сервера здесь не значат ничего, а помешать могут
    (ожидание перезагрузки, задание apt, страховка обновления, пробная маска, аварийный режим)."""
    gone = []
    with lock:
        for k in ('upd_guard', 'upd_pending', 'direct_mode'):
            if state.pop(k, None) is not None:
                gone.append(k)
        o = state.get('os') or {}
        for k in ('boot', 'job', 'auto_day'):
            if o.pop(k, None) is not None:
                gone.append('os.' + k)
        m = state.get('vpsm') or {}
        if m.pop('night_day', None) is not None:
            gone.append('vpsm.night_day')
        for x in (state.get('vps') or {}).values():
            if isinstance(x, dict) and x.pop('snip', None) is not None:
                gone.append('vps.snip')
        save_state()
    if gone:
        log('после восстановления сброшены отметки:', ', '.join(gone))
    return gone


def report_restored():
    """Первый запуск после восстановления из копии: установщик оставил отметку."""
    try:
        r = json.load(open(RESTORED_FILE, encoding='utf-8'))
    except Exception:
        r = {}
    try:
        os.remove(RESTORED_FILE)
    except Exception:
        pass
    port = wg_port()
    lines = ['♻️ <b>Шлюз восстановлен из резервной копии</b>', '',
             f'Копия от {h(r.get("created", "?"))}, сервер {h(r.get("from_host", "?"))}, версия {h(r.get("version", "?"))}.',
             f'Новый сервер: {h(platform.node())} ({h(lan_ip())}), бот {h(BOT_VERSION)}.',
             f'Клиентов WireGuard: {len(wg_state()["peers"])}, подписок: {len(subs())}.', '',
             '<b>Проверьте:</b>',
             f'• проброс UDP {port} на роутере ведёт на новый адрес <code>{h(lan_ip())}</code>;',
             '• домен для клиентов указывает на ваш внешний IP (👥 Клиенты → 🌐 Адрес для подключения → 🔎);',
             '• старый сервер выключен — два бота с одним токеном мешают друг другу.']
    if r.get('new_link'):
        lines.append('• подписка привязана заново: старое устройство в личном кабинете можно удалить.')
    with lock:
        targets = [OWNER] if OWNER else []
    for uid in targets:
        raw_send(uid, '\n'.join(lines), [[btn('✔️ Понятно', 'ok'), btn('🏠 Меню', 'nmenu')]], ttl_kind='keep')
    add_event('Шлюз восстановлен из резервной копии')


def gw_startup_migrate():
    """Сброс связей в формате первой сборки 1.7 (там ведомый сам подключался к главному)."""
    cfg = state.get('link')
    if cfg and not cfg.get('main_pub'):           # схема первой сборки 1.7: ведомый сам ходил к главному
        log('связь с главным в старом формате — шлюз снова работает со своим ботом, подключите его заново')
        with lock:
            state.pop('link', None)
            if cfg.get('admins_local'):
                state['admins'] = cfg['admins_local']
            save_state()
        shutil.rmtree(LINK_DIR, ignore_errors=True)
        add_event('Связь с главным ботом сброшена после обновления — подключите шлюз заново новым кодом')
        cfg = None
    old = [nid for nid, n in (state.get('nodes') or {}).items() if n.get('v') != 2]
    if old:
        with lock:
            for nid in old:
                state['nodes'].pop(nid, None)
            save_state()
        add_event('Шлюзы, подключённые в старом формате, удалены из списка — подключите их заново новым кодом')
    return cfg


def startup_reports():
    if LINK_MODE:                         # сначала дождаться связи с главным ботом
        for _ in range(120):
            if link_cli['up']:
                break
            time.sleep(1)
    cr = crash_report(state_rt.get('crash'))
    if cr:
        add_event(plain(cr).split('\n')[0])
        if 'Сервер выключался' in cr:
            time.sleep(45)                # дать подняться mihomo и туннелю, чтобы проверить, что всё восстановилось
            ok, brief = health_brief()
            cr += f'\nПосле включения проверено: {h(brief)}' + ('' if ok else '\n⚠️ Не всё поднялось — смотрю дальше.')
        notify('dead', cr, keep=True)
    b = state_rt.get('broken')
    if b:
        notify('dead', '⚠️ <b>Файл состояния бота был повреждён</b>\n'
                       f'Ошибка: <code>{h(b["err"])}</code>\nВзята запасная копия от '
                       f'{time.strftime("%d.%m %H:%M", time.localtime(b["bak_ts"]))} — изменения после неё '
                       f'(новые клиенты, настройки) могли пропасть. Испорченный файл: <code>{h(b["file"])}</code>.',
               keep=True)
    if os.path.exists(RESTORED_FILE):
        report_restored()
    elif os.path.exists(UPDATE_RESULT):
        report_update_result()
    elif os_after_boot():
        pass
    elif not state.get('upd_pending'):
        notify('actions', f'✅ <b>Бот запущен</b> · версия {h(BOT_VERSION)}\nVPN-шлюз на связи.', auto=True)


# ---------------- вид экранов: «Обычный» и «Чек» ----------------
# Каждый админ выбирает сам (⚙️ Настройки → 🎨 Вид экранов). Экраны статуса, серверов, WireGuard, сервера,
# карточки сбоя и результата обновления, кроме текста, несут «выпуск» doc — общее описание:
#   r — рубрика, h — заголовок, s — ok/warn/bad, l — заметка, w — строки [подпись, значение, ok/warn/bad], n — сноска.
# «Чек» (кассовый чек) — виджет Telegram
# (Bot API 10.4, sendWidget): HTML отправляется один раз, дальше бот меняет только данные (editMessageWidgetData,
# без звука и пометки «изменено»). Telegram без виджетов покажет подпись — короткий заголовок. Не принял виджет —
# этот админ получает обычный текст, а бот повторит попытку через 6 часов.
STYLES = {'plain': ('📄 Обычный', 'текст с эмодзи — как было'),
          'check': ('🧾 Чек', 'кассовый чек: лента с зубчатым краем, строки с точками, итог внизу. Живая '
                             'картинка в сообщении — нужен свежий Telegram')}
WIDGET_RETRY = 6 * 3600


def widget_retry():
    """Через сколько снова пробовать виджет: запрет Telegram — раз в сутки, прочие ошибки — через 6 часов."""
    return 24 * 3600 if tg_rt.get('widget_why') == 'banned' else WIDGET_RETRY


class Styled(str):
    """Текст экрана, к которому приложен «выпуск» для вида «Чек»."""
    doc = None


def styled(text, doc):
    s = Styled(text)
    s.doc = doc
    return s


def keep_doc(new, old):
    d = getattr(old, 'doc', None)
    return styled(new, d) if d else new


def mkdoc(r, hd, st, lede='', rows=(), note=''):
    return {'r': r, 'h': hd, 's': st, 'l': lede, 'w': [list(x) for x in rows if x and x[1] not in (None, '')],
            'n': note}


def admin_style(uid):
    try:
        st = (state['admins'].get(str(uid)) or {}).get('style', 'plain')
    except Exception:
        return 'plain'
    if st in WIDGET_TPL and time.time() - (tg_rt.get('widget_off') or 0) < widget_retry():
        return 'plain'
    return st if st in STYLES else 'plain'


EMOJI_RANGES = ((0x1F000, 0x1FAFF), (0x2600, 0x27BF), (0x2B00, 0x2BFF), (0x2300, 0x23FF), (0x25A0, 0x25FF))
EMOJI_RE = re.compile('[' + ''.join(f'{chr(a)}-{chr(b)}' for a, b in EMOJI_RANGES)
                      + ''.join(chr(c) for c in (0xFE0F, 0x200D, 0x20E3)) + ']')
CHECK_ABBR = (('Мбит/с', 'Мб/с'), ('↓ ', '↓'), ('↑ ', '↑'), ('процессор', 'ЦП'), ('память', 'ОЗУ'), ('на связи ', ''), ('свободно', 'своб.'))


def deemoji(s):
    s = str(s).replace('✓', 'да').replace('✗', 'НЕТ').replace('●', '*')
    for a, b in CHECK_ABBR:
        s = s.replace(a, b)
    s = EMOJI_RE.sub('', s)
    return re.sub(r'\s+', ' ', s).strip()


def widget_data(doc):
    """chat_data виджета: не больше 1024 байт — лишние строки и хвост заметки отбрасываются."""
    d = {'r': doc.get('r', ''), 'h': doc.get('h', ''), 's': doc.get('s', 'ok'), 'l': doc.get('l', ''),
         'w': [[str(a)[:28], str(b)[:44], c] for a, b, c in (x + [''] * (3 - len(x)) for x in doc.get('w') or [])],
         'n': doc.get('n', '')[:160], 'g': GW_NAME[:30], 'd': time.strftime('%d.%m.%Y %H:%M:%S')}
    with ui_lock:
        d['i'] = ui.get('issue', 0)

    def size():
        return len(json.dumps(d, ensure_ascii=False, separators=(',', ':')).encode())
    while size() > 1000 and d['w']:
        d['w'].pop()
        d['m'] = (d.get('m') or 0) + 1                # «и ещё N» внизу колонок
    while size() > 1000 and len(d['l']) > 40:
        d['l'] = d['l'][:max(40, len(d['l']) - 60)].rstrip() + '…'
    if size() > 1000:
        d['n'] = ''
    return json.dumps(d, ensure_ascii=False, separators=(',', ':'))


# Кассовый чек. Только обычные шрифты (serif/sans-serif/monospace): свои Telegram вырезает.
CHECK_HTML = '''<!doctype html><meta charset="utf-8"><style>
*{box-sizing:border-box}body{margin:0;background:transparent;font:14px/1.35 monospace;color:#1d1d1b}
.r{background:#fbfaf6;margin:6px auto 0;max-width:420px;padding:14px 16px 26px;position:relative;
box-shadow:0 1px 3px rgba(0,0,0,.25)}
.r:after{content:"";position:absolute;left:0;right:0;bottom:-8px;height:8px;
background:linear-gradient(-45deg,transparent 6px,#fbfaf6 0) 0 0/12px 8px repeat-x,
linear-gradient(45deg,transparent 6px,#fbfaf6 0) 0 0/12px 8px repeat-x}
.c{text-align:center}.t{font-weight:700;font-size:16px;letter-spacing:.06em;text-transform:uppercase}
.s{font-size:12px;color:#555;text-transform:uppercase;letter-spacing:.08em}
hr{border:0;border-top:1px dashed #9a968b;margin:8px 0}hr.d{border-top:3px double #1d1d1b}
h2{margin:6px 0 4px;font:700 17px/1.2 monospace;text-align:center;text-transform:uppercase}
p{margin:0;font-size:13px;color:#333}
.w{display:flex;gap:6px;align-items:baseline;padding:1px 0}.w span{white-space:nowrap}
.w i{flex:1;border-bottom:1px dotted #9a968b;transform:translateY(-3px);min-width:10px}
.w b{font-weight:600;text-align:right}.bad b{color:#b3261e}.warn b{color:#8a5a00}
.tot{font-weight:700;font-size:16px}.tot.bad b{color:#b3261e}.tot.ok b{color:#1f6a3a}
.n{font-size:12px;color:#555;margin-top:6px}.no{margin-top:10px;font-size:12px;letter-spacing:.2em}
</style><div class="r"><div class="c t" id="g"></div><div class="c s" id="rb"></div><div class="c s" id="d"></div>
<hr><h2 id="h"></h2><p id="l"></p><hr><div id="w"></div><hr class="d">
<div class="w tot" id="tt"><span>ИТОГ</span><i></i><b id="ts"></b></div><div class="n" id="n"></div>
<div class="c no" id="i"></div></div><script>
var T=window.TelegramWidget,S={ok:"ВСЁ В ПОРЯДКЕ",warn:"ЕСТЬ ЗАМЕЧАНИЯ",bad:"СБОЙ"};
function $(x){return document.getElementById(x)}
function e(t,c,x){var n=document.createElement(t);if(c)n.className=c;if(x!=null)n.textContent=x;return n}
function draw(){var d={};try{d=JSON.parse((T&&T.chatData)||"{}")||{}}catch(_){}
$("g").textContent=d.g||"VPN-шлюз";$("rb").textContent=d.r||"";$("d").textContent=d.d||"";
$("h").textContent=d.h||"";$("l").textContent=d.l||"";$("l").style.display=d.l?"":"none";
var w=$("w");while(w.firstChild)w.removeChild(w.firstChild);(d.w||[]).forEach(function(x){var r=e("div","w "+(x[2]||""));
r.appendChild(e("span","",x[0]));r.appendChild(e("i"));r.appendChild(e("b","",x[1]));w.appendChild(r)});
if(d.m)w.appendChild(e("div","n","…и ещё "+d.m));
$("tt").className="w tot "+(d.s||"ok");$("ts").textContent=S[d.s]||"";
$("n").textContent=d.n||"";$("n").style.display=d.n?"":"none";$("i").textContent="ЧЕК № "+("0000"+(d.i||1)).slice(-5)}
if(T&&T.onEvent)T.onEvent("chatDataChanged",draw);draw();if(T&&T.ready)T.ready();
</script>'''
WIDGET_TPL = {'check': CHECK_HTML}


def widget_caption(doc):
    return (f'{deemoji(doc.get("r", ""))}: {doc.get("h", "")}')[:200]


def is_widget(chat, mid):
    """Вид виджета в сообщении ('check'; 'old' — убранный вид, заменится текстом) или None — обычный текст."""
    with ui_lock:
        v = (ui.setdefault('wid', {}).get(str(chat)) or {}).get(str(mid))
    if v is None:
        return None
    return v.split('|', 1)[0] if '|' in v and v.split('|', 1)[0] in WIDGET_TPL else 'old'


def widget_kb(chat, mid):
    with ui_lock:
        v = (ui.get('wid', {}).get(str(chat)) or {}).get(str(mid)) or ''
    return v.split('|', 1)[1] if '|' in v else v


def mark_widget(chat, mid, kb=None, on=True, tpl='check'):
    with ui_lock:
        w = ui.setdefault('wid', {}).setdefault(str(chat), {})
        if on:
            w[str(mid)] = tpl + '|' + json.dumps(kb or [], sort_keys=True)
            for k in sorted(w, key=int)[:-30]:
                w.pop(k, None)
        else:
            w.pop(str(mid), None)
    ui_save()


def send_widget(chat, doc, kb=None, timeout=20, tpl='check'):
    with ui_lock:
        ui['issue'] = ui.get('issue', 0) + 1
    p = {'chat_id': chat, 'html': WIDGET_TPL[tpl], 'chat_data': widget_data(doc), 'caption': widget_caption(doc),
         'width': 0, 'height': 0}
    if kb:
        p['reply_markup'] = {'inline_keyboard': kb}
    tg_rt.pop('http_err', None)
    r = tg('sendWidget', timeout, **p)
    if not r:
        err = tg_rt.get('http_err') or ('', 0, '')
        if err[0] == 'sendWidget' and 'WIDGET_NOT_ALLOWED' in err[2]:
            # С 13.11.2026 Telegram не даёт обычным ботам слать виджеты (даже в личке). Пробуем раз в сутки.
            if tg_rt.get('widget_why') != 'banned':
                log('Telegram запретил боту виджеты (INPUT_MEDIA_WIDGET_NOT_ALLOWED) — «Чек» '
                    'показывается текстом, повторная попытка через сутки')
            tg_rt['widget_off'], tg_rt['widget_why'] = time.time(), 'banned'
        elif tg_reachable():
            tg_rt['widget_off'], tg_rt['widget_why'] = time.time(), 'error'
            log('виджет не принят — «Чек» временно показывается текстом:', err[2][:150])
        return None
    tg_rt.pop('widget_why', None)
    mark_widget(chat, r['message_id'], kb, tpl=tpl)
    return r


redirect = {}                       # (чат, старое сообщение) → новое: экран переехал (текст ⇄ виджет)


def put_screen(chat, mid, text, kb=None, timeout=20):
    """Показать экран в сообщении mid с учётом вида, выбранного админом. Возвращает (ответ Telegram, mid);
    mid меняется, если пришлось заменить сообщение (виджет нельзя превратить в текст и наоборот)."""
    mid = redirect.get((chat, mid), mid)
    doc = getattr(text, 'doc', None)
    style = admin_style(chat) if chat != CLI_CHAT else 'plain'
    wid = is_widget(chat, mid)
    if doc and style in WIDGET_TPL:
        if wid == style:                  # тот же вид — меняем только данные (HTML виджета неизменен)
            r = tg('editMessageWidgetData', timeout, chat_id=chat, message_id=mid, chat_data=widget_data(doc))
            if json.dumps(kb or [], sort_keys=True) != widget_kb(chat, mid):
                tg('editMessageReplyMarkup', timeout, chat_id=chat, message_id=mid,
                   reply_markup={'inline_keyboard': kb or []})
                mark_widget(chat, mid, kb, tpl=style)
            return (r or True), mid
        r = send_widget(chat, doc, kb, timeout, tpl=style)
        if r:
            return r, replace_msg(chat, mid, r['message_id'])
    text = fit_text(text)
    if wid:                                 # был виджет, а этот экран — текст: новое сообщение вместо виджета
        p = {'chat_id': chat, 'text': text, 'parse_mode': 'HTML', 'disable_web_page_preview': True}
        if kb:
            p['reply_markup'] = {'inline_keyboard': kb}
        r = tg('sendMessage', timeout, **p)
        if r:
            mark_widget(chat, mid, on=False)
            return r, replace_msg(chat, mid, r['message_id'])
        return None, mid
    p = {'chat_id': chat, 'message_id': mid, 'text': text, 'parse_mode': 'HTML', 'disable_web_page_preview': True}
    if kb:
        p['reply_markup'] = {'inline_keyboard': kb}
    return tg('editMessageText', timeout, **p), mid


def replace_msg(chat, old, new):
    """Сообщение old заменено на new: новое становится меню (если old им было), старое удаляется."""
    redirect[(chat, old)] = new
    if len(redirect) > 500:
        for k in list(redirect)[:250]:
            redirect.pop(k, None)
    with ui_lock:
        was_menu = ui['menu'].get(str(chat)) == old
        ttl = (ui['msgs'].get(str(chat)) or {}).get(str(old))
    if was_menu:
        set_menu(chat, new)               # прежнее меню set_menu удалит сам
    else:
        track(chat, new, ttl if isinstance(ttl, (int, float)) and ttl > 1e9 else None)
        tg_del(chat, old)
    mark_widget(chat, old, on=False)
    return new


def scr_style(uid, note=''):
    cur = (state['admins'].get(str(uid)) or {}).get('style', 'plain')
    cur = cur if cur in STYLES else 'plain'        # был выбран вид, которого больше нет
    lines = ['🎨 <b>Вид экранов</b>', '',
             'Статус, серверы, WireGuard, сервер, карточки сбоев и сообщения об обновлении можно смотреть по-разному. '
             'Выбор — только для вас, у других админов свой.', '']
    for k, (t, d) in STYLES.items():
        lines.append(f'{"✅" if k == cur else "▫️"} <b>{t}</b> — {d}')
    if cur in WIDGET_TPL and admin_style(uid) != cur:
        if tg_rt.get('widget_why') == 'banned':
            lines += ['', f'⚠️ С 13 ноября Telegram не разрешает обычным ботам присылать виджеты. Пока запрет '
                          f'действует, «{STYLES[cur][0][2:]}» показывается обычным текстом. Раз в сутки бот пробует '
                          'снова — как только Telegram разрешит, вид включится сам.']
        else:
            lines += ['', f'⚠️ Telegram сейчас не принимает виджеты — «{STYLES[cur][0][2:]}» временно показывается '
                          'обычным текстом.']
    if LINK_MODE:
        lines += ['', 'Это ведомый шлюз: вид берётся из главного бота (⚙️ Настройки там).']
    if note:
        lines += ['', note]
    kb = [[btn(('✅ ' if k == cur else '') + t, f'sty:{k}') for k, (t, _) in STYLES.items()],
          [btn('👀 Посмотреть статус', 'status')], [btn('⬅️ Настройки', 'set')]]
    return '\n'.join(lines), kb


def handle_style(uid, data):
    k = data.split(':', 1)[1]
    if LINK_MODE:
        return scr_style(uid, 'Вид выбирается на главном боте — там и поменяйте.')
    if k in STYLES:
        with lock:
            state['admins'][str(uid)]['style'] = k
            save_state()
        if k in WIDGET_TPL:
            tg_rt.pop('widget_off', None)    # выбрали заново — попробовать сразу
        add_event(f'{admin_name(uid)} выбрал вид экранов «{STYLES[k][0][2:]}»')
    return scr_style(uid, f'Готово: {STYLES[k][0]}' if k in STYLES else 'Этого вида больше нет.')


# ---------------- сбои: что сломалось, почему и как восстановилось ----------------
# Когда VPN или mihomo перестают работать, бот открывает «сбой»: за 20–30 секунд проверяет все слои по порядку
# (интернет провайдера, DNS, часы, mihomo, маршрутизация, сам сервер, другие серверы, свой VPS, подписка, Telegram),
# пишет вывод «что сломалось и почему», сам пробует исправить то, что может, и ведёт одну карточку сбоя —
# её правит без звука. Когда всё заработало — карточка закрывается и приходит итог со звуком: что было, почему,
# как восстановилось и сколько длилось.
INC_HIST_MAX = 20
INC_EDIT_GAP = 5
MIHOMO_GOOD_CFG = '/etc/mihomo/config.yaml.good'
PROBE_GROUP = 'PROBE'
PROBE_PORT = 7894
PROBE_NAME = 'vpngw-probe'
inc_lock = threading.RLock()
inc_rt = {'diag': False, 'healed': {}, 'good_ts': 0, 'clock_ts': 0, 'mh_restarts': []}

LAYER_RU = {'net': 'Интернет провайдера', 'dns': 'DNS провайдера', 'clock': 'Часы шлюза', 'mihomo': 'mihomo',
            'route': 'Маршрутизация', 'server': 'Сервер', 'others': 'Другие серверы', 'vps': 'Свой VPS',
            'sub': 'Подписка', 'tg': 'Telegram'}


def lay(k, ok, t):
    return {'k': k, 'ok': ok, 't': t}


def svc_show(unit, props=('ActiveState', 'SubState', 'NRestarts', 'Result', 'ExecMainStartTimestampMonotonic')):
    try:
        out = run(['systemctl', 'show', unit, '-p', ','.join(props)], 10).stdout
        return dict(x.split('=', 1) for x in out.splitlines() if '=' in x)
    except Exception:
        return {}


def default_route():
    """(шлюз провайдера, интерфейс) из основной таблицы маршрутов."""
    try:
        m = re.search(r'default via (\S+) dev (\S+)', run(['ip', '-4', 'route', 'show', 'default'], 5).stdout)
        return (m.group(1), m.group(2)) if m else (None, None)
    except Exception:
        return None, None


def d_net():
    hosts = [('77.88.8.8', 53), ('1.1.1.1', 443), ('8.8.8.8', 443)]
    ok = [a for a, p in hosts if tcp_open(a, p, 3, 1)]
    if ok:
        return lay('net', True, 'есть (' + ', '.join(ok) + ' отвечают)')
    gw, dev = default_route()
    carrier = None
    if dev:
        try:
            carrier = open(f'/sys/class/net/{dev}/carrier').read().strip() == '1'
        except OSError:
            pass
    if dev and carrier is False:
        return lay('net', False, f'нет: на порту {dev} нет линка — кабель провайдера отключён или роутер выключен')
    if not gw:
        return lay('net', False, 'нет: в системе нет маршрута в интернет (адрес от провайдера не получен?)')
    rr = run(['ping', '-c', '2', '-W', '2', gw], 8)
    if rr.returncode != 0:
        return lay('net', False, f'нет: роутер/шлюз провайдера {gw} не отвечает')
    return lay('net', False, f'нет: до шлюза провайдера {gw} связь есть, дальше — нет (сбой у провайдера)')


def d_dns():
    res = {}

    def go():
        try:
            socket.getaddrinfo('ya.ru', 443)
            res['ok'] = True
        except Exception as e:
            res['err'] = str(e)
    t = threading.Thread(target=go, daemon=True)
    t.start()
    t.join(6)
    if res.get('ok'):
        return lay('dns', True, 'работает')
    return lay('dns', False, 'не отвечает' if 'err' not in res else 'не находит адреса: ' + res['err'][:80])


def clock_offset(need=1):
    """Насколько часы шлюза расходятся с точным временем, с (плюс — спешат). По заголовку Date надёжных
    сайтов напрямую, без VPN, только по HTTPS (подменить время по дороге нельзя). need=2 — нужны два сайта,
    согласные между собой в пределах 3 с (так проверяем перед тем, как самим выставить часы). None — не узнать."""
    import email.utils
    got = []
    for url in ('https://ya.ru/', 'https://1.1.1.1/', 'https://www.google.com/'):
        try:
            t0 = time.time()
            try:
                r = direct_opener.open(urllib.request.Request(url, method='HEAD',
                                                              headers={'User-Agent': 'curl/8.5'}), timeout=5)
                d = r.headers.get('Date')
                r.close()
            except urllib.error.HTTPError as e:
                d = e.headers.get('Date')
            t1 = time.time()
            if d and t1 - t0 < 4:
                srv = email.utils.parsedate_to_datetime(d).timestamp()
                got.append(round((t0 + t1) / 2 - srv - 0.5))
                if len(got) >= need and max(got) - min(got) <= 3:
                    return sorted(got)[len(got) // 2]
        except Exception:
            continue
    return None


def ntp_synced():
    try:
        return run(['timedatectl', 'show', '-p', 'NTPSynchronized', '--value'], 5).stdout.strip() == 'yes'
    except Exception:
        return None


def d_clock():
    off = clock_offset()
    syn = ntp_synced()
    if off is None:
        return lay('clock', None, 'не проверить (нет интернета)' + ('' if syn is None else
                                                                   ', синхронизация ' + ('есть' if syn else 'нет')))
    if abs(off) >= 30:
        return lay('clock', False, f'{"спешат" if off > 0 else "отстают"} на {fmt_dur(abs(off))} — защищённые '
                                   'соединения (REALITY, TLS) с таким расхождением не устанавливаются')
    return lay('clock', True, f'точные (расхождение {abs(off)} с)')


def d_mihomo():
    st = svc_show('mihomo')
    try:
        api('/version')
        api_ok = True
    except Exception:
        api_ok = False
    n = int(st.get('NRestarts') or 0)
    if st.get('ActiveState') == 'active' and api_ok:
        return lay('mihomo', True, 'работает' + (f' (перезапусков: {n})' if n else ''))
    if st.get('ActiveState') == 'active':
        return lay('mihomo', False, 'служба запущена, но не отвечает')
    why = journal_reason('mihomo')
    return lay('mihomo', False, f'не запущен ({st.get("ActiveState", "?")}/{st.get("SubState", "?")}'
                                + (f', перезапусков: {n}' if n else '') + ')' + (f': {why}' if why else ''))


def d_route():
    try:
        link = run(['ip', 'link', 'show', 'mihomo'], 5)
        rules = run(['ip', 'rule', 'show'], 5).stdout
        t100 = run(['ip', 'route', 'show', 'table', '100'], 5).stdout
    except Exception:
        return lay('route', None, 'не проверить')
    if link.returncode != 0:
        return lay('route', False, 'нет туннеля mihomo — трафик клиентов некуда отправить')
    if wg_live_ok() and 'lookup 100' not in rules:
        return lay('route', False, 'нет правила «трафик WireGuard → mihomo» (ip rule)')
    if 'lookup 100' in rules and 'mihomo' not in t100:
        return lay('route', False, 'в таблице 100 нет маршрута в туннель mihomo')
    return lay('route', True, 'трафик клиентов идёт в mihomo')


def wg_live_ok():
    try:
        return run(['ip', 'link', 'show', WG_IF], 5).returncode == 0
    except Exception:
        return False


def server_ep(name):
    """(адрес, порт) сервера подписки — из файла провайдера mihomo."""
    for sb in subs():
        nm = name
        if sb.get('prefix') and nm.startswith(sb['prefix']):
            nm = nm[len(sb['prefix']):]
        try:
            text = open(os.path.join(PROV_DIR, sb['id'] + '.yaml'), encoding='utf-8', errors='ignore').read()
        except Exception:
            continue
        if re.search(r'^proxies:', text, re.M):
            body = text.split('proxies:', 1)[1]
            for chunk in re.split(r'\n\s*-\s+(?=\{|name|["\']name)', '\n' + body):
                m = re.search(r'["\']?name["\']?\s*:\s*["\']?(.+?)["\']?\s*(?:,|\n|$)', chunk)
                if m and m.group(1).strip() == nm:
                    s = re.search(r'["\']?server["\']?\s*:\s*["\']?([A-Za-z0-9.:\[\]-]+)', chunk)
                    p = re.search(r'["\']?port["\']?\s*:\s*["\']?(\d+)', chunk)
                    if s:
                        return s.group(1).strip('[]'), int(p.group(1)) if p else 443
            continue
        raw = text.strip()
        if '://' not in raw:
            try:
                raw = base64.b64decode(raw + '=' * (-len(raw) % 4)).decode('utf-8', 'ignore')
            except Exception:
                continue
        for line in re.split(r'\s+', raw):
            r = link_server(line)
            if r and r[0] == nm and r[1]:
                try:
                    port = urllib.parse.urlsplit(line).port or 443
                except Exception:
                    port = 443
                return r[1], port
    return None, None


def vps_of(name):
    """Свой VPS, на котором стоит этот сервер (по подписке), или None."""
    pid = SRV_PROV.get(name)
    host = None
    for vid, x in vps_all().items():
        if pid and x.get('sub') == pid:
            return vid, x
        if host is None:
            host = server_ep(name)[0] or ''
        if host and x['host'] == host:
            return vid, x
    return None, None


def d_server(cur):
    host, port = server_ep(cur)
    tcp = tcp_open(host, port, 4, 1) if host else None
    ms = probe(cur, 1)
    tcp_t = '' if tcp is None else (f'порт {port} открыт' if tcp else f'порт {port} не открывается')
    if ms:
        return lay('server', True, f'{cur}: отвечает, {ms} мс'), {'tcp': tcp, 'ms': ms, 'host': host, 'port': port}
    return (lay('server', False, f'{cur}: VPN-соединение не устанавливается' + (f' ({tcp_t})' if tcp_t else '')),
            {'tcp': tcp, 'ms': 0, 'host': host, 'port': port})


def d_others(cur, n=5):
    import concurrent.futures as cf
    v = state.get('vpn') or {}
    try:
        lst = [p['name'] for p in servers() if p['name'] != cur and p['name'] not in v.get('excluded', [])]
    except Exception:
        return lay('others', None, 'список серверов недоступен'), []
    lst.sort(key=lambda nm: (not server_info(nm).get('alive', True), nm))
    lst = lst[:n]
    if not lst:
        return lay('others', None, 'других серверов нет'), []
    with cf.ThreadPoolExecutor(len(lst)) as ex:
        res = dict(zip(lst, ex.map(lambda nm: probe(nm, 1), lst)))
    ok = [nm for nm, ms in res.items() if ms]
    if ok:
        best = min(ok, key=lambda nm: res[nm])
        return lay('others', True, f'{len(ok)} из {len(lst)} отвечают (лучший {best}, {res[best]} мс)'), ok
    return lay('others', False, f'ни один из {len(lst)} не отвечает'), []


def socks_banner(host, port, timeout=8):
    """Подключиться к host:port через mihomo (группа PROBE → другой сервер) и прочитать приветствие.
    SSH здоровается первым, поэтому ответ означает: порт доступен оттуда, где стоит другой сервер."""
    s = socket.create_connection(('127.0.0.1', PROBE_PORT), 4)
    try:
        s.settimeout(timeout)
        s.sendall(b'\x05\x01\x00')
        if s.recv(2) != b'\x05\x00':
            return None
        try:
            addr = b'\x01' + socket.inet_aton(host)
        except OSError:
            addr = b'\x03' + bytes([len(host)]) + host.encode()
        s.sendall(b'\x05\x01\x00' + addr + int(port).to_bytes(2, 'big'))
        rep = s.recv(10)
        if len(rep) < 2 or rep[1] != 0:
            return False
        return s.recv(64).startswith(b'SSH-')
    except OSError:
        return False
    finally:
        s.close()


def reach_abroad(host, port, via):
    """Доступен ли host:port из-за границы: через другой сервер (группа PROBE в mihomo), а без неё —
    с другого своего VPS по SSH. True/False, None — проверить нечем."""
    if via and not (state.get('vpn') or {}).get('probe_off'):
        try:
            if PROBE_GROUP in (api('/proxies') or {}).get('proxies', {}):
                api(f'/proxies/{PROBE_GROUP}', 'PUT', {'name': via[0]})
                r = socks_banner(host, port)
                if r is not None:
                    return r
        except Exception as e:
            log('проверка через другой сервер:', e)
    if not re.fullmatch(r'[A-Za-z0-9.:-]{1,253}', str(host)) or not str(port).isdigit():
        return None                          # адрес уходит в команду на другом сервере — только безопасные символы
    for vid, x in vps_all().items():
        if x['host'] == host:
            continue
        try:
            rc, out, _ = ssh_exec(vs_conn(x), f"timeout 8 bash -c 'exec 3<>/dev/tcp/{host}/{int(port)}; "
                                              "head -c 4 <&3' 2>/dev/null", timeout=20)
            return out.startswith('SSH-')
        except Exception:
            continue
    return None


def d_vps(cur, srv, others):
    vid, x = vps_of(cur)
    if not x:
        return None, {}
    vs = vs_conn(x)
    info = {'vid': vid, 'name': vs_name(x)}
    try:
        rc, out, err = ssh_exec(vs, as_root(vs, 'systemctl is-active xray; cut -d. -f1 /proc/uptime'), timeout=15)
    except Exception as e:
        rc, out, err = 255, '', str(e)
    if rc == 0:
        xs, _, up = out.strip().partition('\n')
        info.update(ssh=True, xray=xs.strip(), up=int(up.strip() or 0) if up.strip().isdigit() else None)
        upt = f', включён {fmt_dur(info["up"])} назад' if info.get('up') is not None and info['up'] < 3600 else ''
        if xs.strip() != 'active':
            return lay('vps', False, f'{vs_name(x)}: сервер работает{upt}, но Xray остановлен ({xs.strip()})'), info
        if not srv.get('ms'):
            return lay('vps', False, f'{vs_name(x)}: сервер и Xray работают{upt}, но VPN-соединение из России '
                                     'не проходит — похоже на блокировку протокола или маски'), info
        return lay('vps', True, f'{vs_name(x)}: работает, Xray запущен{upt}'), info
    info['ssh'] = False
    ab = reach_abroad(x['host'], x['port'], others)
    info['abroad'] = ab
    if ab:
        return lay('vps', False, f'{vs_name(x)}: из России недоступен, а из-за границы отвечает — '
                                 'IP-адрес сервера заблокирован'), info
    if ab is False:
        return lay('vps', False, f'{vs_name(x)}: не отвечает ни из России, ни из-за границы — сервер выключен '
                                 'или завис (сбой у хостинга)'), info
    return lay('vps', False, f'{vs_name(x)}: не отвечает по SSH ({ssh_err(err)})'), info


def d_sub(cur):
    pid = SRV_PROV.get(cur)
    sb = sub_by_id(pid) if pid else None
    if not sb:
        return None
    try:
        si = (api(f'/providers/proxies/{pid}') or {}).get('subscriptionInfo') or {}
    except Exception:
        return lay('sub', None, f'«{sb.get("name") or pid}»: не проверить')
    nm = sb.get('name') or pid
    exp = si.get('Expire') or 0
    if exp and exp < time.time():
        return lay('sub', False, f'«{nm}»: срок закончился {time.strftime("%d.%m", time.localtime(exp))}')
    tot, used = si.get('Total') or 0, (si.get('Upload') or 0) + (si.get('Download') or 0)
    if tot and used >= tot:
        return lay('sub', False, f'«{nm}»: трафик исчерпан ({fmt_bytes(used)} из {fmt_bytes(tot)})')
    return lay('sub', True, f'«{nm}»: активна' + (f' до {time.strftime("%d.%m", time.localtime(exp))}' if exp else ''))


def d_tg():
    return lay('tg', bool(tg_reachable()), 'доступен' if tg_reachable() else 'недоступен — сообщения ждут в очереди')


def diagnose(cur=None):
    """Проверка всех слоёв параллельно, не дольше ~25 с. Возвращает (слои, данные о сервере)."""
    import concurrent.futures as cf
    if cur is None:
        try:
            cur = mode_and_current()[1]
        except Exception:
            cur = None
    with cf.ThreadPoolExecutor(8) as ex:
        f = {k: ex.submit(fn) for k, fn in (('net', d_net), ('dns', d_dns), ('clock', d_clock),
                                              ('mihomo', d_mihomo), ('route', d_route), ('tg', d_tg))}
        mih = f['mihomo'].result(timeout=30)
        srv, others, fs, fo, fsub = {}, [], None, None, None
        if cur and mih['ok']:
            fs = ex.submit(d_server, cur)
            fo = ex.submit(d_others, cur)
            fsub = ex.submit(d_sub, cur)
        L = {}
        for k, fu in f.items():
            try:
                L[k] = fu.result(timeout=30)
            except Exception as e:
                L[k] = lay(k, None, f'не проверить: {e}')
        if fs:
            try:
                L['server'], srv = fs.result(timeout=30)
            except Exception as e:
                L['server'] = lay('server', None, f'не проверить: {e}')
            try:
                L['others'], others = fo.result(timeout=30)
            except Exception as e:
                L['others'] = lay('others', None, f'не проверить: {e}')
            try:
                s = fsub.result(timeout=30)
                if s:
                    L['sub'] = s
            except Exception:
                pass
    vinfo = {}
    if cur and L.get('net', {}).get('ok') and (not srv.get('ms') or not mih['ok']):
        try:
            lv, vinfo = d_vps(cur, srv, others)
            if lv:
                L['vps'] = lv
        except Exception as e:
            log('проверка VPS:', e)
    order = ['net', 'dns', 'clock', 'mihomo', 'route', 'server', 'others', 'vps', 'sub', 'tg']
    return [L[k] for k in order if k in L], {'cur': cur, 'srv': srv, 'others': others, 'vps': vinfo}


def verdict(layers, data):
    """(что сломалось, почему, что делать — ключ действия) по результатам проверки."""
    L = {x['k']: x for x in layers}
    bad = lambda k: k in L and L[k]['ok'] is False
    cur = data.get('cur') or '?'
    if bad('net'):
        return 'нет интернета у шлюза', 'Интернет провайдера ' + L['net']['t'] + '.', None
    if bad('mihomo'):
        return 'mihomo не работает', 'mihomo ' + L['mihomo']['t'] + '.', 'mihomo'
    if bad('clock'):
        return 'часы шлюза сбились', 'Часы ' + L['clock']['t'] + '.', 'clock'
    if bad('route'):
        return 'сломана маршрутизация на шлюзе', L['route']['t'].capitalize() + '.', 'route'
    if bad('dns') and not bad('server'):
        return 'не работает DNS провайдера', 'Сайты по имени не находятся, хотя интернет есть.', None
    if bad('sub') and bad('server'):
        return 'закончилась подписка', 'Подписка ' + L['sub']['t'] + '.', None
    if bad('server'):
        if bad('vps'):
            xr = (data.get('vps') or {}).get('xray')
            return (f'не работает сервер {cur}', L['vps']['t'] + '.',
                    'xray' if (data['vps'].get('ssh') and xr and xr != 'active') else 'switch')
        if L.get('others', {}).get('ok'):
            return (f'не работает сервер {cur}', L['server']['t'] + '. Другие серверы при этом работают — '
                    'сбой у этого сервера, а не у шлюза.', 'switch')
        if bad('others'):
            tcp = (data.get('srv') or {}).get('tcp')
            why = ('Порты серверов открываются, а VPN-соединения обрываются — так выглядит блокировка VPN '
                   'провайдером (DPI).' if tcp else
                   'До серверов не доходят даже соединения — провайдер блокирует их адреса или сбой '
                   'маршрутизации у провайдера.')
            return 'не отвечает ни один VPN-сервер', why, 'restart'
        return f'не работает сервер {cur}', L['server']['t'] + '.', 'switch'
    return 'причина не найдена', 'Все проверки сейчас проходят — возможно, сбой уже прошёл сам.', None


# --- починка ---
def clock_fix():
    """Поправить часы: включить синхронизацию, при большом расхождении — выставить по точному времени."""
    run(['timedatectl', 'set-ntp', 'true'], 10)
    for cmd in (['chronyc', '-a', 'makestep'], ['systemctl', 'restart', 'systemd-timesyncd'],
                ['systemctl', 'restart', 'chrony']):
        if shutil.which(cmd[0]):
            run(cmd, 20)
    time.sleep(6)
    off = clock_offset()
    if off is not None and abs(off) >= 10:
        off = clock_offset(need=2)           # выставляем сами только если два сайта согласны
        if off is None or abs(off) < 10:
            return off
        run(['date', '-s', '@%d' % int(time.time() - off)], 10)
        off2 = clock_offset()
        return off2 if off2 is not None else off
    return off


def clock_tick():
    """Раз в 10 минут: часы не ушли? Ушли на 10 с и больше — поправить и сказать."""
    if time.time() - inc_rt['clock_ts'] < 600:
        return
    inc_rt['clock_ts'] = time.time()
    off = clock_offset()
    if off is None or abs(off) < 10:
        return
    after = clock_fix()
    add_event(f'Часы шлюза расходились на {off} с — исправлено' if after is not None and abs(after) < 10 else
              f'Часы шлюза расходятся на {off} с — исправить не удалось')
    if abs(off) >= 30 or after is None or abs(after) >= 10:
        ok = after is not None and abs(after) < 10
        notify('server', f'🕒 <b>Часы шлюза {"спешили" if off > 0 else "отставали"} на {fmt_dur(abs(off))}</b>\n'
                         + ('Исправил: синхронизация времени снова работает.' if ok else
                            'Исправить не удалось — проверьте синхронизацию времени: <code>timedatectl</code>')
                         + '\nС таким расхождением VPN-серверы (REALITY) могут не принимать соединения.', auto=ok)


def mihomo_cfg_ok(path):
    binary = shutil.which('mihomo') or '/usr/bin/mihomo'
    r = run([binary, '-d', GEO_DIR, '-f', path, '-t'], 120)
    out = (r.stdout + r.stderr).strip()
    line = next((x for x in reversed(out.splitlines()) if re.search(r'(?i)error|fatal|failed|parse', x)), out[-200:])
    return r.returncode == 0, re.sub(r'^.*?(level=\w+ )?msg=', '', line)[:200]


def good_cfg_tick(ok_now):
    """Конфиг, с которым mihomo 10 минут работает без сбоев, запоминаем как «последний рабочий»."""
    if not ok_now:
        inc_rt['good_ts'] = 0
        return
    if not inc_rt['good_ts']:
        inc_rt['good_ts'] = time.time()
        return
    if time.time() - inc_rt['good_ts'] < 600:
        return
    try:
        if os.path.exists(MIHOMO_GOOD_CFG) and os.path.getmtime(MIHOMO_GOOD_CFG) >= os.path.getmtime(MIHOMO_CFG):
            return
        shutil.copy2(MIHOMO_CFG, MIHOMO_GOOD_CFG)
        os.chmod(MIHOMO_GOOD_CFG, 0o600)
    except OSError:
        pass


def mihomo_heal(restart=True):
    """mihomo лежит или падает по кругу. Ошибка в настройках — вернуть последние рабочие; иначе — перезапуск.
    Возвращает текст «что сделал»."""
    ok, err = mihomo_cfg_ok(MIHOMO_CFG)
    if not ok:
        for src in (MIHOMO_GOOD_CFG, MIHOMO_BAK_CFG):
            if os.path.exists(src) and mihomo_cfg_ok(src)[0]:
                when = time.strftime('%d.%m %H:%M', time.localtime(os.path.getmtime(src)))
                shutil.copy2(MIHOMO_CFG, MIHOMO_CFG + '.broken')
                shutil.copy2(src, MIHOMO_CFG)
                run(['systemctl', 'reset-failed', 'mihomo'], 10)
                run(['systemctl', 'restart', 'mihomo'], 60)
                add_event(f'mihomo: ошибка в настройках ({err}) — возвращены рабочие от {when}')
                return (f'в настройках mihomo ошибка: «{err}». Вернул последние рабочие настройки от {when} '
                        f'(испорченные сохранены в {MIHOMO_CFG}.broken)')
        return f'в настройках mihomo ошибка: «{err}», а рабочей копии нет — нужна ручная правка'
    if not restart:
        return 'настройки mihomo в порядке — значит, дело не в них (смотрите причину выше и журнал: ' \
               'journalctl -u mihomo -n 80)'
    st = svc_show('mihomo')
    why = journal_reason('mihomo')
    run(['systemctl', 'reset-failed', 'mihomo'], 10)
    run(['systemctl', 'restart', 'mihomo'], 60)
    add_event('mihomo перезапущен ботом' + (f' ({why})' if why else ''))
    return 'перезапустил mihomo' + (f' (до этого: {why})' if why else '') + (
        f'; служба уже перезапускалась {times_ru(int(st.get("NRestarts") or 0))}' if (st.get('NRestarts') or '0') != '0' else '')


def xray_restart(vid):
    x = vps_all().get(vid)
    if not x:
        return None
    vs = vs_conn(x)
    rc, out, err = ssh_exec(vs, as_root(vs, 'systemctl restart xray; sleep 2; systemctl is-active xray; '
                                            'journalctl -u xray -n 5 -p err --no-pager -o cat | tail -1'), timeout=40)
    st, _, last = out.strip().partition('\n')
    if st.strip() == 'active':
        add_event(f'{vs_name(x)}: Xray был остановлен — перезапущен')
        return f'перезапустил Xray на {vs_name(x)}' + (f' (последняя ошибка: {last.strip()[:120]})' if last.strip() else '')
    return f'Xray на {vs_name(x)} не запускается: {(last or err).strip()[:160]}'


def mh_loop_tick():
    """mihomo падает и поднимается по кругу (systemd перезапускает) — даже если API иногда отвечает.
    3 перезапуска за 10 минут — разбираемся: ошибка в настройках → рабочие настройки; иначе — сказать почему."""
    n = int(svc_show('mihomo', ('NRestarts',)).get('NRestarts') or 0)
    prev = inc_rt.get('mh_n')
    inc_rt['mh_n'] = n
    if prev is None or n <= prev:
        return
    now = time.time()
    rs = [t for t in inc_rt['mh_restarts'] if now - t < 600] + [now] * (n - prev)
    inc_rt['mh_restarts'] = rs
    if len(rs) < 3 or now - inc_rt.get('mh_loop_ts', 0) < 1800:
        return
    inc_rt['mh_loop_ts'] = now
    inc_rt['mh_restarts'] = []
    why = journal_reason('mihomo')
    done = mihomo_heal(restart=False)
    add_event(f'mihomo падал {times_ru(len(rs))} за 10 минут' + (f': {why}' if why else ''))
    if inc():
        inc_ev(f'mihomo падал {times_ru(len(rs))} за 10 мин — {done}')
        return
    notify('dead', f'♻️ <b>mihomo падал {times_ru(len(rs))} за 10 минут</b>\n'
                   + (f'Причина: {h(why)}.\n' if why else '') + f'Что сделал: {h(done)}.'
                   + (f'\nПеред этим на шлюзе: {h(hist_before(now, 10))}.' if hist_before(now, 10) else ''),
           keep=True)


def times_ru(n):
    return f'{n} раза' if n % 10 in (2, 3, 4) and n % 100 not in (12, 13, 14) else f'{n} раз'


def auto_retest():
    """Попросить автовыбор сразу перепроверить серверы (а не ждать интервала) — быстрее уйдёт с мёртвого."""
    try:
        api(f'/group/{AUTO_GROUP}/delay?url={q(TEST_URL)}&timeout=5000', timeout=15)
    except Exception:
        pass


# --- карточка сбоя ---
def inc():
    return state.get('inc')


def inc_ev(text, ts=None):
    with inc_lock:
        i = inc()
        if not i:
            return
        i.setdefault('ev', []).append([ts or time.time(), text])
        del i['ev'][:-12]
        with lock:
            save_state()


def notify_targets(kind):
    with lock:
        return [int(uid) for uid, a in state['admins'].items()
                if a['notify'].get(kind, True) and (LINK_MODE or 'm' in gw_allowed(int(uid)))]


INC_QUIET = 180                   # тихий режим: короче 3 минут — чинит молча
INC_TITLE = {'vpn': 'VPN не работает', 'mihomo': 'mihomo не отвечает'}


def cut(s, n):
    s = str(s or '')
    return s if len(s) <= n else s[:n - 1].rstrip() + '…'


def inc_text(i, final=False):
    dur = (i.get('end') or time.time()) - i['ts']
    head = ('✅ <b>Сбой закрыт</b>' if final else f'🔴 <b>{h(INC_TITLE.get(i["kind"], "Сбой"))}</b>') + \
        f' · {fmt_dur(max(int(dur), 1))}'
    lines = [gw_prefix(head)]
    if not final:
        try:
            lines.append(chain_line(i))
        except Exception:
            pass
    if i.get('srv'):
        lines.append(f'Сервер: {h(i["srv"])}' + (f' ({MODE_RU.get(i.get("mode"), "")})' if i.get('mode') else ''))
    lines.append('')
    if i.get('layers'):
        lines.append(f'<b>Проверка</b> ({time.strftime("%H:%M:%S", time.localtime(i["diag_ts"]))}):')
        for x in i['layers']:
            mark = '✅' if x['ok'] else '❌' if x['ok'] is False else '▫️'
            t = x['t'] if x['ok'] is False else x['t'][:90]       # подробно — только то, что сломано
            lines.append(f'{mark} {LAYER_RU[x["k"]]}: {h(cut(t, 260))}')
        lines.append('')
    elif not final:
        lines += ['⏳ Проверяю интернет, часы, mihomo, серверы… до 30 секунд.', '']
    if i.get('cause'):
        lines.append(f'<b>Причина:</b> {h(i["cause"])}. {h(cut(i.get("why", ""), 500))}')
    for a in (i.get('acts') or [])[-3:]:
        lines.append(f'🔧 {h(cut(a, 300))}')
    if i.get('ev'):
        ev = i['ev'][-8:]
        lines += [''] + ([f'<i>…ещё {len(i["ev"]) - 8} событий раньше</i>'] if len(i['ev']) > 8 else []) + \
            [f'<code>{time.strftime("%H:%M:%S", time.localtime(t))}</code> {h(cut(x, 160))}' for t, x in ev]
    st = lambda x: 'ok' if x['ok'] else 'bad' if x['ok'] is False else ''
    title = INC_TITLE.get(i['kind'], 'Сбой')
    cause = i.get('cause') or title
    doc = mkdoc(f'Сбой закрыт · {fmt_dur(max(int(dur), 1))}' if final else f'Срочно · {fmt_dur(max(int(dur), 1))}',
                cause[:1].upper() + cause[1:], 'ok' if final else 'bad',
                i.get('why') or ('' if i.get('layers') else 'Проверяю интернет, часы, mihomo, серверы — до 30 секунд.'),
                [[LAYER_RU[x['k']], x['t'], st(x)] for x in i.get('layers') or []],
                '; '.join(i.get('acts') or []) or (time.strftime('%H:%M:%S ', time.localtime(i['ev'][-1][0])) +
                                                   i['ev'][-1][1] if i.get('ev') else ''))
    return styled('\n'.join(lines), doc)


def inc_cards(i, final=False):
    """Разослать/обновить карточку сбоя. Первая отправка — со звуком, правки — тихо (Telegram их не озвучивает)."""
    if quiet_on() and not i.get('loud') and not i.get('cards'):
        if final or time.time() - i['ts'] < INC_QUIET:
            i['edit_ts'] = time.time()
            with lock:
                save_state()
            return
    if not final and not i.get('loud'):
        i['loud'] = True
        mail_async('dead', plain(inc_text(i)))
    text = inc_text(i, final)
    kb = [[btn('✔️ Понятно', 'ok'), btn('🩺 Подробнее', 'ninc')]] if final else \
        [[btn('🔄 Проверить ещё раз', 'incre'), btn('🏠 Меню', 'nmenu')]]
    cards = i.setdefault('cards', {})
    for uid in notify_targets('dead'):
        mid = cards.get(str(uid))
        if mid:
            edit(uid, mid, text, kb)
        elif not final:
            r = raw_send(uid, text, kb, ttl_kind='keep')
            if r:                             # не ушла (нет связи) — не копим версии карточки: итог встанет в очередь
                cards[str(uid)] = r['message_id']
    i['edit_ts'] = time.time()
    with lock:
        save_state()


def inc_open(kind, cur=None, mode=None):
    with inc_lock:
        i = inc()
        if i:
            if kind == 'mihomo' and i['kind'] != 'mihomo':
                i['kind'] = 'mihomo'
                inc_ev('mihomo перестал отвечать')
                threading.Thread(target=inc_run, daemon=True).start()
            return i
        i = {'id': int(time.time()), 'kind': kind, 'ts': time.time(), 'srv': cur, 'mode': mode, 'ev': [],
             'acts': [], 'cards': {}}
        with lock:
            state['inc'] = i
            save_state()
        i['ev'].append([time.time(), INC_TITLE[kind]])
        add_event(INC_TITLE[kind] + (f' ({cur})' if cur else ''))
    threading.Thread(target=box_inc_run, args=(i,), daemon=True).start()
    return i


def inc_run(first=True):
    """Проверка всех слоёв → причина → починка, что можно починить сам → карточка."""
    if inc_rt['diag']:
        return
    inc_rt['diag'] = True
    try:
        i = inc()
        if not i:
            return
        if first and not i.get('cards'):
            inc_cards(i)                       # карточка «проверяю…» уходит сразу
        layers, data = diagnose(i.get('srv'))
        i = inc()
        if not i:
            return
        i['layers'], i['diag_ts'], i['data'] = layers, time.time(), {'vps': data.get('vps'), 'srv': data.get('srv')}
        cause, why, act = verdict(layers, data)
        if cause != i.get('cause'):
            inc_ev('причина: ' + cause)
        i['cause'], i['why'] = cause, why
        done = inc_heal(i, act, data)
        if done:
            i['acts'].append(done)
            inc_ev(done)
        inc_cards(i)
    except Exception:
        log('проверка сбоя:', traceback.format_exc())
    finally:
        inc_rt['diag'] = False


def inc_heal(i, act, data):
    """Одно и то же действие — не чаще раза в 5 минут за сбой."""
    if not act:
        return None
    last = inc_rt['healed'].get((i['id'], act), 0)
    if time.time() - last < 300:
        return None
    inc_rt['healed'][(i['id'], act)] = time.time()
    if act == 'mihomo':
        return mihomo_heal()
    if act == 'clock':
        off = clock_fix()
        return ('поправил часы' if off is not None and abs(off) < 10 else 'часы поправить не удалось')
    if act == 'route':
        run(['systemctl', 'restart', 'mihomo'], 60)
        return 'перезапустил mihomo, чтобы восстановить маршруты'
    if act == 'xray':
        return xray_restart((data.get('vps') or {}).get('vid'))
    if act == 'switch':
        mode = i.get('mode')
        if mode == 'auto':
            auto_retest()
            return 'попросил автовыбор сразу перепроверить серверы'
        return None                            # ручной выбор снимет наблюдатель (fallback_to_auto)
    if act == 'restart' and time.time() - i['ts'] > 180:
        run(['systemctl', 'restart', 'mihomo'], 60)
        return 'перезапустил mihomo (вдруг дело в нём)'
    inc_rt['healed'].pop((i['id'], act), None)  # рано — попробуем на следующей проверке
    return None


def inc_tick():
    """Пока сбой открыт: раз в минуту перепроверять и править карточку."""
    i = inc()
    if i and time.time() - (i.get('diag_ts') or i['ts']) >= 60 and not inc_rt['diag']:
        threading.Thread(target=inc_run, args=(False,), daemon=True).start()


def vps_postmortem(i):
    """После сбоя своего VPS — что было на нём: перезагрузка (штатная или нет), нехватка памяти, падения Xray."""
    vid = ((i.get('data') or {}).get('vps') or {}).get('vid')
    x = vps_all().get(vid) if vid else None
    if not x:
        return ''
    try:
        st = vs_call(vs_conn(x), 'postmortem', {'SINCE': int(i['ts']) - 600}, timeout=60)
    except Exception as e:
        return f'Что было на {vs_name(x)}, узнать не удалось: {e}.'
    out = []
    boot = int(st.get('BOOT') or 0)
    if boot and boot > i['ts'] - 900:
        clean = st.get('CLEAN')
        out.append(f'{vs_name(x)} перезагрузился в {time.strftime("%H:%M", time.localtime(boot))}' +
                   {'yes': ' (штатно — перезагрузку запустили на сервере)',
                    'no': ' аварийно — без штатного выключения: сбой питания или зависание у хостинга'}.get(clean, ''))
    if st.get('OOM'):
        out.append(f'на {vs_name(x)} не хватило памяти — ядро остановило: {st["OOM"]}')
    n = int(st.get('XRESTARTS') or 0)
    if n:
        out.append(f'Xray падал {times_ru(n)}' + (f': {st["XERR"]}' if st.get('XERR') else ''))
    pts = []
    for p in (st.get('HIST') or '').split(';'):
        try:
            t, c, m, la = p.split(',')
            pts.append({'t': int(t), 'c': int(c) if c.isdigit() else None, 'm': int(m), 'l': float(la)})
        except ValueError:
            continue
    if pts:
        c = [p['c'] for p in pts if p['c'] is not None]
        m = [p['m'] for p in pts]
        out.append(f'нагрузка на {vs_name(x)} перед сбоем: процессор до {max(c) if c else "?"} %, '
                   f'память {m[0]} % → {m[-1]} %')
    return '; '.join(out)


def inc_close():
    with inc_lock:
        i = inc()
        if not i or i.get('closing'):
            return
        i['closing'] = True
    try:
        i['end'] = time.time()
        try:
            cur = mode_and_current()[1]
        except Exception:
            cur = None
        if i.get('acts'):
            how = i['acts'][-1]
        elif cur and i.get('srv') and cur != i['srv']:
            how = f'шлюз переключился на {cur}'
        elif any(x['k'] == 'net' and x['ok'] is False for x in i.get('layers') or []):
            how = 'интернет у провайдера вернулся'
        elif i.get('cause'):
            how = 'восстановилось само, без вмешательства'
        else:
            how = 'восстановилось само до того, как проверка закончилась'
        pm = ''
        if (i.get('data') or {}).get('vps'):
            pm = vps_postmortem(i)
        inc_ev('VPN снова работает' + (f' через {cur}' if cur else ''))
        inc_cards(i, final=True)
        dur = fmt_dur(max(int(i['end'] - i['ts']), 1))
        lines = [f'🟢 <b>VPN снова работает</b> · простой {dur}',
                 f'<b>Что случилось:</b> {h(i.get("cause") or INC_TITLE.get(i["kind"], "сбой"))}.']
        if i.get('why'):
            lines.append(f'<b>Почему:</b> {h(i["why"])}')
        lines.append(f'<b>Как восстановилось:</b> {h(how)}.')
        if pm:
            lines.append(f'<b>На сервере:</b> {h(pm)}.')
        pre = hist_before(i['ts'], 10)
        if pre and any(x['k'] == 'mihomo' and x['ok'] is False for x in i.get('layers') or []):
            lines.append(f'Шлюз перед сбоем: {h(pre)}.')
        text = styled('\n'.join(lines), mkdoc(
            'Итоги', f'VPN снова работает · простой {dur}', 'ok', i.get('why') or '',
            [['Что случилось', i.get('cause') or INC_TITLE.get(i['kind'], 'сбой'), 'bad'],
             ['Как восстановилось', how, 'ok'], ['Простой', dur, '']] + ([['На сервере', pm, '']] if pm else []),
            f'Шлюз перед сбоем: {pre}' if pre else ''))
        rec = {k: i.get(k) for k in ('id', 'kind', 'ts', 'end', 'srv', 'cause', 'why', 'acts', 'ev', 'layers')}
        rec['how'], rec['pm'] = how, pm
        with lock:
            state.setdefault('inc_hist', []).insert(0, rec)
            del state['inc_hist'][INC_HIST_MAX:]
            state.pop('inc', None)
            save_state()
        box_inc_end(rec)
        add_event(f'Сбой закрыт за {dur}: {i.get("cause") or "?"}')
        notify('dead', text, keep=False, auto=not i.get('loud') and i['end'] - i['ts'] < INC_QUIET)
    except Exception:
        log('закрытие сбоя:', traceback.format_exc())
        with lock:
            state.pop('inc', None)
            save_state()


def switch_reason(prev, cur):
    """Почему автовыбор ушёл с prev на cur — по замерам mihomo."""
    p, c = server_info(prev), server_info(cur)
    dp = delay_of(p) if p.get('history') else None
    dc = delay_of(c) if c.get('history') else None
    b = svc_bad.get(prev)
    if b and svc_is_bad(prev):
        return f'{prev} {b["why"]}'
    if p and (not p.get('alive', True) or dp == 0):
        return f'{prev} перестал отвечать'
    if dp and dc and dp > dc:
        return f'{cur} быстрее: {dc} мс против {dp} мс у {prev}'
    return 'автовыбор счёл его лучшим по последнему замеру'


def card_press(cq, data):
    """Кнопки под карточкой сбоя: карточка остаётся карточкой, а не превращается в экран меню."""
    chat = cq['message']['chat']['id']
    if data == 'incre':
        if inc() and not inc_rt['diag']:
            threading.Thread(target=inc_run, args=(False,), daemon=True).start()
        return
    t, kb = handle_inc(cq['from']['id'], 'inc:d0', chat, None)
    send(chat, t, kb)


def handle_inc(uid, data, chat, mid):
    act = data.split(':', 1)[1] if ':' in data else ''
    if act == 'now' and mid:
        edit(chat, mid, '🧪 Проверяю интернет, DNS, часы, mihomo, маршруты, серверы, подписку… до 30 секунд.')
    return scr_inc(uid, data)


def scr_inc(uid, data=''):
    act = data.split(':', 1)[1] if ':' in data else ''
    if act == 're':
        if not inc():
            return '✅ Сбоя сейчас нет — всё работает.', [[btn('📜 Сбои', 'inc'), btn('🏠 Меню', 'menu')]]
        inc_run(False)
        i = inc()
        return (inc_text(i) if i else '✅ Пока проверял, всё заработало.'), \
            [[btn('🔄 Проверить ещё раз', 'inc:re'), btn('🏠 Меню', 'menu')]]
    hist = state.get('inc_hist') or []
    if act.startswith('d'):
        try:
            r = hist[int(act[1:])]
        except (ValueError, IndexError):
            return scr_inc(uid, '')
        lines = [f'🩺 <b>Сбой {time.strftime("%d.%m %H:%M", time.localtime(r["ts"]))}</b> · '
                 f'{fmt_dur(max(int((r.get("end") or r["ts"]) - r["ts"]), 1))}', '',
                 f'<b>Что случилось:</b> {h(r.get("cause") or "?")}.']
        if r.get('why'):
            lines.append(f'<b>Почему:</b> {h(r["why"])}')
        lines.append(f'<b>Как восстановилось:</b> {h(r.get("how") or "?")}.')
        if r.get('pm'):
            lines.append(f'<b>На сервере:</b> {h(r["pm"])}.')
        if r.get('layers'):
            lines += [''] + [f'{"✅" if x["ok"] else "❌" if x["ok"] is False else "▫️"} {LAYER_RU[x["k"]]}: '
                             f'{h(x["t"])}' for x in r['layers']]
        if r.get('ev'):
            lines += [''] + [f'<code>{time.strftime("%H:%M:%S", time.localtime(t))}</code> {h(x)}'
                             for t, x in r['ev']]
        kb = [[btn('📸 Снимок в момент сбоя', f'box:v{int(r["id"])}')]] if r.get('id') in box_ids() else []
        return '\n'.join(lines), kb + [[btn('⬅️ Все сбои', 'inc'), btn('🏠 Меню', 'menu')]]
    lines = ['🩺 <b>Что случалось</b>', '']
    i = inc()
    if i:
        lines += [f'🔴 Сейчас: {h(INC_TITLE.get(i["kind"], "сбой"))}, {fmt_dur(int(time.time() - i["ts"]))}'
                  + (f' — {h(i["cause"])}' if i.get('cause') else ''), '']
    if not hist:
        lines.append('Сбоев не было.' if not i else '')
    kb = []
    for n, r in enumerate(hist[:10]):
        d = fmt_dur(max(int((r.get('end') or r['ts']) - r['ts']), 1))
        lines.append(f'{time.strftime("%d.%m %H:%M", time.localtime(r["ts"]))} · {d} — {h(r.get("cause") or "?")}')
        kb.append([btn(f'{time.strftime("%d.%m %H:%M", time.localtime(r["ts"]))} · {r.get("cause") or "?"}'[:60],
                       f'inc:d{n}')])
    kb.append(([btn('🔄 Проверить сейчас', 'inc:re')] if i else [btn('🧪 Проверить всё сейчас', 'inc:now')]))
    kb.append([btn('⬅️ Самодиагностика', 'diag'), btn('🏠 Меню', 'menu')])
    if act == 'now':
        layers, d = diagnose()
        cause, why, _ = verdict(layers, d)
        lines = ['🧪 <b>Проверка всех слоёв</b>', ''] + [
            f'{"✅" if x["ok"] else "❌" if x["ok"] is False else "▫️"} {LAYER_RU[x["k"]]}: {h(x["t"])}'
            for x in layers] + ['', f'<b>Итог:</b> {h(cause if cause != "причина не найдена" else "всё в порядке")}.']
        if cause != 'причина не найдена':
            lines.append(h(why))
        kb = [[btn('🔁 Ещё раз', 'inc:now'), btn('⬅️ Сбои', 'inc')]]
    return '\n'.join(lines), kb


# ---------------- надёжность: сторож зависания, «признаки жизни», очередь уведомлений ----------------
# Бот раз в 30 с сообщает systemd «я жив» (WATCHDOG=1), но только если его главные циклы действительно крутятся.
# Завис цикл — сообщения прекращаются, systemd через WD_SEC перезапускает бота. Файл признаков жизни (HB_FILE)
# пишется туда же: после запуска по нему видно, было ли выключение штатным, падал ли бот, что висело.
HB_FILE = '/var/lib/vpnbot/hb.json'
WD_DROPIN = '/etc/systemd/system/vpnbot.service.d/watchdog.conf'
WD_SEC = 180
BEAT_MAX = {'poll': 300, 'watcher': 900}        # сколько секунд цикл может не отмечаться, прежде чем считать его зависшим
OUTBOX_MAX = 40
beats = {}
wd_rt = {'stale_logged': False}


def beat(name):
    beats[name] = time.time()


# Сокет сторожа systemd забираем из окружения: иначе его наследуют все команды, которые запускает бот, и некоторые
# сами шлют systemd «я жив» — systemd их отклоняет и пишет в журнал «Got notification message from PID …» дважды в минуту.
NOTIFY_SOCKET = os.environ.pop('NOTIFY_SOCKET', '')


def sd_notify(msg):
    addr = NOTIFY_SOCKET
    if not addr:
        return False
    if addr.startswith('@'):
        addr = '\0' + addr[1:]
    try:
        s = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
        try:
            s.connect(addr)
            s.sendall(msg.encode())
        finally:
            s.close()
        return True
    except OSError:
        return False


BOOT = boot_id()


def hb_read():
    try:
        return json.load(open(HB_FILE, encoding='utf-8'))
    except Exception:
        return {}


def hb_write(**kw):
    try:
        os.makedirs(os.path.dirname(HB_FILE), exist_ok=True)
        tmp = HB_FILE + '.tmp'
        with open(tmp, 'w', encoding='utf-8') as f:
            json.dump(kw, f)
        os.replace(tmp, HB_FILE)
    except Exception:
        pass


def wd_setup():
    """Сторож systemd для бота. Включается со следующего запуска; откат версии в установщике его убирает."""
    want = f'[Service]\nWatchdogSec={WD_SEC}\nNotifyAccess=main\n'
    try:
        if open(WD_DROPIN).read() == want:
            return
    except OSError:
        pass
    try:
        os.makedirs(os.path.dirname(WD_DROPIN), exist_ok=True)
        with open(WD_DROPIN, 'w') as f:
            f.write(want)
        run(['systemctl', 'daemon-reload'], 30)
        add_event('Включён сторож зависания бота (действует со следующего перезапуска)')
    except Exception as e:
        log('сторож systemd:', e)


def wd_loop():
    while True:
        now = time.time()
        stale = [k for k, t in beats.items() if now - t > BEAT_MAX.get(k, 600)]
        hb_write(t=now, boot=BOOT, pid=os.getpid(), clean=False, stale=stale, ver=BOT_VERSION)
        if not stale:
            sd_notify('WATCHDOG=1')
            wd_rt['stale_logged'] = False
        elif not wd_rt['stale_logged']:
            wd_rt['stale_logged'] = True
            log('завис цикл:', stale, '— systemd перезапустит бота')
        time.sleep(30)


def on_term(*_):
    hb_write(t=time.time(), boot=BOOT, pid=os.getpid(), clean=True, stale=[], ver=BOT_VERSION)
    os._exit(0)


def journal_reason(unit, lines=80):
    """Почему служба остановилась в прошлый раз — по журналу systemd: сторож, падение, нехватка памяти."""
    try:
        out = run(['journalctl', '-u', unit, '-n', str(lines), '--no-pager', '-o', 'cat'], 15).stdout
    except Exception:
        return ''
    found = ''
    for line in out.splitlines():
        if 'Watchdog timeout' in line:
            found = 'сторож: бот не отвечал и был перезапущен'
        elif 'oom-kill' in line or 'out-of-memory' in line.lower():
            found = 'ядро остановило процесс из-за нехватки памяти'
        elif re.search(r'Main process exited, code=(killed|dumped|exited)', line):
            found = found or line.split(': ', 1)[-1][:160]
        elif re.match(r'^\w*(Error|Exception)\b', line):
            found = line[:160]
    return found


def crash_report(prev):
    """После запуска: прошлый раз бот или весь сервер остановились не штатно? Если да — что известно о причине."""
    if not prev or prev.get('clean') or not prev.get('t'):
        return None
    last = prev['t']
    if prev.get('boot') and prev['boot'] != BOOT:
        try:
            up = float(open('/proc/uptime').read().split()[0])
        except Exception:
            up = 0
        started = time.time() - up
        gap = max(0, started - last)
        lines = ['⚡ <b>Сервер выключался аварийно</b>',
                 f'Последний признак жизни: {time.strftime("%d.%m %H:%M:%S", time.localtime(last))}, '
                 f'включился в {time.strftime("%H:%M:%S", time.localtime(started))}'
                 + (f' — не работал {fmt_dur(gap)}.' if gap >= 60 else '.'),
                 'Штатного выключения не было: пропало питание, сервер завис или его сбросили кнопкой.']
        pre = hist_before(last)
        if pre:
            lines.append('Перед этим: ' + pre)
        if prev.get('stale'):
            lines.append('Перед выключением бот уже не отвечал: ' + ', '.join(prev['stale']) + '.')
        return '\n'.join(lines)
    why = 'сторож: завис ' + ', '.join(prev['stale']) if prev.get('stale') else journal_reason('vpnbot')
    return ('♻️ <b>Бот перезапускался аварийно</b>\n'
            f'Последний признак жизни: {time.strftime("%d.%m %H:%M:%S", time.localtime(last))}.\n'
            + (f'Причина: {h(why)}.' if why else 'Причина в журнале не найдена: <code>journalctl -u vpnbot -n 80</code>')
            + '\nБот поднялся сам, VPN это не затрагивало.')


def tg_reachable():
    if LINK_MODE:
        return bool(link_cli.get('up'))
    return not tg_rt.get('down') and time.time() - tg_rt.get('net_err', 0) > 60


def outbox_add(uid, kind, text):
    """Не удалось отправить из-за сети — сохраняем; придёт, когда связь вернётся (а не потеряется)."""
    if tg_reachable():
        return                            # Telegram доступен, но не принял (бот заблокирован и т. п.) — не копим
    with lock:
        ob = state.setdefault('outbox', [])
        if any(x['u'] == uid and x['x'] == text for x in ob):
            return
        # длинное — без разметки: обрезанный HTML Telegram отклонил бы, и очередь встала бы
        ob.append({'u': uid, 'k': kind, 't': time.time(), 'x': text if len(text) <= 3000 else h(plain(text)[:2900]) + '…'})
        del ob[:-OUTBOX_MAX]
        save_state()


outbox_lock = threading.Lock()


def outbox_flush():
    if not state.get('outbox') or not tg_reachable() or not outbox_lock.acquire(blocking=False):
        return
    try:
        with lock:                        # старше 2 суток или для того, кто уже не админ, — не досылаем
            state['outbox'] = [x for x in state.get('outbox') or []
                               if time.time() - x['t'] < 2 * 86400 and str(x['u']) in state['admins']]
            items = list(state['outbox'])
        per = {}
        for x in items:
            per.setdefault(x['u'], []).append(x)
        done = []
        for uid, lst in per.items():
            first, lastt = lst[0]['t'], lst[-1]['t']
            head = ('📬 <b>Пока не было связи, случилось вот что</b>\n'
                    f'<i>с {time.strftime("%d.%m %H:%M", time.localtime(first))} '
                    f'по {time.strftime("%H:%M", time.localtime(lastt))}</i>')
            body = '\n\n'.join(f'<i>{time.strftime("%H:%M:%S", time.localtime(x["t"]))}</i>\n{x["x"]}' for x in lst)
            if len(lst) > 3 or len(head) + len(body) > 3900:      # длинное — по строке на событие, без обрезки тегов
                rows = [f'• <i>{time.strftime("%H:%M", time.localtime(x["t"]))}</i> '
                        f'{h(plain(x["x"]).splitlines()[0][:120])}' for x in lst]
                while len(rows) > 1 and len(head) + sum(len(r) + 1 for r in rows) > 3800:
                    rows.pop(0)
                body = ('' if len(rows) == len(lst) else f'…и ещё {len(lst) - len(rows)} раньше\n') + '\n'.join(rows)
            ok = raw_send(uid, head + '\n\n' + body,
                          [[btn('✔️ Понятно', 'ok'), btn('🏠 Меню', 'nmenu')]], ttl_kind='keep')
            if ok:
                done += lst
            elif not tg_reachable():
                break                     # связь снова пропала — дошлём потом
            else:
                done += lst               # Telegram отказал этому админу (заблокировал бота) — не держим очередь
        if done:
            with lock:
                state['outbox'] = [x for x in state.get('outbox') or [] if x not in done]
                save_state()
    finally:
        outbox_lock.release()


def main():
    global LINK_MODE, OWNER, GW_NAME
    hb_prev = hb_read()
    hist_load()
    week_load()
    signal.signal(signal.SIGTERM, on_term)
    beat('watcher')
    threading.Thread(target=wd_loop, daemon=True).start()
    load_state()
    state_rt['crash'] = hb_prev
    if os.path.exists(RESTORED_FILE):
        restore_cleanup()
    cfg = gw_startup_migrate()
    if cfg:
        LINK_MODE = True
        OWNER = int(cfg.get('owner') or OWNER)
        GW_NAME = cfg.get('name') or GW_NAME
    ui_load()
    email_cfg()
    try:
        wg_state()
    except Exception as e:
        log('WireGuard будет прочитан позже:', e)
    try:                                          # AmneziaWG включён, а файла нет (восстановление на новом сервере)
        if awg_on() and not os.path.exists(AWG_CONF) and awg_installed():
            awg_write(restart=True)
    except Exception as e:
        log('AmneziaWG:', e)
    try:
        vpn()
    except Exception as e:
        log('настройки VPN будут прочитаны позже:', e)
    if not LINK_MODE:
        keys = f'{LINK_HOME}/.ssh/authorized_keys'
        try:                                      # главный (или самостоятельный) шлюз чужих ключей не принимает
            if os.path.getsize(keys):
                open(keys, 'w').close()
        except OSError:
            pass
        threading.Thread(target=gw_tick, daemon=True).start()
    tg('setMyCommands', commands=[
        {'command': 'start', 'description': 'Главное меню'},
        {'command': 'status', 'description': 'Статус шлюза'},
        {'command': 'servers', 'description': 'Выбор сервера'},
        {'command': 'traffic', 'description': 'Трафик'},
        {'command': 'speed', 'description': 'Тест скорости'},
        {'command': 'server', 'description': 'Состояние сервера'},
        {'command': 'log', 'description': 'Журнал событий'},
        {'command': 'site', 'description': 'Куда идёт сайт: /site youtube.com'},
    ])
    threading.Thread(target=watcher, daemon=True).start()
    threading.Thread(target=hist_loop, daemon=True).start()
    threading.Thread(target=vless_loop, daemon=True).start()
    threading.Thread(target=svcmon_loop, daemon=True).start()
    threading.Thread(target=block_loop, daemon=True).start()
    threading.Thread(target=node_bk_loop, daemon=True).start()
    threading.Thread(target=exam_loop, daemon=True).start()
    threading.Thread(target=awg_heal_loop, daemon=True).start()
    threading.Thread(target=panel_loop, daemon=True).start()
    wd_setup()
    threading.Thread(target=fmt_autoapply, daemon=True).start()
    threading.Thread(target=health_loop, daemon=True).start()
    threading.Thread(target=queue_upgrade, daemon=True).start()
    threading.Thread(target=zt_startup, daemon=True).start()
    threading.Thread(target=maint_loop, daemon=True).start()
    threading.Thread(target=cli_server, daemon=True).start()
    try:
        upd_guard_start()
    except Exception:
        log('страховка обновления:', traceback.format_exc())
    mptcp_off()
    try:
        mlkem_migrate()
    except Exception:
        log('mlkem_migrate:', traceback.format_exc())
    c = vpsm()
    if not c.get('minver_fix'):       # «плохие» версии Xray 2.3 — на деле не хватало minClientVer: забываем
        with lock:
            c.pop('bad_ver', None)
            c['minver_fix'] = 1
            save_state()
    if LINK_MODE:
        touch_alive()
        try:
            ensure_link_user(cfg.get('main_pub', ''))     # после восстановления из копии пользователя может не быть
        except Exception as e:
            log('связь с главным:', e)
        threading.Thread(target=link_listener, daemon=True).start()
        threading.Thread(target=link_heartbeat, daemon=True).start()
        threading.Thread(target=startup_reports, daemon=True).start()
        add_event('Бот запущен (ведомый шлюз)')
        log('бот запущен как ведомый шлюз, ждёт главного', cfg.get('bot', ''))
        while True:
            time.sleep(3600)
    threading.Thread(target=startup_reports, daemon=True).start()     # отчёт о сбое ждёт до 45 с — не держим опрос
    add_event('Бот запущен')
    log('бот запущен, владелец', OWNER)
    offset = None
    while True:
        beat('poll')
        params = {'timeout': 25, 'allowed_updates': ['message', 'callback_query']}
        if offset:
            params['offset'] = offset
        res = tg('getUpdates', _timeout=35, **params)
        tg_watch(res is not None)
        if res is None:
            time.sleep(3)
            continue
        try:
            os.makedirs(os.path.dirname(ALIVE_FILE), exist_ok=True)
            with open(ALIVE_FILE, 'w') as f:
                f.write(str(time.time()))
        except Exception:
            pass
        for u in res:
            offset = u['update_id'] + 1
            threading.Thread(target=dispatch, args=(u, upd_ticket(u)), daemon=True).start()


def cli():
    # служебные команды для установщика: не требуют токена бота
    a = sys.argv[1:]
    if a[0] == '--render' and len(a) == 4:       # --render базовый.yaml параметры.json итог.yaml
        P = json.load(open(a[2], encoding='utf-8'))
        v = {'interval': P['interval'], 'tolerance': P['tolerance'], 'excluded': P['excluded'],
             'routing': P['routing'], 'rules_direct': P.get('rules_direct', []), 'rules_proxy': P.get('rules_proxy', [])}
        load_state()
        old = state.get('vpn') or {}
        v['rules_direct'] = P.get('rules_direct', old.get('rules_direct', []))
        v['rules_proxy'] = P.get('rules_proxy', old.get('rules_proxy', []))
        v['list_svc'] = old.get('list_svc', list(LIST_DEFAULT))
        state['subs'] = P['subs']
        ids = {x['id'] for x in P['subs']}
        v['svc'] = {k: x for k, x in (old.get('svc') or {}).items() if x in ids and k in SERVICES}
        v['probe_off'] = True     # установщик собирает без входа диагностики; бот добавит его сам, проверив mihomo -t
        out = render_config(open(a[1], encoding='utf-8').read(), v)
        with open(a[3], 'w', encoding='utf-8') as f:
            f.write(out)
        os.chmod(a[3], 0o600)
    elif a[0] == '--seed-vpn' and len(a) == 2:   # записать выбранные при установке настройки в состояние
        load_state()
        P = json.load(open(a[1], encoding='utf-8'))
        old = state.get('vpn') or {}
        v = {'mode': P['mode'], 'interval': P['interval'], 'tolerance': P['tolerance'], 'excluded': P['excluded'],
             'priority': old.get('priority', []), 'manual': False, 'routing': P['routing'],
             'rules_direct': old.get('rules_direct', []), 'rules_proxy': old.get('rules_proxy', []),
             'list_svc': old.get('list_svc', list(LIST_DEFAULT))}
        state['subs'] = P['subs']
        ids = {x['id'] for x in P['subs']}
        v['svc'] = {k: x for k, x in (old.get('svc') or {}).items() if x in ids and k in SERVICES}
        v['applied'] = dict(snapshot(v), mode=v['mode'])
        state['vpn'] = v
        save_state()
    elif a[0] == '--vps-deploy':                  # развернуть свой VLESS-сервер из установщика (JSON в stdin)
        sys.exit(vs_deploy_cli())
    elif a[0] == '--subs':                        # текущие подписки (для установщика)
        load_state()
        print(json.dumps(subs(), ensure_ascii=False))
    elif a[0] == '--vpn':                         # текущие настройки переключения (для установщика)
        load_state()
        print(json.dumps(state.get('vpn') or {}, ensure_ascii=False))
    elif a[0] == '--unlink':                     # ведомый шлюз снова работает со своим ботом
        load_state()
        if not state.get('link'):
            print('Этот шлюз и так работает со своим ботом.')
        else:
            link_off('отключён командой --unlink')
            print('Готово: шлюз отключён от главного бота, его собственный бот перезапускается.')
    elif a[0] == '--mark-applied':               # после восстановления: конфиг mihomo собран из текущих настроек
        load_state()
        v = state.get('vpn')
        if v:
            v['applied'] = dict(snapshot(vpn_migrate(v)), mode=v['mode'])
            save_state()
    elif a[0] == '--mt-check' and len(a) == 5:  # --mt-check вывод.txt подсеть(10.10.10) порт IP-сервера (для установщика)
        info = mt_parse(open(a[1], encoding='utf-8', errors='ignore').read())
        tunnel = ipaddress.ip_network(f'{a[2]}.0/24')
        nets = [str(x.network) for x, _ in info['addrs']]
        used = set(info['ports'])
        port = int(a[3])
        free_port = port
        while free_port in used:
            free_port += 10
        print(json.dumps({
            'addrs': len(info['addrs']), 'wg': len(info['ports']),
            'net_conflict': [f'{x} ({i})' if i else str(x) for x, i in info['addrs'] if x.network.overlaps(tunnel)],
            'port_used_by': info['ports'].get(port),
            'free_net': free_wg_net(nets, [a[4]]), 'free_port': free_port,
            'local': any(ipaddress.ip_address(a[4]) in x.network for x, _ in info['addrs']) if a[4] else False},
            ensure_ascii=False))
    elif a[0] == '--version':
        print(BOT_VERSION)
    elif a[0] == '--cli-direct' and len(a) == 2:  # консоль, когда бот не запущен (vpngw)
        cli_direct_run(json.loads(a[1]))
    else:
        sys.exit('неизвестная команда: ' + ' '.join(a))


if __name__ == '__main__':
    if CLI_MODE:
        cli()
    else:
        main()
