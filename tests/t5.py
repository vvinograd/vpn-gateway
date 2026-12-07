from harness import *
t,kb=press('wgadd:phone'); n=len(sent); t,kb=say('Телефон Пети')
print([m for m,p in sent[n:]]); print(t[-120:]); print(buttons(kb))
print(open(f'{SB}/etc/wireguard/wg0.conf').read()[-150:])
print(open(f'{SB}/etc/mihomo/config.yaml').read().count('vpngw-vless'))
