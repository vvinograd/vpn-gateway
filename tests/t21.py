from harness import *
# 2.13.2: вид «Вестник» убран; у кого он был выбран или висит старым сообщением, всё открывается обычным текстом
assert 'vestnik' not in B.STYLES and 'vestnik' not in B.WIDGET_TPL
B.state['admins'].setdefault('100', {'name': 'Влад'})['style'] = 'vestnik'
assert B.admin_style(100) == 'plain'
for scr in ('set', 'sty', 'status', 'srv', 'wg'):
    t, kb = press(scr); assert t and kb, scr
t, kb = press('sty'); assert '✅ <b>📄 Обычный' in t and 'Вестник' not in t and 'sty:vestnik' not in buttons(kb), t
press('sty:vestnik'); assert B.admin_style(100) == 'plain'
B.ui.setdefault('wid', {})['100'] = {'555': 'vestnik|[]', '556': '[]'}      # остались от прежней версии
n = len(sent)
for m in (555, 556):
    assert B.is_widget(100, m) == 'old'
    r, new = B.put_screen(100, m, 'Статус'); assert new != m and B.is_widget(100, new) is None
assert not any(m == 'sendWidget' for m, p in sent[n:])
print('ok')
