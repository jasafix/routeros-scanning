"""Read-only: compare the IPv4 filter table as rendered with the router's own console output."""
import re
import sys
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT), str(ROOT / 'tools')]

import router_env  # noqa: E402
from winbox_client import defs, fields, m2  # noqa: E402
from winbox_client.router import F_OBJ_ID, F_ROWS, TERM_CLOSE, TERM_DATA, TERM_OPEN, Router  # noqa: E402
from winbox_client.terminal import Screen  # noqa: E402

cfg = router_env.load()
r = Router(cfg['host'], int(cfg['port']))
r.login(cfg['user'], cfg['password'])
nodes = defs.load_definitions(r)
top = next(n for n in nodes if n.get('name') == 'Firewall' and n.get('group') == 'IP')
view = defs.views_of(top)[0]
columns = {c['name']: c for c in defs.table_columns(view)}

rows, ready = {}, threading.Event()


def on_rows(msg):
    for row in msg.get(F_ROWS) or []:
        rows[row.get(F_OBJ_ID)] = row
    if rows:
        ready.set()


handle = r.new_handle(on_rows)
r.subscribe_rows(view.path, handle, view.mask)
ready.wait(5)
time.sleep(0.5)
r.unsubscribe_rows(view.path, handle, view.mask)

screen = Screen(400, 60)
box, opened, total = {}, threading.Event(), [0]


def on_term(msg):
    data = msg.get(2)
    if data:
        screen.feed(bytes(data))
        total[0] += len(data)
        r.post([76], TERM_DATA, m2.Message().u32(F_OBJ_ID, box['sid']).u32(3, total[0]), box['h'])


def on_open(msg):
    box['sid'] = msg.get(F_OBJ_ID)
    opened.set()


box['h'] = r.new_handle(on_term)
body = m2.Message().u32(5, 400).u32(6, 60).u32(8, 0).string(7, 'vt102').string(1, cfg['password'])
body.set(0xB, m2.MSG, m2.Message().u32(1, 0))
r.request([76], TERM_OPEN, body, on_open, box['h'])
opened.wait(5)
time.sleep(1.5)
if screen.replies:
    r.post([76], TERM_DATA, m2.Message().u32(F_OBJ_ID, box['sid']).raw(2, bytes(screen.replies)), box['h'])
    screen.replies.clear()
    time.sleep(0.5)
r.post([76], TERM_DATA, m2.Message().u32(F_OBJ_ID, box['sid']).raw(2, b'/ip firewall filter print terse without-paging\r'),
       box['h'])
time.sleep(2.5)
console = [line for line in screen.text().splitlines() if re.match(r'\s*\d+\s', line) and 'chain=' in line]
r.post([76], TERM_CLOSE, m2.Message().u32(F_OBJ_ID, box['sid']), box['h'])
time.sleep(0.2)
r.close()

PAIRS = {'Chain': 'chain', 'Action': 'action', 'Src. Address': 'src-address', 'Dst. Address': 'dst-address',
         'Protocol': 'protocol'}
from collections import Counter  # noqa: E402

app_rules = Counter(tuple(fields.format_field(columns[c], row, {}) if c in columns else '<no column>' for c in PAIRS)
                    for row in rows.values())


def console_rule(line):
    found = (re.search(rf'(?:^|\s){key}=(\S+)', line) for key in PAIRS.values())
    return tuple(m.group(1) if m else '' for m in found)


console_rules = Counter(console_rule(line) for line in console)
print('rendered rules', sum(app_rules.values()), 'console rules', sum(console_rules.values()))
print('fields compared:', list(PAIRS))
only_app = app_rules - console_rules
only_console = console_rules - app_rules
for rule, count in only_app.items():
    print('  only in app    ', count, rule)
for rule, count in only_console.items():
    print('  only in console', count, rule)
print('MATCH' if not only_app and not only_console else 'MISMATCH')

arrival = [tuple(fields.format_field(columns[c], row, {}) if c in columns else '' for c in PAIRS) for row in rows.values()]
print('order as displayed matches console:', arrival == [console_rule(line) for line in console])
