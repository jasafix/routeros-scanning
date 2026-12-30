"""Read-only: compare the Routes tables as rendered with the router's own console output."""
import re
import sys
import threading
import time
from collections import Counter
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
menu = defs.build_menu(nodes)


def read_rows(path, mask=0x10000005, wait=1.2):
    rows, ready = {}, threading.Event()

    def on_rows(msg):
        for row in msg.get(F_ROWS) or []:
            rows[row.get(F_OBJ_ID)] = row
        ready.set()

    handle = r.new_handle(on_rows)
    r.subscribe_rows(path, handle, mask)
    ready.wait(5)
    time.sleep(wait)
    r.unsubscribe_rows(path, handle, mask)
    r.drop_handle(handle)
    return rows


interface_view = next(v for n in nodes if n.get('name') == 'Interfaces' for v in defs.views_of(n) if v.title == 'Interface')
name_field = next(c for c in defs.table_columns(interface_view) if c['name'] == 'Name')
enums = {(20, 0): {k: fields.format_field(name_field, row, {}) for k, row in read_rows([20, 0], interface_view.mask).items()}}

screen = Screen(400, 50)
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
body = m2.Message().u32(5, 400).u32(6, 50).u32(8, 0).string(7, 'vt102').string(1, cfg['password'])
body.set(0xB, m2.MSG, m2.Message().u32(1, 0))
r.request([76], TERM_OPEN, body, on_open, box['h'])
opened.wait(5)
time.sleep(1.5)
if screen.replies:
    r.post([76], TERM_DATA, m2.Message().u32(F_OBJ_ID, box['sid']).raw(2, bytes(screen.replies)), box['h'])
    screen.replies.clear()
    time.sleep(0.5)


def console(command):
    screen.feed(b'\x1b[2J\x1b[H')
    r.post([76], TERM_DATA, m2.Message().u32(F_OBJ_ID, box['sid']).raw(2, command + b'\r'), box['h'])
    time.sleep(2)
    return [line for line in screen.text().splitlines() if 'dst-address=' in line and 'print' not in line]


def compare(title, group, command):
    view = next(v for entry in [defs.find_entry(menu, 'Routes', prefer_group=group)] for v in entry.views)
    columns = {c['name']: c for c in defs.table_columns(view)}
    rows = [row for row in read_rows(view.path, view.mask).values() if view.accepts(row)]
    shown = Counter((fields.format_field(columns['Dst. Address'], row, enums),
                     fields.format_field(columns['Gateway'], row, enums)) for row in rows)
    found = Counter()
    for line in console(command):
        dst = re.search(r'dst-address=(\S+)', line)
        gateway = re.search(r'gateway=(\S+)', line)
        found[(dst.group(1) if dst else '', gateway.group(1) if gateway else '')] += 1
    print(f'{title}: app {sum(shown.values())} rows, console {sum(found.values())} rows')
    for rule, count in (shown - found).items():
        print('  only in app    ', count, rule)
    for rule, count in (found - shown).items():
        print('  only in console', count, rule)
    print('  MATCH' if shown == found else '  MISMATCH')


compare('IPv4', 'IP', b'/ip route print terse without-paging')
compare('IPv6', 'IPv6', b'/ipv6 route print terse without-paging')
r.post([76], TERM_CLOSE, m2.Message().u32(F_OBJ_ID, box['sid']), box['h'])
time.sleep(0.2)
r.close()
