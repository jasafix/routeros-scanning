"""End-to-end read-only check against the test router, without any GUI."""
import sys
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT), str(ROOT / 'tools')]

import router_env  # noqa: E402
from winbox_client import defs, fields, m2  # noqa: E402
from winbox_client.router import (DEFAULT_MASK, F_OBJ_ID, F_ROWS, TERM_CLOSE, TERM_DATA, TERM_OPEN,  # noqa: E402
                                  Router)
from winbox_client.terminal import Screen  # noqa: E402

cfg = router_env.load()
r = Router(cfg['host'], int(cfg['port']))
r.login(cfg['user'], cfg['password'])
print('login OK')
nodes = defs.load_definitions(r, print)
menu = defs.build_menu(nodes)
print('menu roots', [m.title for m in menu][:14], '... total', len(menu))
index = defs.map_index(nodes)


def rows_of(path, mask=DEFAULT_MASK, wait=3.0):
    got: dict[int, m2.Message] = {}
    others = []
    event = threading.Event()

    def on_msg(msg):
        rows = msg.get(F_ROWS)
        if rows is None:
            others.append(msg.to_dict())
            return
        for row in rows:
            got[row.get(F_OBJ_ID)] = row
        event.set()

    handle = r.new_handle(on_msg)
    r.subscribe_rows(path, handle, mask)
    event.wait(wait)
    time.sleep(0.3)
    r.unsubscribe_rows(path, handle, mask)
    r.drop_handle(handle)
    return got, others


def view(top, title=None):
    node = next(n for n in nodes if n.get('name') == top)
    return next(v for v in defs.views_of(node) if title is None or v.title == title)


iface_view = view('Interfaces', 'Interface')
iface_rows, extra = rows_of(iface_view.path, iface_view.mask)
print('interfaces:', len(iface_rows), 'extra msgs:', len(extra))
name_field = next(f for f in defs.table_columns(iface_view) if f['name'] == 'Name')
enums = {(20, 0): {k: fields.format_field(name_field, v, {}) for k, v in iface_rows.items()}}
for row in list(iface_rows.values())[:3]:
    print('  ', {c['name']: fields.format_field(c, row, enums) for c in defs.table_columns(iface_view)[:6]})

addr_view = view('Addresses')
addr_rows, _ = rows_of(addr_view.path, addr_view.mask)
print('addresses:', len(addr_rows))
for row in addr_rows.values():
    print('  ', fields.row_flags(row, []),
          {c['name']: fields.format_field(c, row, enums) for c in defs.table_columns(addr_view)})

res_view = view('Resources')
done = threading.Event()
box = []
r.get_object(res_view.path, lambda m: (box.append(m), done.set()))
done.wait(5)
sections = defs.form_sections(res_view)
print('resources:', {f['name']: fields.format_field(f, box[0], enums) for f in sections[0][1]})

screen = Screen(80, 24)
term_handle_box = {}
term_ready = threading.Event()
received = [0]


def on_term(msg):
    data = msg.get(2)
    if data:
        screen.feed(bytes(data))
        received[0] += len(data)
        r.post([76], TERM_DATA, m2.Message().u32(F_OBJ_ID, term_handle_box['sid']).u32(3, received[0]),
               term_handle_box['h'])


def opened(msg):
    term_handle_box['sid'] = msg.get(F_OBJ_ID)
    term_ready.set()


handle = r.new_handle(on_term)
term_handle_box['h'] = handle
body = m2.Message().u32(5, 80).u32(6, 24).u32(8, 0).string(7, 'vt102').string(1, cfg['password'])
body.set(0xB, m2.MSG, m2.Message().u32(1, 0))
r.request([76], TERM_OPEN, body, opened, handle)
if not term_ready.wait(5):
    raise SystemExit('terminal did not open')
print('terminal session', term_handle_box['sid'])
time.sleep(1.5)
if screen.replies:
    r.post([76], TERM_DATA, m2.Message().u32(F_OBJ_ID, term_handle_box['sid']).raw(2, bytes(screen.replies)), handle)
    screen.replies.clear()
    time.sleep(0.6)
r.post([76], TERM_DATA, m2.Message().u32(F_OBJ_ID, term_handle_box['sid']).raw(2, b'/system identity print\r'), handle)
time.sleep(1.5)
print('--- terminal screen tail ---')
print('\n'.join(line for line in screen.text().splitlines() if line.strip())[-500:])
r.post([76], TERM_CLOSE, m2.Message().u32(F_OBJ_ID, term_handle_box['sid']), handle)
time.sleep(0.2)
r.close()
print('closed cleanly')
