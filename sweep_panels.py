"""Build and render every panel from the cached GUI definitions against a stub router.

Nothing is sent to a real router. Run after connecting once, so the definition cache exists.
"""
import glob
import os
import sys
import traceback
from collections import Counter
from pathlib import Path

os.environ.setdefault('QT_QPA_PLATFORM', 'offscreen')
ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from PyQt6.QtWidgets import QApplication  # noqa: E402

from winbox_client import defs, jg, m2  # noqa: E402
from winbox_client.gui.views import ActionPanel, DoitFormPanel, EnumStore, FormPanel, TablePanel  # noqa: E402


class StubRouter:
    closed = False
    password = ''

    def new_handle(self, listener=None):
        return 1

    def drop_handle(self, handle):
        pass

    def subscribe_rows(self, *args, **kwargs):
        pass

    def unsubscribe_rows(self, *args, **kwargs):
        pass

    def get_object(self, *args, **kwargs):
        pass


def sample_value(node):
    """A plausible raw value for a field id, chosen by its type prefix."""
    prefix = node['id'][0]
    return {'u': (m2.U32, 7), 'b': (m2.BOOL, True), 's': (m2.STR, b'x'), 'q': (m2.U64, 7), 'r': (m2.RAW, bytes(6)),
            'a': (m2.IP6, bytes(16)), 'U': (m2.U32 | m2.ARRAY, [1, 2]), 'Q': (m2.U64 | m2.ARRAY, [1]),
            'S': (m2.STR | m2.ARRAY, [b'x']), 'R': (m2.RAW | m2.ARRAY, [b'x']), 'm': (m2.MSG, m2.Message()),
            'M': (m2.MSG | m2.ARRAY, [m2.Message()]), 'A': (m2.IP6 | m2.ARRAY, [bytes(16)])}.get(prefix)


def sample_row(view):
    row = m2.Message().u32(0xFE0001, 1)

    def visit(node):
        for child in node.get('c', []) or []:
            if isinstance(child, dict):
                raw = child.get('id')
                if isinstance(raw, str) and len(raw) > 1:
                    try:
                        fid = int(raw[1:], 16)
                    except ValueError:
                        fid = None
                    sample = sample_value(child)
                    if fid is not None and sample:
                        row.set(fid, *sample)
                visit(child)

    visit(view.node)
    return row


app = QApplication([])
# The cache keeps one file per router generation, so the same .jg name can
# appear more than once. Sweep only the newest copy of each name, like the app
# does when it loads the definitions of the router it is connected to.
latest = {}
for path in glob.glob(str(defs.CACHE / '*.jg.*')):
    name = os.path.basename(path).split('.jg.')[0] + '.jg'
    if name not in latest or os.path.getmtime(path) > os.path.getmtime(latest[name]):
        latest[name] = path
nodes = []
for path in sorted(latest.values()):
    tree = jg.parse(open(path, 'rb').read())
    nodes += [n for n in tree if isinstance(n, dict)]
print('definition nodes', len(nodes), 'from', len(latest), 'files')
router = StubRouter()
enums = EnumStore(router, defs.map_index(nodes))
built, failures = Counter(), []
widest = 0
generics = defs.generic_index(nodes)
for top in nodes:
    for view in defs.views_of(top, generics):
        label = f"{top.get('name')} / {view.title} {view.path}"
        try:
            row = sample_row(view)
            if view.kind == 'map':
                panel = TablePanel(router, view, enums)
                widest = max([widest] + [int(c.get('width', 0)) for c in panel.model.columns])
                panel.model.upsert([row])
                for r in range(panel.model.rowCount()):
                    for c in range(panel.model.columnCount()):
                        panel.model.data(panel.model.index(r, c))
            elif view.kind in ('query', 'action'):
                panel = ActionPanel(router, view, enums)
                panel.result_model.upsert([row])
                for r in range(panel.result_model.rowCount()):
                    for c in range(panel.result_model.columnCount()):
                        panel.result_model.data(panel.result_model.index(r, c))
            elif view.kind == 'doit':
                panel = DoitFormPanel(router, view, enums)
            else:
                panel = FormPanel(router, view, enums)
                panel._on_message(row)
                panel.timer.stop()
            panel.shutdown()
            panel.deleteLater()
            built[view.kind] += 1
        except Exception:
            failures.append((label, traceback.format_exc(limit=-2)))
print('built', dict(built), 'largest raw column width', widest)
print('failures', len(failures))
for label, text in failures[:12]:
    print('---', label)
    print(text.strip()[:500])
sys.exit(1 if failures else 0)
