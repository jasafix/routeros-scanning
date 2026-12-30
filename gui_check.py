"""Drive the real GUI headless against the test router and save screenshots. Read-only."""
import os
import sys
from pathlib import Path

os.environ.setdefault('QT_QPA_PLATFORM', 'offscreen')
ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT), str(ROOT / 'tools')]

from PyQt6.QtCore import Qt, QTimer  # noqa: E402
from PyQt6.QtTest import QTest  # noqa: E402
from PyQt6.QtWidgets import QApplication  # noqa: E402

import router_env  # noqa: E402
from winbox_client.gui.main_window import MainWindow  # noqa: E402
from winbox_client.gui.theme import apply  # noqa: E402

out = Path(sys.argv[1])
out.mkdir(parents=True, exist_ok=True)
cfg = router_env.load()
app = QApplication([])
apply(app)
win = MainWindow()
win.show()


def spin(ms):
    QTest.qWait(ms)


def shot(name):
    spin(200)
    win.grab().save(str(out / f'{name}.png'))
    print('saved', name)


def find_entry(menu_item_title):
    tree = win.current.menu

    def walk(item):
        data = item.data(0, Qt.ItemDataRole.UserRole)
        if item.text(0) == menu_item_title:
            return data
        for i in range(item.childCount()):
            found = walk(item.child(i))
            if found:
                return found
        return None

    for i in range(tree.topLevelItemCount()):
        found = walk(tree.topLevelItem(i))
        if found:
            return found
    raise SystemExit(f'menu not found: {menu_item_title}')


spin(70000 if '--wait-mndp' in sys.argv else 300)
print('devices heard', len(win.store.devices), win.store.summary())
win.login.host.setText(cfg['host'])
win.login.user.setText(cfg['user'])
win.login.password.setText(cfg['password'])
shot('1-login')
win.login.start()
for _ in range(300):
    spin(100)
    if win.current:
        break
if not win.current:
    raise SystemExit(f'login did not finish: {win.login.status.text()}')
spin(3500)
shot('2-dashboard')
print('dashboard panels', [(p.view.title, len(p.model.ids), p.status.text()) for p in win.dashboard.panels],
      '| cpu', win.dashboard.cpu.value.text(), '| uptime', win.dashboard.uptime.value.text())
win.show_workspace()

win._navigate('Routes')
spin(2500)
routes = win.current._existing('Routes')
print('routes', [(p.view.title, p.view.type_value, len(p.model.ids), p.status.text()) for p in routes.panels][:3])
shot('2b-routes')
routes.close()

interfaces = win.current.open_entry(find_entry('Interfaces'))
spin(2500)
interfaces.showMaximized()
shot('3-interfaces')
print('interface panels', [(p.view.title, len(p.model.ids), p.status.text()) for p in interfaces.panels if hasattr(p, 'model')][:6])
interfaces.close()

addresses = win.current.open_entry(find_entry('Addresses'))
spin(2500)
print('address panels', [(p.view.title, p.view.path, len(p.model.ids), p.status.text()) for p in addresses.panels if hasattr(p, 'model')])
addresses.showMaximized()
shot('4-addresses')
addresses.close()

for name in ('Firewall', 'DNS', 'BTRFS', 'Mesh'):
    window = win.current.open_entry(find_entry(name))
    spin(1800)
    print(name, [(p.view.title, p.status.text()) for p in window.panels][:6])
    if name == 'Firewall':
        window.showMaximized()
        shot('4b-firewall')
    window.close()

resources = win.current.open_entry(find_entry('Resources'))
spin(2500)
shot('5-resources')
resources.close()

term_window = win.current.open_entry(find_entry('Terminal'))
term = term_window.panels[0]
spin(2500)
print('terminal session', term.session_id)
for ch in '/system resource print':
    QTest.keyClick(term, ch)
QTest.keyClick(term, Qt.Key.Key_Return)
spin(1800)
print('--- terminal ---')
print('\n'.join(line for line in term.screen_model.text().splitlines() if line.strip())[-700:])
shot('6-terminal')
term_window.close()
spin(300)

win.current.disconnect_requested.emit()
spin(400)
print('back at login:', win.stack.currentWidget() is win.login, '| router closed:', win.router is None)
win.close()
QTimer.singleShot(0, app.quit)
app.exec()
print('gui check finished')
