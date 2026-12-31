#!/usr/bin/env python3
"""Host tests for the switchbot plugin against a fake SwitchBot Cloud API v1.1 and fake Hub.

Verifies HMAC-SHA256 v1.1 request signing, hub_fetch invocation flags (including CA bundle and
LD_LIBRARY_PATH), device/scene discovery, Curtain 3 polarity/QuietDrift/grouping, burst polling,
IR/Scene non-polling, Lock Unlock safety gate, and error/rate-limit handling.
Usage: test_fake_switchbot.py <bin> <work>"""
import base64
import hashlib
import hmac
import http.server
import json
import os
import shutil
import socket
import stat
import sys
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, '..', 'scripts'))
from fake_ws import Plugin, check, failures, wait_for  # noqa: E402

BIN = os.path.abspath(sys.argv[1])
WORK = os.path.abspath(sys.argv[2])
os.makedirs(WORK, exist_ok=True)
os.chdir(WORK)

HUB_PORT = 18091
API_PORT = 19002
TOKEN = 'tok_test_switchbot_123456'
SECRET = 'sec_test_switchbot_abcdef'
LEFT_ID = 'D48B5F84E0C2'
RIGHT_ID = 'AABBCCDDEEFF'
FAN_ID = '02-202008110034-13'
LOCK_ID = 'E1F2A3B4C5D6'
TILT_ID = '112233445566'
SCENE_CLOSED = 'T02-closed-123'
SCENE_OPEN = 'T02-open-456'

# Fake hub_fetch matching real CLI options and verifying security flags.
with open('hub_fetch', 'w') as f:
    f.write('''#!%s -IS
import os, socket, sys

assert os.environ.get('LD_LIBRARY_PATH') == '/data/harmony/lib', os.environ.get('LD_LIBRARY_PATH')
a, o, url = sys.argv[1:], {}, None
while a:
    k = a.pop(0)
    if k == '--no-redirect':
        o[k] = 1
    elif k in ('-T', '-X', '--ca', '--max', '--header-file', '--data-file', '--status-file', '-o'):
        o[k] = a.pop(0)
    elif k[0] == '-' or url:
        sys.exit(2)
    else:
        url = k
assert o['--ca'] == '/data/harmony/cacert.pem'
assert o['-o'] == '-'
assert int(o['--max']) > 0 and int(o['-T']) > 0
heads = open(o['--header-file']).read()
body = open(o['--data-file'], 'rb').read() if '--data-file' in o else b''
try:
    s = socket.create_connection(('127.0.0.1', %d), 5)
    s.settimeout(5)
    req = ('%%s /%%s HTTP/1.0\\r\\n%%sContent-Length: %%d\\r\\n\\r\\n' %% (
        o['-X'], url.encode().hex(), heads.replace('\\n', '\\r\\n'), len(body)
    )).encode() + body
    s.sendall(req)
    got = b''
    while True:
        chunk = s.recv(65536)
        if not chunk:
            break
        got += chunk
    s.close()
    head, data = got.split(b'\\r\\n\\r\\n', 1)
    code = int(head.split()[1])
except (OSError, ValueError, IndexError):
    open(o['--status-file'], 'w').write('status=0\\nerror=connect\\n')
    sys.exit(1)
open(o['--status-file'], 'w').write('status=%%d\\nerror=\\n' %% code)
sys.stdout.buffer.write(data)
sys.stdout.flush()
sys.exit(0 if 200 <= code < 300 else 1)
''' % (sys.executable, API_PORT))
os.chmod('hub_fetch', 0o755)


class FakeSwitchBot:
    def __init__(self):
        self.lock = threading.Lock()
        self.calls = []
        self.status_calls = {}
        self.curtain_state = {
            LEFT_ID: {'slidePosition': 100, 'moving': False, 'battery': 92},
            RIGHT_ID: {'slidePosition': 100, 'moving': False, 'battery': 88},
        }
        self.tilt_state = {'slidePosition': 0, 'moving': False, 'battery': 75}
        self.lock_state = 'locked'
        self.next_error = None  # tuple (http_code, json_body)
        self.unreachable = False
        self.force_moving = {}  # id -> remaining moving polls
        self.seen_auth_headers = []
        sb = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def handle_any(self):
                url = bytes.fromhex(self.path[1:]).decode()
                length = int(self.headers.get('Content-Length', 0))
                raw_body = self.rfile.read(length) if length else b''
                code, resp = sb.handle(self.command, url, self.headers, raw_body)
                if sb.unreachable:
                    self.connection.close()
                    return
                payload = json.dumps(resp).encode()
                self.send_response(code)
                self.send_header('Content-Type', 'application/json')
                self.send_header('Content-Length', str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

            do_GET = handle_any
            do_POST = handle_any

            def log_message(self, *args):
                pass

        self.httpd = http.server.ThreadingHTTPServer(('127.0.0.1', API_PORT), Handler)
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()

    def verify_sig(self, headers):
        tok = headers.get('Authorization', '')
        t = headers.get('t', '')
        nonce = headers.get('nonce', '')
        sign = headers.get('sign', '')
        if not tok or not t or not nonce or not sign:
            return False
        msg = (tok + t + nonce).encode('utf-8')
        expect = base64.b64encode(hmac.new(SECRET.encode('utf-8'), msg, hashlib.sha256).digest()).decode('ascii')
        return tok == TOKEN and hmac.compare_digest(sign, expect)

    def handle(self, method, url, headers, raw_body):
        path = url.split('127.0.0.1:%d' % API_PORT, 1)[-1]
        data = json.loads(raw_body.decode()) if raw_body else None
        with self.lock:
            self.calls.append((method, path, data))
            self.seen_auth_headers.append({
                'tok': headers.get('Authorization', ''),
                't': headers.get('t', ''),
                'nonce': headers.get('nonce', ''),
                'sign': headers.get('sign', ''),
            })
            if self.unreachable:
                return 0, {}
            if not self.verify_sig(headers):
                return 401, {'statusCode': 190, 'message': 'Unauthorized'}
            if self.next_error is not None:
                err = self.next_error
                self.next_error = None
                return err
            if method == 'GET' and path == '/v1.1/devices':
                return 200, {
                    'statusCode': 100,
                    'message': 'success',
                    'body': {
                        'deviceList': [
                            {'deviceId': LEFT_ID, 'deviceName': 'Left Curtain', 'deviceType': 'Curtain3'},
                            {'deviceId': RIGHT_ID, 'deviceName': 'Right Curtain', 'deviceType': 'Curtain'},
                            {'deviceId': LOCK_ID, 'deviceName': 'Front Door', 'deviceType': 'Smart Lock'},
                            {'deviceId': TILT_ID, 'deviceName': 'Side Blind', 'deviceType': 'Blind Tilt'},
                            {'deviceId': 'F5C9526B9599', 'deviceName': 'Hub Mini', 'deviceType': 'Hub Mini2'},
                            {'deviceId': 'B0E9FEBD3FB9', 'deviceName': 'Theatre Remote', 'deviceType': 'Remote'},
                            {'deviceId': 'B0E9FE5134DC', 'deviceName': 'Switchbot Universal Remote', 'deviceType': 'remote with screen'},
                        ],
                        'infraredRemoteList': [
                            {'deviceId': FAN_ID, 'deviceName': 'Theatre Fan', 'remoteType': 'Fan'},
                        ],
                    },
                }
            if method == 'GET' and path == '/v1.1/scenes':
                return 200, {
                    'statusCode': 100,
                    'message': 'success',
                    'body': [
                        {'sceneId': SCENE_CLOSED, 'sceneName': 'Curtains Closed'},
                        {'sceneId': SCENE_OPEN, 'sceneName': 'Curtains Open'},
                    ],
                }
            if method == 'GET' and path.startswith('/v1.1/devices/') and path.endswith('/status'):
                did = path.split('/')[3]
                self.status_calls[did] = self.status_calls.get(did, 0) + 1
                if did in self.curtain_state:
                    st = dict(self.curtain_state[did])
                    rem = self.force_moving.get(did, 0)
                    if rem > 0:
                        st['moving'] = True
                        st['slidePosition'] = 60 if rem == 2 else 30
                        self.force_moving[did] = rem - 1
                    st['deviceType'] = 'Curtain3' if did == LEFT_ID else 'Curtain'
                    return 200, {'statusCode': 100, 'message': 'success', 'body': st}
                if did == LOCK_ID:
                    return 200, {'statusCode': 100, 'message': 'success', 'body': {
                        'deviceType': 'Smart Lock', 'lockState': self.lock_state, 'battery': 80
                    }}
                if did == TILT_ID:
                    st = dict(self.tilt_state)
                    st['deviceType'] = 'Blind Tilt'
                    return 200, {'statusCode': 100, 'message': 'success', 'body': st}
                return 200, {'statusCode': 152, 'message': 'device not found', 'body': {}}
            if method == 'POST' and path.startswith('/v1.1/devices/') and path.endswith('/commands'):
                did = path.split('/')[3]
                cmd = (data or {}).get('command')
                param = (data or {}).get('parameter', '')
                if did in self.curtain_state and cmd == 'setPosition':
                    parts = param.split(',')
                    if len(parts) == 3:
                        self.curtain_state[did]['slidePosition'] = int(parts[2])
                        self.curtain_state[did]['moving'] = False
                elif did == LOCK_ID and cmd == 'lock':
                    self.lock_state = 'locked'
                elif did == LOCK_ID and cmd == 'unlock':
                    self.lock_state = 'unlocked'
                return 200, {'statusCode': 100, 'message': 'success', 'body': {}}
            if method == 'POST' and path.startswith('/v1.1/scenes/') and path.endswith('/execute'):
                return 200, {'statusCode': 100, 'message': 'success', 'body': {}}
            return 404, {'statusCode': 152, 'message': 'not found'}


class FakeHub:
    def __init__(self, sock_path):
        self.devices = []
        self.replies = {}
        self.states = []
        self.lock = threading.Lock()
        self.sock_path = sock_path
        if os.path.exists(sock_path):
            os.unlink(sock_path)
        self.udp = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
        self.udp.bind(sock_path)
        threading.Thread(target=self._recv_loop, daemon=True).start()

        hub = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                if self.path == '/api/inventory':
                    with hub.lock:
                        payload = json.dumps({'devices': hub.devices}).encode()
                    self.send_response(200)
                    self.send_header('Content-Type', 'application/json')
                    self.send_header('Content-Length', str(len(payload)))
                    self.end_headers()
                    self.wfile.write(payload)
                else:
                    self.send_response(404)
                    self.end_headers()

            def log_message(self, *args):
                pass

        self.httpd = http.server.ThreadingHTTPServer(('127.0.0.1', HUB_PORT), Handler)
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()

    def _recv_loop(self):
        while True:
            try:
                raw = self.udp.recv(8192)
            except OSError:
                return
            try:
                msg = json.loads(raw.decode())
            except ValueError:
                continue
            with self.lock:
                if 'reporter' in msg:
                    self.states.append(msg)
                elif 'id' in msg:
                    self.replies[msg['id']] = msg

    def set_devices(self, devs):
        with self.lock:
            self.devices = devs

    def latest_state(self, dev_id):
        with self.lock:
            for msg in reversed(self.states):
                for st in msg.get('states', []):
                    if st.get('device') == dev_id:
                        return st
        return None


def main():
    sb = FakeSwitchBot()
    hub_sock = os.path.abspath('hub.sock')
    hub = FakeHub('hub.sock')
    hub.set_devices([])

    p = Plugin(BIN, '.', 'switchbot', env_extra={'HARMONY_HUB_SOCKET': 'hub.sock'})
    req_counter = [0]

    def send_cmd(dev_id, command, action='tap', **extra):
        req_counter[0] += 1
        rid = 'r%d' % req_counter[0]
        p.send(command, action=action, id=rid, device_id=dev_id, **extra)
        reply = wait_for(lambda: hub.replies.get(rid), timeout=4.0)
        return reply

    try:
        # 0. Manifest schema check (slim 3 fields, Pick List, declarative setup page).
        manifest = json.load(open(os.path.join(HERE, 'manifest.json'), encoding='utf-8'))
        fields = manifest['device_definition']['config_fields']
        check('manifest has 3 clean config_fields', [f['key'] for f in fields] == ['token', 'secret', 'device_id'])
        check('device_id declares pairing pick list',
              fields[2].get('picker', {}).get('source') == 'pairing')
        check('manifest declares schema setup page',
              manifest.get('setup', {}).get('mode') == 'schema' and
              manifest['setup'].get('schema', {}).get('init_action') == 'status')

        # 0b. Setup RPC: status before creds, failed connect leaves auth empty, trimmed connect saves & verifies.
        def send_setup(action, params=None):
            req_counter[0] += 1
            rid = 's%d' % req_counter[0]
            p.send('setup', action=action, request_id=rid, params=params or {})
            return wait_for(lambda: hub.replies.get(rid), timeout=4.0)

        auth_file = os.path.join(p.data, 'auth')
        if os.path.exists(auth_file):
            os.unlink(auth_file)
        sr = send_setup('status')
        check('setup status before creds ok',
              sr is not None and sr.get('ok') is True and 'not connected' in (sr.get('data') or {}).get('message', '').lower())

        sr = send_setup('connect', {'token': TOKEN, 'secret': 'wrong_secret'})
        check('setup connect rejects bad secret and does not save auth',
              sr is not None and sr.get('ok') is False and 'auth' in sr.get('reason', '').lower()
              and not os.path.exists(auth_file))

        p.clear_status()
        p.send('DiscoverBad', action='start_pair', device_id='10', config={'token': TOKEN, 'secret': 'wrong_secret'})
        st_bad = p.status(timeout=5.0)
        check('start_pair rejects bad secret (401) and does not save auth',
              st_bad is not None and st_bad.get('ok') is False and st_bad.get('stage') == 'error'
              and 'rejected' in st_bad.get('message', '').lower() and not os.path.exists(auth_file))

        p.clear_status()
        p.send('DiscoverValid', action='start_pair', device_id='10', config={'token': TOKEN, 'secret': SECRET})
        st_ok = p.status(timeout=5.0)
        check('start_pair with valid config verifies, returns items, and saves auth 0600',
              st_ok is not None and st_ok.get('ok') is True and st_ok.get('stage') == 'done'
              and bool(st_ok.get('items')) and os.path.exists(auth_file)
              and stat.S_IMODE(os.stat(auth_file).st_mode) == 0o600)

        p.clear_status()
        p.send('DiscoverSaved', action='start_pair', device_id='10')
        st_saved = p.status(timeout=5.0)
        check('start_pair without config reuses saved auth',
              st_saved is not None and st_saved.get('ok') is True and st_saved.get('stage') == 'done'
              and bool(st_saved.get('items')))

        sr = send_setup('connect', {'token': '  ' + TOKEN + '\n', 'secret': '\t' + SECRET + '  '})
        sdata = (sr or {}).get('data') or {}
        check('setup connect trims whitespace, verifies, saves auth, returns device_config',
              sr is not None and sr.get('ok') is True and sdata.get('values') == {'token': '', 'secret': ''}
              and 'device_config' in sdata and LEFT_ID in sdata.get('message', '')
              and os.path.exists(auth_file) and stat.S_IMODE(os.stat(auth_file).st_mode) == 0o600
              and open(auth_file).read() == TOKEN + '\n' + SECRET + '\n')
        check('setup connect never leaks credentials',
              TOKEN not in json.dumps(sr or {}) and SECRET not in json.dumps(sr or {}))

        sr = send_setup('status')
        check('setup status after creds reports connected without secrets',
              sr is not None and sr.get('ok') is True and 'saved' in (sr.get('data') or {}).get('message', '').lower()
              and TOKEN not in json.dumps(sr or {}) and SECRET not in json.dumps(sr or {}))

        sr = send_setup('discover')
        check('setup discover uses saved creds',
              sr is not None and sr.get('ok') is True and RIGHT_ID in ((sr.get('data') or {}).get('message', '')))

        # Now populate Hub devices (extra devices omit token/secret and inherit saved auth).
        # Uses real Hub /api/inventory key "plugin" (not "pluginId").
        hub.set_devices([
            {
                'id': '10', 'name': 'Left Curtain', 'plugin': 'switchbot', 'stateSource': 'plugin',
                'config': {'token': TOKEN, 'secret': SECRET, 'device_id': 'D4:8B:5F:84:E0:C2', 'poll_interval_s': 60},
            },
            {
                'id': '11', 'name': 'Both Curtains', 'plugin': 'switchbot', 'stateSource': 'plugin',
                'config': {'device_id': 'D4:8B:5F:84:E0:C2,AABBCCDDEEFF', 'poll_interval_s': 60},
            },
            {
                'id': '12', 'name': 'Theatre Fan', 'plugin': 'switchbot', 'stateSource': 'plugin',
                'config': {'device_id': FAN_ID, 'poll_interval_s': 30},
            },
            {
                'id': '13', 'name': 'Closed Scene', 'plugin': 'switchbot', 'stateSource': 'plugin',
                'config': {'device_id': 'scene:' + SCENE_CLOSED, 'poll_interval_s': 30},
            },
            {
                'id': '14', 'name': 'Front Door', 'plugin': 'switchbot', 'stateSource': 'plugin',
                'config': {'device_id': LOCK_ID, 'allow_unlock': False, 'poll_interval_s': 60},
            },
            {
                'id': '15', 'name': 'Inverted Curtain', 'plugin': 'switchbot', 'stateSource': 'plugin',
                'config': {'device_id': RIGHT_ID, 'invert_position': True, 'position_step': 15, 'poll_interval_s': 60},
            },
        ])
        p.send('config_changed', action='event', event='config_changed', files=['devices'])

        # 1. Discovery (start_pair) + Pick List items + credential persistence (0600) + secret redaction.
        p.clear_status()
        p.send('Discover', action='start_pair', device_id='10', config={'token': TOKEN, 'secret': SECRET})
        st = p.status(timeout=5.0)
        check('discover ok', st is not None and st.get('ok') is True and st.get('stage') == 'done')
        msg = (st or {}).get('message', '')
        check('discover lists curtains, fan, lock, scenes',
              LEFT_ID in msg and RIGHT_ID in msg and FAN_ID in msg and LOCK_ID in msg and ('scene:' + SCENE_CLOSED) in msg)
        items = (st or {}).get('items') or []
        item_ids = {it.get('id') for it in items}
        check('discover status includes valid Pick List items',
              {LEFT_ID, RIGHT_ID, FAN_ID, LOCK_ID, 'scene:' + SCENE_CLOSED, 'scene:' + SCENE_OPEN}.issubset(item_ids)
              and all(it.get('id') and it.get('label') and not any(c in it['id'] for c in ',;= \t\r\n') for it in items))
        excluded_ids = {'F5C9526B9599', 'B0E9FEBD3FB9', 'B0E9FE5134DC'}
        check('discover excludes hubs and remotes from Pick List and message',
              not (excluded_ids & item_ids) and all(x not in msg for x in excluded_ids))
        check('discover status file fits under Hub 4096-byte limit',
              os.path.getsize(p.status_path) < 4096)
        check('auth file exists with 0600',
              os.path.exists(auth_file) and stat.S_IMODE(os.stat(auth_file).st_mode) == 0o600)
        check('secrets never in status or log',
              SECRET not in json.dumps(st or {}) and TOKEN not in json.dumps(st or {})
              and not p.logged(SECRET) and not p.logged(TOKEN))

        # Wait for initial inventory + catalog + status polls.
        check('initial state reported for Left Curtain',
              wait_for(lambda: hub.latest_state('10') and hub.latest_state('10').get('level') == 0.0, timeout=4.0) is not None)
        check('initial state reported for Front Door locked',
              wait_for(lambda: hub.latest_state('14') and hub.latest_state('14').get('power') == 'on', timeout=4.0) is not None)

        # 2. Curtain 3 Position slider, Mode select (QuietDrift), QuietClose, FastOpen, Pause.
        with sb.lock:
            sb.calls.clear()
        r = send_cmd('10', 'Position', value=70)
        check('Position 70 ok', r is not None and r.get('ok') is True)
        check('Position 70 sends 0,ff,30',
              ('POST', '/v1.1/devices/%s/commands' % LEFT_ID,
               {'command': 'setPosition', 'parameter': '0,ff,30', 'commandType': 'command'}) in sb.calls)

        r = send_cmd('10', 'Mode', option='QuietDrift')
        check('Mode QuietDrift ok', r is not None and r.get('ok') is True)
        check('Mode QuietDrift reported in state',
              wait_for(lambda: (hub.latest_state('10') or {}).get('mode') == 'QuietDrift', timeout=2.0) is not None)

        r = send_cmd('10', 'Position', value=40)
        check('Position 40 in QuietDrift sends 0,1,60',
              r is not None and r.get('ok') is True and
              ('POST', '/v1.1/devices/%s/commands' % LEFT_ID,
               {'command': 'setPosition', 'parameter': '0,1,60', 'commandType': 'command'}) in sb.calls)

        r = send_cmd('10', 'Mode', option='Standard')
        check('Mode Standard ok', r is not None and r.get('ok') is True)
        check('Mode Standard reported in state',
              wait_for(lambda: (hub.latest_state('10') or {}).get('mode') == 'Standard', timeout=2.0) is not None)
        r = send_cmd('10', 'Position', value=60)
        check('Position 60 in Standard sends 0,0,40',
              r is not None and r.get('ok') is True and
              ('POST', '/v1.1/devices/%s/commands' % LEFT_ID,
               {'command': 'setPosition', 'parameter': '0,0,40', 'commandType': 'command'}) in sb.calls)

        r = send_cmd('10', 'Mode', option='QuietDrift')
        check('Mode back to QuietDrift ok', r is not None and r.get('ok') is True)

        r = send_cmd('10', 'Open')
        check('Open in QuietDrift sends 0,1,0',
              r is not None and r.get('ok') is True and
              ('POST', '/v1.1/devices/%s/commands' % LEFT_ID,
               {'command': 'setPosition', 'parameter': '0,1,0', 'commandType': 'command'}) in sb.calls)

        r = send_cmd('10', 'Close')
        check('Close in QuietDrift sends 0,1,100',
              r is not None and r.get('ok') is True and
              ('POST', '/v1.1/devices/%s/commands' % LEFT_ID,
               {'command': 'setPosition', 'parameter': '0,1,100', 'commandType': 'command'}) in sb.calls)

        r = send_cmd('10', 'FastOpen')
        check('FastOpen sends 0,0,0',
              r is not None and r.get('ok') is True and
              ('POST', '/v1.1/devices/%s/commands' % LEFT_ID,
               {'command': 'setPosition', 'parameter': '0,0,0', 'commandType': 'command'}) in sb.calls)

        r = send_cmd('10', 'QuietClose')
        check('QuietClose sends 0,1,100',
              r is not None and r.get('ok') is True and
              ('POST', '/v1.1/devices/%s/commands' % LEFT_ID,
               {'command': 'setPosition', 'parameter': '0,1,100', 'commandType': 'command'}) in sb.calls)

        r = send_cmd('10', 'Pause')
        check('Pause ok',
              r is not None and r.get('ok') is True and
              ('POST', '/v1.1/devices/%s/commands' % LEFT_ID,
               {'command': 'pause', 'parameter': 'default', 'commandType': 'command'}) in sb.calls)

        # 3. Inverted polarity + PositionUp/PositionDown.
        with sb.lock:
            sb.curtain_state[RIGHT_ID]['slidePosition'] = 40
            sb.calls.clear()
        send_cmd('15', 'Refresh')
        wait_for(lambda: (hub.latest_state('15') or {}).get('level') == 0.4, timeout=2.5)
        r = send_cmd('15', 'PositionUp')
        check('Inverted PositionUp steps 40 -> 55',
              r is not None and r.get('ok') is True and
              ('POST', '/v1.1/devices/%s/commands' % RIGHT_ID,
               {'command': 'setPosition', 'parameter': '0,ff,55', 'commandType': 'command'}) in sb.calls)

        # 4. Grouped curtains (comma-separated MACs normalized + fanned out + averaged state).
        with sb.lock:
            sb.calls.clear()
        r = send_cmd('11', 'Position', value=50)
        check('Group Position 50 ok', r is not None and r.get('ok') is True)
        check('Group fans out to both normalized IDs',
              ('POST', '/v1.1/devices/%s/commands' % LEFT_ID,
               {'command': 'setPosition', 'parameter': '0,ff,50', 'commandType': 'command'}) in sb.calls and
              ('POST', '/v1.1/devices/%s/commands' % RIGHT_ID,
               {'command': 'setPosition', 'parameter': '0,ff,50', 'commandType': 'command'}) in sb.calls)
        check('Group reports averaged level 0.50 with power unknown',
              wait_for(lambda: (hub.latest_state('11') or {}).get('level') == 0.5 and
                       (hub.latest_state('11') or {}).get('power') == 'unknown', timeout=2.5) is not None)

        # 5. Burst polling updates level during movement and stops early once moving=false.
        with sb.lock:
            sb.force_moving[LEFT_ID] = 2
            before = sb.status_calls.get(LEFT_ID, 0)
        send_cmd('10', 'Position', value=70)
        check('Burst polling queries status multiple times',
              wait_for(lambda: sb.status_calls.get(LEFT_ID, 0) >= before + 3, timeout=3.0) is not None)
        with sb.lock:
            after_stop = sb.status_calls.get(LEFT_ID, 0)
        time.sleep(0.8)
        with sb.lock:
            later = sb.status_calls.get(LEFT_ID, 0)
        check('Burst polling stops early when moving=false', later == after_stop)

        # 6. IR appliance & Scene (zero /status polls!).
        with sb.lock:
            sb.calls.clear()
        r = send_cmd('12', 'PowerOn')
        check('IR Fan PowerOn ok', r is not None and r.get('ok') is True and
              ('POST', '/v1.1/devices/%s/commands' % FAN_ID,
               {'command': 'turnOn', 'parameter': 'default', 'commandType': 'command'}) in sb.calls)
        r = send_cmd('12', 'FanHigh')
        check('IR FanHigh ok', r is not None and r.get('ok') is True and
              ('POST', '/v1.1/devices/%s/commands' % FAN_ID,
               {'command': 'highSpeed', 'parameter': 'default', 'commandType': 'command'}) in sb.calls)
        r = send_cmd('12', 'Custom:oscillate')
        check('IR Custom:oscillate ok', r is not None and r.get('ok') is True and
              ('POST', '/v1.1/devices/%s/commands' % FAN_ID,
               {'command': 'oscillate', 'parameter': 'default', 'commandType': 'customize'}) in sb.calls)
        r = send_cmd('13', 'RunScene')
        check('Scene RunScene executes', r is not None and r.get('ok') is True and
              ('POST', '/v1.1/scenes/%s/execute' % SCENE_CLOSED, {}) in sb.calls)
        r = send_cmd('13', 'Scene:' + SCENE_OPEN)
        check('Scene:<id> executes', r is not None and r.get('ok') is True and
              ('POST', '/v1.1/scenes/%s/execute' % SCENE_OPEN, {}) in sb.calls)
        check('Zero /status polls for IR and Scene targets',
              sb.status_calls.get(FAN_ID, 0) == 0 and sb.status_calls.get(SCENE_CLOSED, 0) == 0)

        # 7. Lock safety gate.
        r = send_cmd('14', 'Unlock')
        check('Lock Unlock refused when allow_unlock is false',
              r is not None and r.get('ok') is False and 'allow_unlock' in r.get('reason', ''))
        r = send_cmd('14', 'Close')
        check('Lock Close refused when allow_unlock is false', r is not None and r.get('ok') is False)
        r = send_cmd('14', 'Lock')
        check('Lock command ok', r is not None and r.get('ok') is True)
        hub.devices[4]['config']['allow_unlock'] = True
        p.send('config_changed', action='event', event='config_changed', files=['devices'])
        time.sleep(0.5)
        r = send_cmd('14', 'Unlock')
        check('Lock Unlock succeeds when allow_unlock is true', r is not None and r.get('ok') is True)
        send_cmd('14', 'Refresh')
        check('Lock reports power off when unlocked',
              wait_for(lambda: (hub.latest_state('14') or {}).get('power') == 'off', timeout=2.5) is not None)

        # 8. Error handling: auth 401, rate limit 429/190 backoff, unreachable API.
        with sb.lock:
            sb.next_error = (401, {'statusCode': 190, 'message': 'Unauthorized'})
        r = send_cmd('10', 'Pause')
        check('401 returns clear auth error',
              r is not None and r.get('ok') is False and 'auth' in r.get('reason', '').lower())

        with sb.lock:
            sb.next_error = (429, {'statusCode': 190, 'message': 'rate limit exceeded'})
        r = send_cmd('10', 'Pause')
        check('429 returns rate limit error',
              r is not None and r.get('ok') is False and 'limit' in r.get('reason', '').lower())
        r = send_cmd('10', 'Pause')
        check('Cooldown active immediately after 429',
              r is not None and r.get('ok') is False and 'cooldown' in r.get('reason', '').lower())
        time.sleep(0.65)
        r = send_cmd('10', 'Pause')
        check('Command succeeds after backoff expires', r is not None and r.get('ok') is True)

        with sb.lock:
            sb.unreachable = True
        r = send_cmd('10', 'Pause')
        check('Unreachable API replies ok: false', r is not None and r.get('ok') is False)
        with sb.lock:
            sb.unreachable = False

        # All requests passed cryptographic HMAC verification!
        check('No empty signatures sent', all(h['sign'] and h['t'] and h['nonce'] for h in sb.seen_auth_headers))
    finally:
        p.stop()
        sb.httpd.shutdown()
        hub.httpd.shutdown()
        hub.udp.close()

    if failures:
        print('\nFAILED: %d check(s): %s' % (len(failures), ', '.join(failures)))
        sys.exit(1)
    print('\nAll switchbot host checks passed!')


if __name__ == '__main__':
    main()
