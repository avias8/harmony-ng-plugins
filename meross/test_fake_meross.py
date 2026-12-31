#!/usr/bin/env python3
"""Host end-to-end test for the Meross plugin (meross).

Usage: test_fake_meross.py <meross_binary> <work_dir>

Tests:
- One-time cloud sign-in via hub_fetch shim with exact MD5 salt signature verification,
  apiStatus 1030 regional domain redirect + retry, Basic token /v1/Device/devList,
  wrong-password rejection without clobbering saved key, mode 0600 auth file,
  zero email/password/token leaked to disk or logs.
- Hub & sensor filtering (msh400/ms100/ms200 excluded; msl120 & mss110 included).
- RFC 6762 mDNS _hap._tcp.local. discovery & 4-hex UUID suffix matching.
- Local LAN HTTP (POST http://<ip>/config) exact MD5 signature verification,
  5001 key-mismatch handling, PowerOn/Off/Toggle, Brightness (0 turns off, 1-100 on+lum),
  BrightnessUp/Down (tap, hold repeats, stale repeat dropped, clamping),
  White (2700-6500 K -> temperature 1..100, color_temp set, hue null),
  Color (0-360 deg -> RGB, hue set, color_temp null),
  multi-bulb grouping fan-out & aggregated state, external state change sync,
  Refresh command, manual offline mode (host + key without cloud sign-in).
- On Linux: scripts/fake_hub.py check_rules() compliance check.
"""
import base64
import hashlib
import http.server
import json
import os
import shutil
import signal
import socket
import stat
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPTS = os.path.join(os.path.dirname(HERE), 'scripts')
MANIFEST = os.path.join(HERE, 'manifest.json')
sys.path.insert(0, SCRIPTS)

SALT = '23x17ahWarFH6w29'
TEST_EMAIL = 'avi.secret@example.com'
TEST_PASS = 'SuperSecretPass!42'
TEST_TOKEN = 'cloud-bearer-token-NEVER-SAVE'
TEST_KEY = 'local-lan-signing-key-9f8e7d6c'

CLOUD_PORT = 19012
MEROSS_PORT = 19013
MDNS_PORT = 19014
HUB_API_PORT = 18092

UUID_BULB1 = '2312058369702252050348e1e9e42b61'
UUID_BULB2 = '2312058369702252050348e1e9e4354e'
UUID_PLUG1 = '2312058369702252050348e1e9e4b515'
UUID_HUB1 = '2312058369702252050348e1e9e4d457'
UUID_SNS1 = '2312058369702252050348e1e9e4aa01'
UUID_SNS2 = '2312058369702252050348e1e9e4bb02'

failures = []


def check(label, cond, detail=''):
    if cond:
        print('  [ok] %s' % label)
    else:
        msg = '%s%s' % (label, (' (%s)' % detail) if detail else '')
        print('  [FAIL] %s' % msg)
        failures.append(msg)


def wait_for(pred, timeout=5.0, step=0.05):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if pred():
            return True
        time.sleep(step)
    return bool(pred())


def md5_hex(s):
    return hashlib.md5(s.encode('utf-8')).hexdigest()


def encode_dns_name(name):
    out = b''
    for part in name.strip('.').split('.'):
        b = part.encode('ascii')
        out += bytes([len(b)]) + b
    return out + b'\x00'


def build_mdns_response(entries):
    """Build a valid RFC 6762 DNS response containing PTR, SRV, and A records.
    entries: list of (instance_full, host_full, ipv4_str, port)
    """
    an_count = len(entries) * 3
    hdr = b'\x00\x00\x84\x00\x00\x00' + an_count.to_bytes(2, 'big') + b'\x00\x00\x00\x00'
    body = b''
    svc = encode_dns_name('_hap._tcp.local.')
    for inst, host, ip, port in entries:
        inst_b = encode_dns_name(inst)
        host_b = encode_dns_name(host)
        # PTR
        body += svc + b'\x00\x0c\x00\x01' + (120).to_bytes(4, 'big') + len(inst_b).to_bytes(2, 'big') + inst_b
        # SRV
        srv_rd = b'\x00\x00\x00\x00' + port.to_bytes(2, 'big') + host_b
        body += inst_b + b'\x00\x21\x00\x01' + (120).to_bytes(4, 'big') + len(srv_rd).to_bytes(2, 'big') + srv_rd
        # A
        ip_b = socket.inet_aton(ip)
        body += host_b + b'\x00\x01\x00\x01' + (120).to_bytes(4, 'big') + b'\x00\x04' + ip_b
    return hdr + body


class FakeMdnsServer:
    def __init__(self, port, entries):
        self.entries = entries
        self.queries = 0
        self.stop_ev = threading.Event()
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(('127.0.0.1', port))
        self.sock.settimeout(0.1)
        self.thread = threading.Thread(target=self._loop, daemon=True)
        self.thread.start()

    def _loop(self):
        while not self.stop_ev.is_set():
            try:
                data, addr = self.sock.recvfrom(2048)
            except socket.timeout:
                continue
            except OSError:
                break
            if b'_hap' in data and b'_tcp' in data:
                self.queries += 1
                self.sock.sendto(build_mdns_response(self.entries), addr)

    def close(self):
        self.stop_ev.set()
        self.sock.close()
        self.thread.join(timeout=1)


class FakeMerossDevice:
    def __init__(self, uuid, dev_type, is_light=True):
        self.uuid = uuid
        self.dev_type = dev_type
        self.is_light = is_light
        self.key = TEST_KEY
        self.lock = threading.Lock()
        self.on = 0
        self.luminance = 80
        self.temperature = 50
        self.rgb = 0xFFFFFF
        self.capacity = 6  # TEMP | LUM
        self.requests = []
        self.bad_sigs = 0

    def handle_post(self, body):
        hdr = body.get('header', {})
        payload = body.get('payload', {})
        msg_id = hdr.get('messageId', '')
        ts = str(hdr.get('timestamp', ''))
        sign = hdr.get('sign', '')
        ns = hdr.get('namespace', '')
        method = hdr.get('method', '')
        expected = md5_hex(msg_id + self.key + ts)
        if sign != expected:
            with self.lock:
                self.bad_sigs += 1
            return {
                'header': {'messageId': msg_id, 'namespace': ns, 'method': 'ERROR', 'payloadVersion': 1, 'timestamp': int(ts or 0)},
                'payload': {'error': {'code': 5001, 'detail': 'sign error'}},
            }
        with self.lock:
            self.requests.append((method, ns, payload))
            if ns == 'Appliance.System.All' and method == 'GET':
                digest = {'togglex': [{'channel': 0, 'onoff': self.on}]}
                if self.is_light:
                    digest['light'] = {
                        'capacity': self.capacity,
                        'onoff': self.on,
                        'luminance': self.luminance,
                        'temperature': self.temperature,
                        'rgb': self.rgb,
                    }
                return {
                    'header': {'messageId': msg_id, 'namespace': ns, 'method': 'GETACK', 'payloadVersion': 1, 'timestamp': int(ts)},
                    'payload': {
                        'all': {
                            'system': {'hardware': {'type': self.dev_type, 'uuid': self.uuid}},
                            'digest': digest,
                        }
                    },
                }
            if ns == 'Appliance.Control.ToggleX' and method == 'SET':
                tx = payload.get('togglex', {})
                self.on = 1 if tx.get('onoff') else 0
                return {
                    'header': {'messageId': msg_id, 'namespace': ns, 'method': 'SETACK', 'payloadVersion': 1, 'timestamp': int(ts)},
                    'payload': {},
                }
            if ns == 'Appliance.Control.Light' and method == 'SET':
                lt = payload.get('light', {})
                if 'onoff' in lt:
                    self.on = 1 if lt['onoff'] else 0
                if 'luminance' in lt:
                    self.luminance = max(1, min(100, int(lt['luminance'])))
                if 'temperature' in lt:
                    self.temperature = max(1, min(100, int(lt['temperature'])))
                if 'rgb' in lt:
                    self.rgb = int(lt['rgb']) & 0xFFFFFF
                if 'capacity' in lt:
                    self.capacity = int(lt['capacity'])
                return {
                    'header': {'messageId': msg_id, 'namespace': ns, 'method': 'SETACK', 'payloadVersion': 1, 'timestamp': int(ts)},
                    'payload': {},
                }
        return {
            'header': {'messageId': msg_id, 'namespace': ns, 'method': 'ERROR', 'payloadVersion': 1, 'timestamp': int(ts or 0)},
            'payload': {'error': {'code': 5000, 'detail': 'unknown namespace'}},
        }


def make_lan_server(bind_ip, port, device):
    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, fmt, *args):
            pass

        def do_POST(self):
            n = int(self.headers.get('Content-Length', '0'))
            raw = self.rfile.read(n)
            body = json.loads(raw.decode('utf-8'))
            resp = device.handle_post(body)
            data = json.dumps(resp).encode('utf-8')
            self.send_response(200)
            self.send_header('Content-Type', 'application/json')
            self.send_header('Content-Length', str(len(data)))
            self.end_headers()
            self.wfile.write(data)

    srv = http.server.ThreadingHTTPServer((bind_ip, port), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


class FakeCloudState:
    def __init__(self):
        self.redirect_done = False
        self.signin_calls = []
        self.devlist_calls = []
        self.sig_ok = True
        self.fail_auth = False


def make_cloud_server(state):
    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, fmt, *args):
            pass

        def do_POST(self):
            n = int(self.headers.get('Content-Length', '0'))
            raw = self.rfile.read(n)
            body = json.loads(raw.decode('utf-8'))
            ts = str(body.get('timestamp', ''))
            nonce = body.get('nonce', '')
            params = body.get('params', '')
            sign = body.get('sign', '')
            expected = md5_hex(SALT + ts + nonce + params)
            if sign != expected:
                state.sig_ok = False
                resp = {'apiStatus': 1004, 'info': 'bad signature', 'data': {}}
            elif self.path == '/v1/Auth/signIn':
                req_data = json.loads(base64.b64decode(params).decode('utf-8'))
                state.signin_calls.append(req_data)
                if state.fail_auth:
                    resp = {'apiStatus': 1002, 'info': 'wrong password', 'data': {}}
                elif not state.redirect_done:
                    state.redirect_done = True
                    resp = {'apiStatus': 1030, 'info': 'redirect', 'data': {'domain': 'http://127.0.0.1:%d' % CLOUD_PORT}}
                elif req_data.get('email') == TEST_EMAIL and req_data.get('password') == md5_hex(TEST_PASS):
                    resp = {
                        'apiStatus': 0,
                        'info': 'success',
                        'data': {
                            'key': TEST_KEY,
                            'token': TEST_TOKEN,
                            'userid': '9999',
                            'domain': 'http://127.0.0.1:%d' % CLOUD_PORT,
                        },
                    }
                else:
                    resp = {'apiStatus': 1002, 'info': 'bad creds', 'data': {}}
            elif self.path == '/v1/Device/devList':
                auth = self.headers.get('Authorization', '')
                state.devlist_calls.append(auth)
                if auth != 'Basic ' + TEST_TOKEN:
                    resp = {'apiStatus': 1022, 'info': 'unauthorized', 'data': []}
                else:
                    resp = {
                        'apiStatus': 0,
                        'info': 'success',
                        'data': [
                            {'uuid': UUID_BULB1, 'devName': 'Theatre Sconce', 'deviceType': 'msl120', 'channels': [{}], 'onlineStatus': 1},
                            {'uuid': UUID_BULB2, 'devName': 'Theatre Back', 'deviceType': 'msl120', 'channels': [{}], 'onlineStatus': 1},
                            {'uuid': UUID_PLUG1, 'devName': 'Subwoofer Plug', 'deviceType': 'mss110', 'channels': [{}], 'onlineStatus': 1},
                            {'uuid': UUID_HUB1, 'devName': 'Irrigation Hub', 'deviceType': 'msh400', 'channels': [{}], 'onlineStatus': 1},
                            {'uuid': UUID_SNS1, 'devName': 'Temp Sensor', 'deviceType': 'ms100', 'channels': [], 'onlineStatus': 1},
                            {'uuid': UUID_SNS2, 'devName': 'Door Sensor', 'deviceType': 'ms200', 'channels': [], 'onlineStatus': 1},
                        ],
                    }
            else:
                resp = {'apiStatus': 404, 'info': 'not found', 'data': {}}
            data = json.dumps(resp).encode('utf-8')
            self.send_response(200)
            self.send_header('Content-Type', 'application/json')
            self.send_header('Content-Length', str(len(data)))
            self.end_headers()
            self.wfile.write(data)

    srv = http.server.ThreadingHTTPServer(('127.0.0.1', CLOUD_PORT), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


def write_hub_fetch_shim(path):
    code = """#!/usr/bin/env python3
import sys, urllib.request, urllib.error
args = sys.argv[1:]
method, hdr_file, data_file, status_file, url = 'GET', None, None, None, ''
i = 0
while i < len(args):
    a = args[i]
    if a == '-X': method = args[i+1]; i += 2
    elif a == '--header-file': hdr_file = args[i+1]; i += 2
    elif a == '--data-file': data_file = args[i+1]; i += 2
    elif a == '--status-file': status_file = args[i+1]; i += 2
    elif a in ('--ca', '--max', '-o', '-T'): i += 2
    elif a.startswith('--'): i += 1
    else: url = a; i += 1
headers = {}
if hdr_file:
    for line in open(hdr_file):
        if ':' in line:
            k, v = line.split(':', 1)
            headers[k.strip()] = v.strip()
body = open(data_file, 'rb').read() if data_file else None
req = urllib.request.Request(url, data=body, headers=headers, method=method)
try:
    with urllib.request.urlopen(req, timeout=5) as r:
        data = r.read()
        code = r.status
except urllib.error.HTTPError as e:
    data = e.read()
    code = e.code
except Exception:
    data = b''
    code = 0
if status_file:
    open(status_file, 'w').write('status=%d\\nfingerprint=\\nerror=%s\\n' % (code, '' if code else 'connect failed'))
sys.stdout.buffer.write(data)
"""
    with open(path, 'w') as f:
        f.write(code)
    os.chmod(path, 0o755)


class FakeHubApi:
    def __init__(self):
        self.devices = []
        self.lock = threading.Lock()
        api = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                pass

            def do_GET(self):
                if self.path.startswith('/api/inventory'):
                    with api.lock:
                        payload = json.dumps({'devices': api.devices}).encode('utf-8')
                    self.send_response(200)
                    self.send_header('Content-Type', 'application/json')
                    self.send_header('Content-Length', str(len(payload)))
                    self.end_headers()
                    self.wfile.write(payload)
                else:
                    self.send_response(404)
                    self.end_headers()

        self.srv = http.server.ThreadingHTTPServer(('127.0.0.1', HUB_API_PORT), Handler)
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()

    def set_devices(self, devs):
        with self.lock:
            self.devices = devs

    def close(self):
        self.srv.shutdown()
        self.srv.server_close()


class MiniHub:
    def __init__(self, binary, work):
        self.work = os.path.abspath(work)
        self.dir = os.path.join(self.work, 'meross')
        self.data = os.path.join(self.work, 'data')
        self.sock = os.path.join(self.work, 'meross.sock')
        self.hub_sock = os.path.join(self.work, 'hub.sock')
        self.log_path = os.path.join(self.work, 'plugin.log')
        self.status_path = '/tmp/plugins/meross.status'
        os.makedirs(self.dir, exist_ok=True)
        os.makedirs(self.data, exist_ok=True)
        os.makedirs('/tmp/plugins', exist_ok=True)
        for p in (self.sock, self.hub_sock, self.status_path):
            if os.path.exists(p):
                os.unlink(p)
        write_hub_fetch_shim(os.path.join(self.dir, 'hub_fetch'))
        self.bin = os.path.join(self.dir, 'meross')
        shutil.copy(binary, self.bin)
        os.chmod(self.bin, 0o755)
        self.hub = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
        self.hub.bind(self.hub_sock)
        self.answers = []
        self.asked = 0
        self.log = open(self.log_path, 'w')
        env = dict(os.environ)
        env.update(
            HARMONY_PLUGIN_ID='meross',
            HARMONY_SOCKET=self.sock,
            HARMONY_HUB_SOCKET=self.hub_sock,
            HARMONY_PLUGIN_DATA=self.data,
            HARMONY_EVENTS='config_changed',
            ASAN_OPTIONS='verify_asan_link_order=0:detect_leaks=0',
        )
        self.proc = subprocess.Popen([self.bin, self.sock], cwd=self.dir, env=env,
                                     stdin=subprocess.DEVNULL, stdout=self.log, stderr=subprocess.STDOUT)
        assert wait_for(lambda: os.path.exists(self.sock), 3.0), 'plugin did not bind socket'

    def drain(self, timeout=0.0):
        self.hub.settimeout(max(timeout, 0.01))
        try:
            data = self.hub.recv(8192)
        except socket.timeout:
            return None
        msg = json.loads(data.decode('utf-8'))
        self.answers.append(msg)
        return msg

    def send(self, command, action='tap', device_id='1', value=0, config=None, ts=None, req_id=None, **extra):
        self.asked += 1
        rid = req_id or ('r-%d' % self.asked)
        msg = {
            'id': rid,
            'plugin_id': 'meross',
            'device_id': str(device_id),
            'command': command,
            'action': action,
            'value': value,
            'ts': ts if ts is not None else int(time.clock_gettime(time.CLOCK_MONOTONIC) * 1000),
            'config': config or {},
        }
        msg.update(extra)
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as s:
            s.sendto(json.dumps(msg).encode('utf-8'), self.sock)
        return rid

    def send_setup(self, action, params=None):
        self.asked += 1
        rid = 's-%d' % self.asked
        msg = {'request_id': rid, 'action': action, 'params': params or {}}
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as s:
            s.sendto(json.dumps(msg).encode('utf-8'), self.sock)
        return rid

    def send_event(self, name, data):
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as s:
            s.sendto(json.dumps({'event': name, 'data': data}).encode('utf-8'), self.sock)

    def wait_reply(self, rid, timeout=5.0):
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            for a in self.answers:
                if a.get('id') == rid:
                    return a
            self.drain(0.05)
        return None

    def wait_state(self, device_id, pred, timeout=5.0):
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            for a in reversed(self.answers):
                if a.get('reporter') == 'meross':
                    for st in a.get('states', []):
                        if str(st.get('device')) == str(device_id) and pred(st):
                            return st
            self.drain(0.05)
        return None

    def clear_answers(self):
        while self.drain(0.01) is not None:
            pass
        self.answers.clear()

    def stop(self):
        if self.proc.poll() is None:
            self.proc.send_signal(signal.SIGTERM)
            try:
                self.proc.wait(timeout=2)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait()
        self.hub.close()
        self.log.close()


def run_tests(binary, work):
    if os.path.exists(work):
        shutil.rmtree(work)
    os.makedirs(work, exist_ok=True)

    cloud_state = FakeCloudState()
    cloud_srv = make_cloud_server(cloud_state)
    bulb1 = FakeMerossDevice(UUID_BULB1, 'msl120', is_light=True)
    bulb2 = FakeMerossDevice(UUID_BULB2, 'msl120', is_light=True)
    plug1 = FakeMerossDevice(UUID_PLUG1, 'mss110', is_light=False)
    lan1 = make_lan_server('127.0.0.1', MEROSS_PORT, bulb1)

    # Try binding a second loopback IP (works on Linux CI; falls back cleanly on macOS)
    lan2 = None
    bulb2_ip = '127.0.0.1'
    try:
        lan2 = make_lan_server('127.0.0.2', MEROSS_PORT, bulb2)
        bulb2_ip = '127.0.0.2'
    except OSError:
        bulb2 = bulb1  # Same loopback server handles both fan-out POSTs on macOS

    mdns = FakeMdnsServer(MDNS_PORT, [
        ('MSL120-2b61._hap._tcp.local.', 'meross-msl120da-2b61.local.', '127.0.0.1', 80),
        ('MSL120-354e._hap._tcp.local.', 'meross-msl120da-354e.local.', bulb2_ip, 80),
        ('MSS110-b515._hap._tcp.local.', 'meross-mss110-b515.local.', '127.0.0.1', 80),
    ])
    hub_api = FakeHubApi()
    hub = MiniHub(binary, work)

    try:
        print('[*] Cloud sign-in, 1030 redirect, devList & credential hygiene')
        # Wrong password must fail cleanly and NOT write auth key
        cloud_state.fail_auth = True
        hub.send('discover', action='start_pair', config={'email': TEST_EMAIL, 'password': 'wrong'})
        check('wrong password fails pairing',
              wait_for(lambda: os.path.exists(hub.status_path) and json.load(open(hub.status_path)).get('stage') == 'error', 4.0))
        auth_file = os.path.join(hub.data, 'auth')
        check('auth file not created on failed login', not os.path.exists(auth_file))

        # Valid login through setup RPC (exercises 1030 redirect + devList + mDNS)
        cloud_state.fail_auth = False
        cloud_state.redirect_done = False
        sid = hub.send_setup('connect', {'email': TEST_EMAIL, 'password': TEST_PASS})
        srep = hub.wait_reply(sid, timeout=5.0)
        check('setup connect succeeds', bool(srep and srep.get('ok')), str(srep))
        check('cloud signature valid', cloud_state.sig_ok)
        check('cloud 1030 redirect retried signIn', len(cloud_state.signin_calls) >= 3, str(len(cloud_state.signin_calls)))
        check('devList used Basic token', cloud_state.devlist_calls and cloud_state.devlist_calls[-1] == 'Basic ' + TEST_TOKEN)
        check('setup clears email & password fields', srep and srep.get('data', {}).get('clear_fields') == ['email', 'password'], str(srep))

        # Verify auth file permissions & zero credential leak
        check('auth file created', os.path.exists(auth_file))
        mode = stat.S_IMODE(os.stat(auth_file).st_mode)
        check('auth file mode is 0600', mode == 0o600, oct(mode))
        auth_text = open(auth_file).read()
        check('auth file contains local key', TEST_KEY in auth_text)
        check('auth file has NO email', TEST_EMAIL not in auth_text)
        check('auth file has NO password', TEST_PASS not in auth_text)
        check('auth file has NO cloud token', TEST_TOKEN not in auth_text)
        check('mDNS discovery ran and matched 127.0.0.1', mdns.queries >= 1 and '127.0.0.1' in auth_text, auth_text)

        # Pick list via start_pair (reusing saved key, zero cloud calls)
        if os.path.exists(hub.status_path):
            os.unlink(hub.status_path)
        calls_before = len(cloud_state.signin_calls)
        hub.send('discover', action='start_pair', config={})
        check('start_pair completes', wait_for(lambda: os.path.exists(hub.status_path), 4.0))
        status = json.load(open(hub.status_path))
        check('start_pair ok', status.get('ok') is True, str(status))
        check('start_pair made zero cloud calls', len(cloud_state.signin_calls) == calls_before)
        items = status.get('items', [])
        item_ids = {it['id'] for it in items}
        check('picker includes MSL120 & MSS110', {UUID_BULB1, UUID_BULB2, UUID_PLUG1}.issubset(item_ids), str(item_ids))
        check('picker filters out MSH400 hub & sensors', not ({UUID_HUB1, UUID_SNS1, UUID_SNS2} & item_ids), str(item_ids))

        print('[*] Register device in Hub inventory & test light controls')
        hub_api.set_devices([{
            'id': '10',
            'name': 'Theatre Sconce',
            'plugin': 'meross',
            'stateSource': 'plugin',
            'config': {'device_id': UUID_BULB1, 'brightness_step': 10},
        }])
        hub.send_event('config_changed', {'files': ['devices']})
        st0 = hub.wait_state('10', lambda s: s.get('available') is True, timeout=4.0)
        check('initial live poll reported state', bool(st0), str(st0))

        # PowerOn
        hub.clear_answers()
        r = hub.send('PowerOn', device_id='10')
        check('PowerOn ok', bool((hub.wait_reply(r) or {}).get('ok')))
        check('bulb1 physically turned on', bulb1.on == 1)
        st = hub.wait_state('10', lambda s: s.get('power') == 'on', timeout=3.0)
        check('reported power=on', bool(st), str(st))

        # Brightness 60
        hub.clear_answers()
        r = hub.send('Brightness', device_id='10', value=60)
        check('Brightness 60 ok', bool((hub.wait_reply(r) or {}).get('ok')))
        check('bulb1 luminance=60', bulb1.luminance == 60, str(bulb1.luminance))
        st = hub.wait_state('10', lambda s: s.get('level') == 0.6, timeout=3.0)
        check('reported level=0.6', bool(st), str(st))

        # BrightnessUp / Down (tap, hold repeat, stale repeat dropped)
        r = hub.send('BrightnessUp', action='tap', device_id='10')
        check('BrightnessUp tap ok', bool((hub.wait_reply(r) or {}).get('ok')))
        check('luminance stepped 60->70', bulb1.luminance == 70, str(bulb1.luminance))
        r = hub.send('BrightnessUp', action='repeat', device_id='10')
        check('BrightnessUp repeat ok', bool((hub.wait_reply(r) or {}).get('ok')))
        check('luminance stepped 70->80', bulb1.luminance == 80, str(bulb1.luminance))
        stale_ts = int(time.clock_gettime(time.CLOCK_MONOTONIC) * 1000) - 2500
        r = hub.send('BrightnessUp', action='repeat', device_id='10', ts=stale_ts)
        srep = hub.wait_reply(r)
        check('stale repeat rejected', srep and srep.get('ok') is False, str(srep))
        check('luminance unchanged after stale repeat', bulb1.luminance == 80, str(bulb1.luminance))
        r = hub.send('BrightnessDown', action='tap', device_id='10')
        check('BrightnessDown ok', bool((hub.wait_reply(r) or {}).get('ok')))
        check('luminance stepped 80->70', bulb1.luminance == 70, str(bulb1.luminance))

        # White 2700 K (warm) & 6500 K (cool)
        hub.clear_answers()
        r = hub.send('White', device_id='10', value=2700)
        check('White 2700K ok', bool((hub.wait_reply(r) or {}).get('ok')))
        check('bulb1 temperature=1 & capacity=6', bulb1.temperature == 1 and bulb1.capacity == 6,
              't=%d c=%d' % (bulb1.temperature, bulb1.capacity))
        st = hub.wait_state('10', lambda s: s.get('color_temp') == 0.0 and s.get('hue') is None, timeout=3.0)
        check('reported color_temp=0.0 hue=null', bool(st), str(st))

        hub.clear_answers()
        r = hub.send('White', device_id='10', value=6500)
        check('White 6500K ok', bool((hub.wait_reply(r) or {}).get('ok')))
        check('bulb1 temperature=100', bulb1.temperature == 100, str(bulb1.temperature))
        st = hub.wait_state('10', lambda s: s.get('color_temp') == 1.0 and s.get('hue') is None, timeout=3.0)
        check('reported color_temp=1.0 hue=null', bool(st), str(st))

        # Color 0 (red), 120 (green), 240 (blue)
        hub.clear_answers()
        r = hub.send('Color', device_id='10', value=120)
        check('Color 120 (green) ok', bool((hub.wait_reply(r) or {}).get('ok')))
        check('bulb1 rgb=0x00FF00 & capacity=5', bulb1.rgb == 0x00FF00 and bulb1.capacity == 5,
              'rgb=%06x cap=%d' % (bulb1.rgb, bulb1.capacity))
        st = hub.wait_state('10', lambda s: s.get('color_temp') is None and s.get('hue') is not None and abs(s['hue'] - 0.333) < 0.02, timeout=3.0)
        check('reported hue~0.333 color_temp=null', bool(st), str(st))

        r = hub.send('Color', device_id='10', value=0)
        check('Color 0 (red) ok', bool((hub.wait_reply(r) or {}).get('ok')) and bulb1.rgb == 0xFF0000)
        r = hub.send('Color', device_id='10', value=240)
        check('Color 240 (blue) ok', bool((hub.wait_reply(r) or {}).get('ok')) and bulb1.rgb == 0x0000FF)

        # Brightness 0 turns off & reports level=0.0
        hub.clear_answers()
        r = hub.send('Brightness', device_id='10', value=0)
        check('Brightness 0 ok', bool((hub.wait_reply(r) or {}).get('ok')))
        check('bulb1 turned off by Brightness 0', bulb1.on == 0)
        st = hub.wait_state('10', lambda s: s.get('power') == 'off' and s.get('level') == 0.0, timeout=3.0)
        check('reported power=off level=0.0', bool(st), str(st))

        # External state change sync
        hub.clear_answers()
        with bulb1.lock:
            bulb1.on = 1
            bulb1.luminance = 42
            bulb1.capacity = 6
            bulb1.temperature = 50
        st = hub.wait_state('10', lambda s: s.get('power') == 'on' and s.get('level') == 0.42, timeout=4.0)
        check('external state change synced via local poll', bool(st), str(st))

        # PowerToggle
        r = hub.send('PowerToggle', device_id='10')
        check('PowerToggle ok (on->off)', bool((hub.wait_reply(r) or {}).get('ok')) and bulb1.on == 0)

        # Grouping (comma-separated UUIDs fan out to both targets)
        print('[*] Multi-bulb grouping & Refresh')
        hub_api.set_devices([{
            'id': '11',
            'name': 'Theatre Group',
            'plugin': 'meross',
            'stateSource': 'plugin',
            'config': {'device_id': UUID_BULB1 + ',' + UUID_BULB2},
        }])
        hub.send_event('config_changed', {'files': ['devices']})
        time.sleep(0.4)
        before_reqs = len(bulb1.requests) + (len(bulb2.requests) if bulb2 is not bulb1 else 0)
        r = hub.send('PowerOn', device_id='11')
        check('grouped PowerOn ok', bool((hub.wait_reply(r) or {}).get('ok')))
        after_reqs = len(bulb1.requests) + (len(bulb2.requests) if bulb2 is not bulb1 else 0)
        check('grouped PowerOn fanned out to 2 targets', after_reqs - before_reqs >= 2, 'delta=%d' % (after_reqs - before_reqs))
        r = hub.send('Refresh', device_id='11')
        check('Refresh ok', bool((hub.wait_reply(r) or {}).get('ok')))

        # Offline manual mode (host + key without cloud)
        print('[*] Manual offline mode & key mismatch error')
        hub.clear_answers()
        r = hub.send('PowerOff', device_id='12', config={'host': '127.0.0.1', 'key': TEST_KEY})
        check('manual host+key PowerOff ok', bool((hub.wait_reply(r) or {}).get('ok')) and bulb1.on == 0)

        r = hub.send('PowerOn', device_id='12', config={'host': '127.0.0.1', 'key': 'wrong-local-key'})
        bad_rep = hub.wait_reply(r)
        check('wrong local key reports 5001 mismatch', bad_rep and bad_rep.get('ok') is False and '5001' in bad_rep.get('reason', ''), str(bad_rep))

        # Check logs contain zero sensitive values
        hub.log.flush()
        log_text = open(hub.log_path, errors='replace').read()
        check('plugin log has NO email', TEST_EMAIL not in log_text)
        check('plugin log has NO password', TEST_PASS not in log_text)
        check('plugin log has NO cloud token', TEST_TOKEN not in log_text)
        check('plugin log has NO local key', TEST_KEY not in log_text)

        # Verify plug1 variable isn't unused
        check('plug1 uuid in controllable list', UUID_PLUG1 in item_ids)

    finally:
        hub.stop()
        hub_api.close()
        mdns.close()
        lan1.shutdown()
        lan1.server_close()
        if lan2:
            lan2.shutdown()
            lan2.server_close()
        cloud_srv.shutdown()
        cloud_srv.server_close()

    # On Linux CI, also run scripts/fake_hub.py check_rules()
    if sys.platform.startswith('linux'):
        print('[*] scripts/fake_hub.py check_rules()')
        from fake_hub import check_rules, failures as fh_failures
        rule_dev = FakeMerossDevice(UUID_BULB1, 'msl120', is_light=True)
        rule_srv = make_lan_server('127.0.0.1', MEROSS_PORT, rule_dev)
        try:
            seen_q = []
            orig_handle = rule_dev.handle_post
            def tap_handle(b):
                res = orig_handle(b)
                if b.get('header', {}).get('method') == 'SET':
                    seen_q.append(b)
                return res
            rule_dev.handle_post = tap_handle

            def seen(timeout):
                end = time.monotonic() + timeout
                while time.monotonic() < end:
                    if seen_q:
                        return seen_q.pop(0)
                    time.sleep(0.02)
                return None

            check_rules(
                binary, os.path.join(work, 'rules'), MANIFEST,
                {'host': '127.0.0.1', 'key': TEST_KEY},
                'PowerOn', seen=seen, once='PowerOn', hold='BrightnessUp', replies=True,
            )
            failures.extend(fh_failures)
        finally:
            rule_srv.shutdown()
            rule_srv.server_close()


def main():
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    run_tests(sys.argv[1], sys.argv[2])
    if failures:
        print('\nFAILURES (%d):' % len(failures))
        for f in failures:
            print('  - ' + f)
        sys.exit(1)
    print('\n[+] All meross tests passed')


if __name__ == '__main__':
    main()
