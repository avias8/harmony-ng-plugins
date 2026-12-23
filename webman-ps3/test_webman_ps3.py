#!/usr/bin/env python3
"""webman-ps3 against fake PS3s: webMAN MOD's HTTP server on 127.0.0.2-127.0.0.4 (port 18080),
an ordinary web server on 127.0.0.5 (not a PS3), and the Hub's socket for replies and state.
127.0.0.9 is a console that is off (nothing listens there).
Usage: test_webman_ps3.py <binary> <work dir>   (built with -DWEBMAN_STATE_MS=1500)"""
import http.server, json, os, queue, socket, sys, threading, time
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'scripts'))
from fake_ws import Plugin, check, failures, wait_for  # noqa: E402

BIN, WORK = sys.argv[1], sys.argv[2]
PORT = 18080
hits = queue.Queue()   # (ip, path)
ADMIN = {'127.0.0.4': 'secret'}  # this console has webMAN's admin mode on


class WebMan(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        ip = self.server.server_address[0]
        pwd = ADMIN.get(ip)
        path = self.path
        if pwd and path.startswith(('/shutdown.ps3', '/restart.ps3')):
            if path.endswith('pwd=' + pwd):
                path = path[:path.rindex('pwd=') - 1]
            else:
                hits.put((ip, 'refused ' + path))
                self.reply(400)
                return
        hits.put((ip, path))
        self.reply(200)

    def reply(self, code):
        # webMAN MOD's own answer (include/init/html.h HTML_RESPONSE_FMT): no Content-Length
        self.wfile.write(('HTTP/1.1 %d OK\r\nX-PS3-Info: [%s]\r\nContent-Type: text/html;charset=UTF-8\r\n'
                          'Cache-Control: no-cache\r\n\r\n<html>webMAN MOD</html>' % (code, self.path)).encode())
        self.close_connection = True

    def log_message(self, *a):
        pass


class Other(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        hits.put((self.server.server_address[0], self.path))
        self.send_response(200)
        self.send_header('Content-Length', '2')
        self.end_headers()
        self.wfile.write(b'ok')

    def log_message(self, *a):
        pass


for ip, h in (('127.0.0.2', WebMan), ('127.0.0.3', WebMan), ('127.0.0.4', WebMan), ('127.0.0.5', Other)):
    srv = http.server.ThreadingHTTPServer((ip, PORT), h)
    threading.Thread(target=srv.serve_forever, daemon=True).start()

hub_path = os.path.join(WORK, 'hub.sock')
os.makedirs(WORK, exist_ok=True)
if os.path.exists(hub_path):
    os.unlink(hub_path)
hub = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
hub.bind(hub_path)
hub.settimeout(0.2)


def hub_msgs(timeout=3.0, want=None):
    """Datagrams the plugin sent the Hub until want(msg) or the timeout"""
    out, end = [], time.time() + timeout
    while time.time() < end:
        try:
            m = json.loads(hub.recv(8192))
        except socket.timeout:
            continue
        out.append(m)
        if want and want(m):
            break
    return out


def reply_for(rid, timeout=4.0):
    for m in hub_msgs(timeout, lambda m: m.get('id') == rid):
        if m.get('id') == rid:
            return m
    return None


def drain():
    got = []
    while True:
        try:
            got.append(hits.get(timeout=0.3))
        except queue.Empty:
            return sorted(got)


ALL = 'left=127.0.0.2, 127.0.0.3; right=127.0.0.4'
CFG = {'hosts': ALL, 'port': PORT, 'password': 'secret'}
p = Plugin(BIN, WORK, 'webman-ps3', env_extra={'HARMONY_HUB_SOCKET': hub_path})
try:
    # every console at once; the admin-mode console gets the password on a second try
    t0 = time.time()
    p.send('PowerOff', id='1', device_id='7', config=CFG)
    r = reply_for('1')
    check('PowerOff -> ok', r and r['ok'])
    check('PowerOff answered quickly', time.time() - t0 < 2.0)
    check('PowerOff -> /shutdown.ps3 on all three (one refused, then with the password)',
          drain() == [('127.0.0.2', '/shutdown.ps3'), ('127.0.0.3', '/shutdown.ps3'),
                      ('127.0.0.4', '/shutdown.ps3'), ('127.0.0.4', 'refused /shutdown.ps3')])

    p.send('PowerOffForce@1', id='1b', device_id='7', config=CFG)
    check('PowerOffForce@1 -> ok', (reply_for('1b') or {}).get('ok'))
    check('PowerOffForce@1 -> /shutdown.ps3?off', drain() == [('127.0.0.2', '/shutdown.ps3?off')])

    # targets: a group, a number, a host
    p.send('Restart@left', id='2', device_id='7', config=CFG)
    check('Restart@left -> ok', (reply_for('2') or {}).get('ok'))
    check('Restart@left -> the two consoles of left',
          drain() == [('127.0.0.2', '/restart.ps3'), ('127.0.0.3', '/restart.ps3')])
    p.send('Beep@3', id='3', device_id='7', config=CFG)
    reply_for('3')
    check('Beep@3 -> the third console', drain() == [('127.0.0.4', '/beep.ps3?1')])
    p.send('ExitToXMB@127.0.0.3', id='4', device_id='7', config=CFG)
    reply_for('4')
    check('ExitToXMB@<host> -> that console', drain() == [('127.0.0.3', '/xmb.ps3$exit')])
    p.send('PowerOff@nowhere', id='5', device_id='7', config=CFG)
    r = reply_for('5')
    check('unknown target -> refused, nothing sent', r and not r['ok'] and drain() == [])

    # popup text, a raw web command, a raw command with '@' in it
    p.send('Popup:Race over!@right', id='6', device_id='7', config=CFG)
    reply_for('6')
    check('Popup:<text>@right -> /popup.ps3?<encoded>', drain() == [('127.0.0.4', '/popup.ps3?Race%20over%21')])
    p.send('/pad.ps3?cross|1|cross', id='7', device_id='7', config=CFG)
    reply_for('7')
    check('raw path -> sent as written to all', [h[1] for h in drain()] == ['/pad.ps3?cross|1|cross'] * 3)
    p.send('/popup.ps3@', id='8', device_id='7', config=CFG)
    reply_for('8')
    check("raw path ending in '@' -> not a target", [h[1] for h in drain()] == ['/popup.ps3@'] * 3)

    # keys: a held direction repeats, a held button acts once
    for a in ('press', 'repeat', 'repeat', 'release'):
        p.send('DirectionUp@1', a, device_id='7', config=CFG)
    check('held DirectionUp -> press and each repeat', drain() == [('127.0.0.2', '/pad.ps3?up')] * 3)
    for a in ('press', 'repeat', 'release'):
        p.send('Select@1', a, device_id='7', config=CFG)
    check('held Select -> once, as accept', drain() == [('127.0.0.2', '/pad.ps3?accept')])

    # a console that is off: PowerOff still ok, another command reports it
    OFF = {'hosts': '127.0.0.2, 127.0.0.9', 'port': PORT}
    p.send('PowerOff', id='9', device_id='8', config=OFF)
    r = reply_for('9')
    check('PowerOff with one console already off -> ok', r and r['ok'])
    p.send('Restart', id='10', device_id='8', config=OFF)
    r = reply_for('10')
    check('Restart with one console off -> not ok, names it', r and not r['ok'] and '127.0.0.9' in r.get('reason', ''))
    drain()
    p.send('Restart', id='11', device_id='9', config={'hosts': '127.0.0.4', 'port': PORT})
    r = reply_for('11')
    check('admin mode, no password -> refused, says why', r and not r['ok'] and 'password' in r.get('reason', ''))
    drain()
    p.send('Nonsense', id='12', device_id='7', config=CFG)
    r = reply_for('12')
    check('unknown command -> not ok', r and not r['ok'])

    # state: every known device, consoles that answer counted
    st = {}
    for m in hub_msgs(5.0, lambda m: m.get('reporter') == 'webman-ps3' and len(m.get('states', [])) == 3):
        if m.get('reporter') == 'webman-ps3':
            st = {s['device']: s for s in m['states']}
    check('state: device 7 on, 3 of 3', st.get('7', {}).get('power') == 'on' and st['7'].get('app') == '3 of 3 on')
    check('state: device 8 on, 1 of 2', st.get('8', {}).get('app') == '1 of 2 on')
    check('state: devices kept for the next start', os.path.exists(os.path.join(p.data, 'devices')))

    # Find PS3s: the webMAN consoles on 127.0.0.0/24, not the ordinary web server
    p.clear_status()
    p.send('pair', 'start_pair', host='127.0.0.1', port=PORT)
    s = p.status(8)
    check('Find PS3s -> the three webMAN consoles', s and s['ok'] and s['stage'] == 'done' and
          s['config']['hosts'] == '127.0.0.2, 127.0.0.3, 127.0.0.4')
    check('Find PS3s -> a pick list of the same consoles',
          s and [i['id'] for i in s.get('items', [])] == ['127.0.0.2', '127.0.0.3', '127.0.0.4']
          and all(i['label'] and i['detail'] for i in s['items']))
    drain()
finally:
    rc = p.stop()
check('stops on SIGTERM', rc == 0)

# a new start reports the devices it knew
p = Plugin(BIN, WORK, 'webman-ps3', env_extra={'HARMONY_HUB_SOCKET': hub_path})
try:
    got = hub_msgs(5.0, lambda m: m.get('reporter') == 'webman-ps3')
    check('after a restart: state reported without a command',
          any(m.get('reporter') == 'webman-ps3' and len(m['states']) == 3 for m in got))
finally:
    p.stop()
print('webman-ps3: %s' % ('all passed' if not failures else '%d FAILED' % len(failures)))
sys.exit(1 if failures else 0)
