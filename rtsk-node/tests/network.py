"""Exercise invitation, MQTT, P4 and revocation through public interfaces."""
import json
import os
from pathlib import Path
import pty
import select
import socket
import subprocess
import sys
import tempfile
import time

BIN = sys.argv[1]


def cli(*args):
    return subprocess.check_output([BIN, *args], timeout=10, text=True).strip()


def terminal(*args):
    pid, fd = pty.fork()
    if not pid:
        os.execl(BIN, BIN, *args)
    output = b''
    try:
        while True:
            if not select.select([fd], [], [], 10)[0]:
                os.kill(pid, 9)
                raise TimeoutError(args)
            try:
                chunk = os.read(fd, 4096)
            except OSError:
                break
            if not chunk:
                break
            output += chunk
            if output.endswith(b'Passphrase: '):
                time.sleep(0.03)
                os.write(fd, b'long test passphrase\n')
    finally:
        os.close(fd)
        _, status = os.waitpid(pid, 0)
    assert status == 0, (args, output)


def ports(kind):
    group = [socket.socket(type=kind) for _ in range(3)]
    for s in group:
        s.bind(('127.0.0.1', 0))
    return [s.getsockname()[1] for s in group]


def string(b):
    return len(b).to_bytes(2, 'big') + b


def request(s, kind, data):
    s.sendall(bytes([kind, len(data)]) + data)
    return receive(s)


def receive(s):
    kind = s.recv(1)[0]
    length, mult = 0, 1
    while True:
        x = s.recv(1)[0]
        length += (x & 127) * mult
        if x < 128:
            break
        mult *= 128
    return kind, s.recv(length, socket.MSG_WAITALL)


def connect(port):
    until = time.monotonic() + 5
    while True:
        try:
            s = socket.create_connection(('127.0.0.1', port), timeout=5)
            break
        except ConnectionRefusedError:
            if time.monotonic() > until:
                raise
            time.sleep(.05)
    kind, reply = request(s, 0x10, string(b'MQTT') + bytes([5, 194, 0, 60, 0]) +
                          string(b'e2e') + string(b'u') + string(b'secret'))
    assert kind == 0x20 and reply[1] == 0, reply
    return s


def publish(s, path, value, reason=0):
    kind, reply = request(s, 0x33, string(path) + b'\0\x01\0' + value)
    assert kind == 0x40 and (reply[2:3] or b'\0') == bytes([reason]), reply


def wait_for(condition):
    until = time.monotonic() + 10
    while not condition():
        assert time.monotonic() < until, 'state propagation timed out'
        time.sleep(.05)


def interoperability(port, node_id):
    """Optional MQTT 5 round trip with paho-mqtt 2 and Mosquitto clients."""
    import paho.mqtt.client as mqtt
    import queue

    topic = node_id + '/compat/value'
    args = ['-h', '127.0.0.1', '-p', str(port), '-V', '5', '-q', '1',
            '-u', 'u', '-P', 'secret', '-t', topic]
    client = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2, client_id='paho', protocol=mqtt.MQTTv5)
    client.username_pw_set('u', 'secret')
    messages = queue.Queue()
    client.on_message = lambda _, __, msg: messages.put(msg)
    client.connect('127.0.0.1', port)
    client.loop_start()
    try:
        props = mqtt.Properties(mqtt.PacketTypes.PUBLISH)
        props.ContentType = 'application/cbor'
        props.CorrelationData = b'\x00\xff'
        props.MessageExpiryInterval = 60
        value = b'\xf9\x4d\xe0'
        info = client.publish(topic, value, qos=2, retain=True, properties=props)
        info.wait_for_publish(10)
        assert info.is_published()
        data = subprocess.check_output(['mosquitto_sub', *args, '-C', '1', '-N'], timeout=10)
        assert data == value
        client.subscribe(topic, qos=1)
        replay = messages.get(timeout=10)
        assert replay.payload == value and replay.retain and replay.qos == 1
        assert replay.properties.ContentType == props.ContentType
        assert replay.properties.CorrelationData == props.CorrelationData
        assert 0 < replay.properties.MessageExpiryInterval <= 60
        subprocess.run(['mosquitto_pub', *args, '-m', 'ready'], check=True, timeout=10)
        assert messages.get(timeout=10).payload == b'ready'
    finally:
        client.disconnect()
        client.loop_stop()


def run(children):
    addresses = [f'127.0.0.1:{p}' for p in ports(socket.SOCK_DGRAM)]
    tcp = ports(socket.SOCK_STREAM)
    cli('admin', 'init', '--network', 'test')
    for name, addr in zip('abc', addresses):
        cli('admin', 'add-node', '--name', name, '--generate-key', '--addr', addr)
    cli('admin', 'sign')
    password = subprocess.check_output([BIN, 'passwd'], input='secret\n', text=True).strip()
    for name, addr, port in zip('abc', addresses, tcp):
        terminal('admin', 'invite', '--name', name, '--bootstrap', addresses[0],
                 '--log2n', '12')
        cfg = Path(name, 'rtsk.yaml')
        terminal('join', f'{name}.invite', '--config', str(cfg))
        with cfg.open('a') as file:
            file.write(f"\nlisten: ['{addr}']\n"
                       f"mqtt:\n  listen: ['127.0.0.1:{port}']\n  ws: []\n"
                       f"  users: [{{name: u, hash: '{password}'}}]\n")
        cli('check', '--config', str(cfg))
        children.append(subprocess.Popen([BIN, 'run', '--config', str(cfg)]))

    def status(name):
        return json.loads(cli('status', '--config', name + '/rtsk.yaml'))

    def update(nodes='abc'):
        serial = int(cli('admin', 'sign').split()[-1])
        cli('manifest', 'load', 'rtsk-admin/manifest.signed', '--config', 'a/rtsk.yaml')
        wait_for(lambda: all(status(n)['manifest'] == serial for n in nodes))
        return serial

    def settled(name):
        s = status(name)
        return s['synced']

    a, b, c = map(connect, tcp)
    # Fresh data directories: own writes start after the first sync.
    wait_for(lambda: all(settled(n) for n in 'abc'))
    if '--external' in sys.argv[2:]:
        interoperability(tcp[0],status('a')['id'])
    # An immediately expired update must not break subsequent writes.
    kind, ack = request(a, 0x32, string(b'a/expired') + b'\0\x05\x05\x02\0\0\0\0x')
    assert kind == 0x40 and ack[2] == 0

    kind, ack = request(c, 0x82, b'\0\x01\0' + string(b'+/state') + b'\0')
    assert kind == 0x90 and ack[-1] == 0, ack
    publish(a, b'a/state', b'local')
    # C announces its filters in `_sub` SUB_START after its start at the
    # latest; A then catches C up on the write.
    c.settimeout(15)
    assert receive(c)[1].endswith(b'local')
    c.settimeout(5)
    # P4: a request stays a record of its sender at `_to/<target>/<path>`;
    # the sender refuses what the target's accept_to does not allow.
    a_id, b_id = (status(n)['id'].encode() for n in 'ab')
    publish(a, b'b/state', b'denied', 0x87)
    cli('admin', 'accept-to', 'b', '--from', 'a', '--paths', 'state')
    update()
    requests = b'+/_to/' + b_id + b'/state'
    kind, ack = request(b, 0x82, b'\0\x02\0' + string(requests) + b'\0')
    assert kind == 0x90 and ack[-1] == 0, ack
    publish(a, b'b/state', b'allowed')
    kind, command = receive(b)
    assert command[2:].startswith(a_id + b'/_to/' + b_id + b'/state') and command.endswith(b'allowed')

    # Request and response: B's application answers on its own topic, which
    # ordinary replication brings to A.
    reply_topic = b_id + b'/reply'
    kind, ack = request(a, 0x82, b'\0\x03\0' + string(reply_topic) + b'\x20')
    assert kind == 0x90 and ack[-1] == 0
    correlation = b'\x09' + string(b'\x00\xff')
    props = b'\x08' + string(reply_topic) + correlation
    kind, ack = request(a, 0x32, string(b'b/state') + b'\0\x04' + bytes([len(props)]) + props + b'on')
    assert kind == 0x40 and ack[2] == 0
    kind, command = receive(b)
    assert kind & 0xf0 == 0x30 and props in command and command.endswith(b'on')
    kind, ack = request(b, 0x32, string(reply_topic) + b'\0\x05' + bytes([len(correlation)]) + correlation + b'ok')
    assert kind == 0x40 and ack[2] == 0
    kind, result = receive(a)
    assert kind == 0x30 and correlation in result and result.endswith(b'ok')

    # A manifest without the rule stops delivery, retained replay included.
    publish(a, b'b/state', b'kept')
    assert receive(b)[1].endswith(b'kept')
    cli('admin', 'accept-to', 'b', '--clear')
    update()
    kind, ack = request(b, 0x82, b'\0\x06\0' + string(b'+/_to/' + b_id + b'/#') + b'\0')
    assert kind == 0x90 and ack[-1] == 0, ack
    assert not select.select([b], [], [], 1)[0], 'revoked request delivered'
    publish(a, b'b/state', b'refused', 0x87)
    # A removed member gets nothing: it keeps the old manifest, and nothing
    # it writes reaches the others.
    cli('admin', 'remove-node', 'b')
    serial = update('ac')
    assert status('b')['manifest'] < serial
    publish(a, b'b/state', b'gone', 0x90)
    # Loading the removal on it saves the manifest and stops it with exit
    # code 3.
    cli('manifest', 'load', 'rtsk-admin/manifest.signed', '--config', 'b/rtsk.yaml')
    assert children[1].wait(timeout=10) == 3
    assert b'"serial": ' + str(serial).encode() in Path('b/data/trust.json').read_bytes()
    # Readmission: add the same key again, issue a new invite and join with
    # the config in place; join replaces only the trust file.
    pubkey = cli('id', '--key', 'b/node.key').split()[1]
    cli('admin', 'add-node', '--name', 'b', '--pubkey', pubkey, '--addr', addresses[1])
    serial = update('ac')
    config = Path('b/rtsk.yaml').read_bytes()
    os.remove('b.invite')
    terminal('admin', 'invite', '--name', 'b', '--bootstrap', addresses[0], '--log2n', '12')
    terminal('join', 'b.invite', '--config', 'b/rtsk.yaml')
    assert Path('b/rtsk.yaml').read_bytes() == config
    children[1] = subprocess.Popen([BIN, 'run', '--config', 'b/rtsk.yaml'])

    def readmitted():
        try:
            return status('b')['manifest'] == serial
        except subprocess.CalledProcessError:
            return False
    wait_for(readmitted)
    # A write reaches a readmitted member that subscribes to it: by the
    # catch-up once its `_sub` is out, SUB_START after its start at the
    # latest.
    b = connect(tcp[1])
    kind, ack = request(b, 0x82, b'\0\x07\0' + string(b'+/again') + b'\0')
    assert kind == 0x90 and ack[-1] == 0, ack
    publish(a, b'a/again', b'x')
    b.settimeout(15)
    assert receive(b)[1].endswith(b'x')


with tempfile.TemporaryDirectory() as temp:
    os.chdir(temp)
    processes = []
    try:
        run(processes)
    finally:
        for child in processes:
            child.terminate()
        for child in processes:
            child.wait(timeout=10)
