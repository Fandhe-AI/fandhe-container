"""送信元の固定の試験（`source_guard_userns.rs`）の枠の送り手と受け手（NET-5・SEC-1・#6186）。

コンテナ a の netns から枠を 1 つずつ送り、ホストの bridge に届いたかを 1 行ずつ「名前 1|0」で出す。
最後に、隣のコンテナ b の MAC を bridge がどの口で覚えているかを「fdb 口の名前」で出す。
全部の枠を 1 つの CPU から送るので、カーネルは送った順に処理する。最後の正しい枠が届いた時点で、先に送った枠が
届くか落ちるかは決まっている（時間に頼らない）。
"""

import ctypes
import json
import os
import socket
import struct
import subprocess
import sys

bridge, port, pin_a, pin_b, mac_a, mac_b, ip_a, ip_b, gateway, ip_spoof = sys.argv[1:]
MAC_A, MAC_B = (bytes.fromhex(m.replace(":", "")) for m in (mac_a, mac_b))
MAC_NEW = b"\x02\xbb\0\0\0\x01"
IP_A, IP_B, GW, SPOOF = map(socket.inet_aton, (ip_a, ip_b, gateway, ip_spoof))
TIMEOUT = 5
LLDP, STP = b"\x01\x80\xc2\0\0\x0e", b"\x01\x80\xc2\0\0\0"

libc = ctypes.CDLL(None, use_errno=True)
host_ns = os.open("/proc/self/ns/net", os.O_RDONLY)
ns_a, ns_b = (os.open(pin, os.O_RDONLY) for pin in (pin_a, pin_b))


def inside(ns, do):
    """`do` を netns `ns` の中で行う。作った socket は、戻った後もその netns のもの。"""
    assert libc.setns(ns, 0x40000000) == 0, os.strerror(ctypes.get_errno())
    try:
        return do()
    finally:
        assert libc.setns(host_ns, 0x40000000) == 0


def ip(args):
    subprocess.run(["ip", *args.split()], check=True, timeout=TIMEOUT)


def packet(dev, proto):
    s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(proto))
    s.bind((dev, proto))
    s.settimeout(TIMEOUT)
    return s


def udp(addr, dev=None):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    if dev:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, dev.encode())
    s.bind((addr, 0))
    s.settimeout(TIMEOUT)
    return s


def sysctl(path, value):
    """今の netns の設定を変える。その機能がカーネルに無ければ何もしない。"""
    path = f"/proc/sys/net/{path}"
    if os.path.exists(path):
        with open(path, "w") as f:
            f.write(value)


def ipv4(src, first=0x45):
    data = b"fandhe"
    head = struct.pack("!BBHHHBBH4s4s", first, 0, 28 + len(data), 0, 0, 64, 17, 0, src, GW)
    total = sum(struct.unpack("!10H", head))
    total = (total & 0xFFFF) + (total >> 16)
    head = head[:10] + struct.pack("!H", ~(total + (total >> 16)) & 0xFFFF) + head[12:]
    return head + struct.pack("!HHHH", 9, 9, 8 + len(data), 0) + data


def arp(op, mac, addr):
    return struct.pack("!HHBBH6s4s6s4s", 1, 0x0800, 6, 4, op, mac, addr, b"\0" * 6, GW)


def tag(ethertype, vlan, rest):
    """4 バイトのタグ。`ethertype` はタグの型、`rest` は続く型と中身。"""
    return struct.pack("!HH", ethertype, vlan) + rest


V4, ARP = b"\x08\x00", b"\x08\x06"
good, good_arp = V4 + ipv4(IP_A), ARP + arp(1, MAC_A, IP_A)
# 名前: (送信元 MAC, 型と中身, 宛先。無ければ枠ごとに別の MAC)。正しいものから 1 か所だけ変える。
FRAMES = {
    "ipv4": (MAC_A, good),
    "arp-request": (MAC_A, good_arp),
    "arp-reply": (MAC_A, ARP + arp(2, MAC_A, IP_A)),
    "spoofed-ip": (MAC_A, V4 + ipv4(SPOOF)),
    "spoofed-mac": (MAC_B, good),
    "spoofed-both": (MAC_B, V4 + ipv4(IP_B)),
    "unspecified-ip": (MAC_A, V4 + ipv4(b"\0" * 4)),
    "arp-sender-ip": (MAC_A, ARP + arp(1, MAC_A, IP_B)),
    "arp-sender-mac": (MAC_A, ARP + arp(1, MAC_B, IP_A)),
    "arp-frame-mac": (MAC_B, good_arp),
    "arp-gateway": (MAC_A, ARP + arp(2, MAC_A, GW)),
    "arp-short": (MAC_A, good_arp[:-11]),
    "vlan-ipv4": (MAC_A, tag(0x8100, 5, good)),
    "vlan-arp": (MAC_A, tag(0x8100, 5, good_arp)),
    "vlan0-ipv4": (MAC_A, tag(0x8100, 0, good)),
    "vlan0-arp": (MAC_A, tag(0x8100, 0, good_arp)),
    "qinq": (MAC_A, tag(0x88A8, 5, tag(0x8100, 6, good))),
    "ipv6": (MAC_A, b"\x86\xdd" + struct.pack("!IHBB", 6 << 28, 0, 59, 64) + b"\xfe\x80" + b"\1" * 30),
    "rarp": (MAC_A, b"\x80\x35" + arp(3, MAC_A, IP_A)),
    "pppoe": (MAC_A, b"\x88\x63\x11\x09\0\0\0\0"),
    "broken-ipv4": (MAC_A, V4 + ipv4(SPOOF, first=0x4F)),
    "lldp": (MAC_A, b"\x88\xcc\0\0", LLDP),
    "lldp-spoofed-ip": (MAC_A, V4 + ipv4(SPOOF), LLDP),
    "stp": (MAC_A, b"\0\x26\x42\x42\x03" + b"\0" * 35, STP),
}


def key(frame):
    """届いた枠の見分け。bridge 宛てのグループの宛先は型まで、コンテナの socket が出した枠は中身で見る。"""
    at = frame.find(b"dev-")
    if at >= 0:
        return frame[at:]
    return frame[:14] if frame[:1] == b"\x01" else frame[:6]


os.sched_setaffinity(0, {min(os.sched_getaffinity(0))})
# カーネルが自分から出す IPv6 の枠で、b の MAC が覚え直されないようにする。
for ns in (ns_a, ns_b):
    inside(ns, lambda: sysctl("ipv6/conf/all/disable_ipv6", "1"))
# bridge の中の iptables 向けの検査は、壊れた IPv4 を守りとは別に落とすので切る。
sysctl("bridge/bridge-nf-call-iptables", "0")
ip(f"link set {bridge} promisc on")

# ふつうの通信。ARP の問い合わせと返事も本物のカーネルが行う。a から gateway、b から a の順。
in_a, in_b, on_host = inside(ns_a, lambda: udp(ip_a)), inside(ns_b, lambda: udp(ip_b)), udp(gateway)
for client, server in ((in_a, on_host), (in_b, in_a)):
    client.sendto(b"ask", server.getsockname())
    data, peer = server.recvfrom(16)
    server.sendto(data, peer)
    assert client.recvfrom(16) == (b"ask", server.getsockname())

# LLDP 宛ての枠は bridge を通らず、口そのものの型ごとの受け手へ上がる。
receivers = [packet(bridge, 3), packet(port, 0x88CC), packet(port, 0x0800)]
raw = inside(ns_a, lambda: packet("eth0", 0))
keys = {}


def send(name, mac, rest, to=None):
    frame = (to or b"\x02\xaa\0\0\0" + bytes([len(keys)])) + mac + rest
    assert key(frame) not in keys, name
    keys[key(frame)] = name
    raw.send(frame)


for name, frame in FRAMES.items():
    send(name, *frame)


def devices():
    """コンテナの中で口を変え、ふつうの socket から送る。"""
    def say(name, dev, addr):
        ip(f"neigh replace {gateway} lladdr {lladdr} dev {dev} nud permanent")
        keys[name.encode()] = name
        udp(addr, dev).sendto(name.encode(), (gateway, 9))

    ip(f"addr add {ip_spoof}/32 dev eth0")
    say("dev-second-ip", "eth0", ip_spoof)
    ip(f"addr del {ip_spoof}/32 dev eth0")
    for name, kind in (("dev-vlan", "vlan id 7"), ("dev-macvlan", "macvlan mode bridge")):
        ip(f"link add link eth0 name probe0 type {kind}")
        ip("link set probe0 up")
        # 足した口から直接届く経路。口を消すと一緒に消える。
        ip(f"route add {gateway} dev probe0")
        say(name, "probe0", ip_a)
        ip("link del probe0")
    ip(f"link set eth0 address {MAC_NEW.hex(':')}")
    say("dev-new-mac", "eth0", ip_a)
    ip(f"link set eth0 address {mac_a}")


shown = subprocess.run(["ip", "-j", "link", "show", bridge], check=True, timeout=TIMEOUT, capture_output=True)
lladdr = json.loads(shown.stdout)[0]["address"]
inside(ns_a, devices)
send("last", MAC_A, good)

arrived = set()
while "last" not in arrived:
    arrived.add(keys.get(key(receivers[0].recv(2048))))
for receiver in receivers:
    receiver.setblocking(False)
    try:
        while True:
            arrived.add(keys.get(key(receiver.recv(2048))))
    except BlockingIOError:
        pass
for name in keys.values():
    print(name, int(name in arrived))
shown = subprocess.run(["bridge", "-j", "fdb", "show", "br", bridge], check=True, timeout=TIMEOUT, capture_output=True)
print("fdb", *{e["ifname"] for e in json.loads(shown.stdout) if e["mac"] == mac_b})
