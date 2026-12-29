import fcntl, os, struct, subprocess, sys, threading, time, socket, ssl, json
from pyroute2 import IPRoute
TUNSETIFF = 0x400454ca; IFF_TUN = 0x0001; IFF_NO_PI = 0x1000
fd = os.open("/dev/net/tun", os.O_RDWR)
fcntl.ioctl(fd, TUNSETIFF, struct.pack("16sH", b"fdt0", IFF_TUN | IFF_NO_PI))
ipr = IPRoute(); idx = ipr.link_lookup(ifname="fdt0")[0]
ipr.link("set", index=idx, state="up", mtu=1500)
ipr.addr("add", index=idx, address="10.120.0.1", prefixlen=32)
ipr.route("add", dst="198.51.100.0/24", oif=idx)
ipr.route("add", dst="10.120.0.2/32", oif=idx)
for f in ["/tmp/fdt_dump"]:
    if os.path.exists(f): os.remove(f)
java = subprocess.Popen(sys.argv[1:], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, bufsize=0)
def tun_to_java():
    while True:
        p = os.read(fd, 65535)
        java.stdin.write(struct.pack(">H", len(p)) + p)
def java_to_tun():
    o = java.stdout
    while True:
        h = o.read(2)
        if len(h) < 2: break
        n = struct.unpack(">H", h)[0]; b = b""
        while len(b) < n: b += o.read(n - len(b))
        os.write(fd, b)
threading.Thread(target=tun_to_java, daemon=True).start()
threading.Thread(target=java_to_tun, daemon=True).start()
while True:
    l = java.stderr.readline().decode()
    if not l: print("java died"); sys.exit(1)
    if "READY" in l: print("java:", l.strip()); break
def http(host_ip, req, port=80, tlsctx=None, sni=None):
    s = socket.create_connection((host_ip, port), timeout=10)
    if tlsctx: s = tlsctx.wrap_socket(s, server_hostname=sni)
    s.sendall(req)
    data = b""
    while True:
        try: c = s.recv(65536)
        except socket.timeout: break
        if not c: break
        data += c
        if b"\r\n\r\n" in data:
            head, _, body = data.partition(b"\r\n\r\n")
            cl = [int(x.split(b":")[1]) for x in head.split(b"\r\n") if x.lower().startswith(b"content-length")]
            if cl and len(body) >= cl[0]: break
    s.close(); return data
res = {}
body = json.dumps({"weight": 72.5, "bmi": 23.1, "email": "mouad@example.com"}).encode()
r = http("198.51.100.10", b"POST /api/upload HTTP/1.1\r\nHost: api.picooc.com\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n" % len(body) + body)
res["http_post_200"] = r.startswith(b"HTTP/1.1 200") and b'"path":"/api/upload"' in r
t = time.time(); r = http("198.51.100.10", b"GET /big HTTP/1.1\r\nHost: api.picooc.com\r\n\r\n"); dt = time.time() - t
res["download_1MB_intact"] = r.endswith(bytes((ord('a') + i % 26) for i in range(1_000_000 - 100, 1_000_000)))
print(f"1 MB en {dt:.2f}s a través de TUN+NAT")
r = http("198.51.100.12", b"POST /t HTTP/1.1\r\nHost: tracker.example\r\nContent-Length: 2\r\n\r\n{}")
res["blocked_host_403"] = r.startswith(b"HTTP/1.1 403")
ctx = ssl.create_default_context(cafile="/tmp/fdt_ca.pem")
r = http("198.51.100.11", b"POST /secure HTTP/1.1\r\nHost: api.test.local\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n" % len(body) + body, 443, ctx, "api.test.local")
res["https_mitm_200"] = r.startswith(b"HTTP/1.1 200") and b"/secure" in r
# DNS AAAA -> respuesta vacía
q = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00" + b"".join(bytes([len(x)]) + x.encode() for x in "api.picooc.com".split(".")) + b"\x00\x00\x1c\x00\x01"
u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); u.settimeout(5); u.sendto(q, ("10.120.0.2", 53))
a, _ = u.recvfrom(512)
res["dns_aaaa_empty"] = a[:2] == b"\x12\x34" and (a[2] & 0x80) and a[6:8] == b"\x00\x00"
import concurrent.futures
def one(i):
    b = json.dumps({"steps": 1000 + i, "heartRate": 60 + i % 40}).encode()
    r = http("198.51.100.%d" % (20 + i % 10), b"POST /c/%d HTTP/1.1\r\nHost: api.picooc.com\r\nContent-Length: %d\r\n\r\n" % (i, len(b)) + b)
    return r.startswith(b"HTTP/1.1 200") and (b"/c/%d" % i) in r
t = time.time()
with concurrent.futures.ThreadPoolExecutor(40) as ex: oks = list(ex.map(one, range(40)))
res["40_concurrent_ok"] = all(oks)
print(f"40 conexiones simultáneas: {sum(oks)}/40 en {time.time()-t:.2f}s")
open("/tmp/fdt_dump", "w").write("1")
out = java.stderr.read().decode()
print(out)
for k, v in res.items(): print(("OK   " if v else "FAIL ") + k)
print("TODO OK" if all(res.values()) else "HAY FALLOS")
