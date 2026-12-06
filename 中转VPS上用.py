import os
import re
import ssl
import sys
import hmac
import json
import math
import time
import base64
import shutil
import socket
import struct
import secrets
import zipfile
import tempfile
import threading
import subprocess
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed
import libtorrent as lt
from flask import (
    Flask, request, jsonify, render_template_string,
    Response, send_file, after_this_request, abort, session, redirect, url_for, g
)

# ================= 默认配置 =================
# 初始中转 VPS IP（可在网页右上角随时修改、一键安装与测试；留空为直连模式）
SG_PUBLIC_IP = ""
# ===========================================

MASTER_USERNAME = "aac"
MASTER_DEFAULT_PASSWORD = "Aa1234512345AC"

# 默认全局上传限速（单位 MB/s，0.2 表示约 200 KB/s ≈ 1.6 Mbps；填 0 表示不限速）
DEFAULT_UPLOAD_LIMIT_MB = 0.2

LOCAL_WEB_PORT = 5000
LOCAL_BT_PORT = 51413
LOCAL_META_PORT = 51414
SG_TUNNEL_PORT = 51820
SG_SOCKS5_PORT = 51821
SOCK_BUF_SIZE = 4 * 1024 * 1024

CHROME_UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)

IS_WINDOWS = (os.name == 'nt')
HAS_LINUX_GUI = (not IS_WINDOWS) and bool(os.environ.get('DISPLAY') or os.environ.get('WAYLAND_DISPLAY'))
CAN_OPEN_FOLDER = IS_WINDOWS or HAS_LINUX_GUI

# Linux 环境下自动提升单进程最大文件描述符限制，防止高并发连接报错
if not IS_WINDOWS:
    try:
        import resource
        soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
        target_nofile = min(65535, hard) if hard > 0 else 65535
        if soft < target_nofile:
            resource.setrlimit(resource.RLIMIT_NOFILE, (target_nofile, hard))
    except Exception:
        pass

# ====== 中转网关服务端部署代码（用于一键 SSH 安装） ======
SG_GATEWAY_SCRIPT = f'''#!/usr/bin/env python3
import os
import socket
import struct
import threading
import time

TUNNEL_PORT = {SG_TUNNEL_PORT}
SOCKS5_PORT = {SG_SOCKS5_PORT}
WEB_PORT = {LOCAL_WEB_PORT}
BT_PORT = {LOCAL_BT_PORT}
AUTH_USER = {json.dumps(MASTER_USERNAME)}
AUTH_PASS = {json.dumps(MASTER_DEFAULT_PASSWORD)}
BUF_SIZE = 4 * 1024 * 1024

try:
    import resource
    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    target = min(65535, hard) if hard > 0 else 65535
    if soft < target:
        resource.setrlimit(resource.RLIMIT_NOFILE, (target, hard))
except Exception:
    pass


def tune_socket(sock):
    try:
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, BUF_SIZE)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, BUF_SIZE)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
    except Exception:
        pass


def recv_exact(sock, n):
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            return None
        buf.extend(chunk)
    return bytes(buf)


def pipe_sockets(a, b):
    def forward(src, dst):
        try:
            while True:
                data = src.recv(262144)
                if not data:
                    break
                dst.sendall(data)
        except Exception:
            pass
        finally:
            try:
                dst.shutdown(socket.SHUT_WR)
            except Exception:
                pass

    t1 = threading.Thread(target=forward, args=(a, b), daemon=True)
    t2 = threading.Thread(target=forward, args=(b, a), daemon=True)
    t1.start()
    t2.start()
    t1.join()
    t2.join()
    for s in (a, b):
        try:
            s.close()
        except Exception:
            pass


ctrl_lock = threading.Lock()
active_ctrl = None
pending_lock = threading.Lock()
pending_conns = {{}}
cid_counter = 0


def next_cid():
    global cid_counter
    with pending_lock:
        cid_counter = (cid_counter + 1) & 0x7FFFFFFF
        if cid_counter == 0:
            cid_counter = 1
        return cid_counter


def handle_tunnel_conn(conn):
    global active_ctrl
    tune_socket(conn)
    conn.settimeout(10)
    try:
        magic = recv_exact(conn, 4)
        if not magic:
            conn.close()
            return
        if magic == b'PING':
            conn.sendall(b'PONG')
            conn.close()
            return
        if magic == b'CTRL':
            slen_b = recv_exact(conn, 1)
            if not slen_b:
                conn.close()
                return
            pwd = recv_exact(conn, slen_b[0])
            if not pwd or pwd.decode('utf-8', errors='ignore') != AUTH_PASS:
                conn.sendall(b'ERR')
                conn.close()
                return
            conn.sendall(b'OK\\n')
            conn.settimeout(35)
            with ctrl_lock:
                old = active_ctrl
                active_ctrl = conn
            if old and old is not conn:
                try:
                    old.close()
                except Exception:
                    pass
            while True:
                b = conn.recv(1)
                if not b:
                    break
            with ctrl_lock:
                if active_ctrl is conn:
                    active_ctrl = None
            conn.close()
            return

        if magic == b'DATA':
            hdr = recv_exact(conn, 5)
            if not hdr:
                conn.close()
                return
            cid = struct.unpack('!I', hdr[:4])[0]
            slen = hdr[4]
            pwd = recv_exact(conn, slen)
            if not pwd or pwd.decode('utf-8', errors='ignore') != AUTH_PASS:
                conn.close()
                return
            with pending_lock:
                ext_sock = pending_conns.pop(cid, None)
            if not ext_sock:
                conn.close()
                return
            conn.settimeout(None)
            ext_sock.settimeout(None)
            pipe_sockets(ext_sock, conn)
            return
    except Exception:
        pass
    try:
        conn.close()
    except Exception:
        pass


def tunnel_server():
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(('0.0.0.0', TUNNEL_PORT))
    srv.listen(512)
    while True:
        conn, _ = srv.accept()
        threading.Thread(target=handle_tunnel_conn, args=(conn,), daemon=True).start()


def public_forward_server(listen_port, svc_code):
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(('0.0.0.0', listen_port))
    srv.listen(512)
    while True:
        ext_sock, _ = srv.accept()
        tune_socket(ext_sock)
        with ctrl_lock:
            ctrl = active_ctrl
        if not ctrl:
            ext_sock.close()
            continue
        cid = next_cid()
        with pending_lock:
            pending_conns[cid] = ext_sock
        try:
            ctrl.sendall(bytes([svc_code]) + struct.pack('!I', cid))
        except Exception:
            with pending_lock:
                pending_conns.pop(cid, None)
            ext_sock.close()
            continue

        def expire_check(c):
            time.sleep(10)
            with pending_lock:
                s = pending_conns.pop(c, None)
            if s:
                try:
                    s.close()
                except Exception:
                    pass

        threading.Thread(target=expire_check, args=(cid,), daemon=True).start()


def handle_socks5(conn):
    tune_socket(conn)
    conn.settimeout(15)
    remote = None
    try:
        hdr = recv_exact(conn, 2)
        if not hdr or hdr[0] != 5:
            conn.close()
            return
        methods = recv_exact(conn, hdr[1])
        if not methods or 2 not in methods:
            conn.sendall(b'\\x05\\xff')
            conn.close()
            return
        conn.sendall(b'\\x05\\x02')

        ver = recv_exact(conn, 1)
        if not ver or ver[0] != 1:
            conn.close()
            return
        ulen = recv_exact(conn, 1)[0]
        uname = recv_exact(conn, ulen).decode('utf-8', errors='ignore')
        plen = recv_exact(conn, 1)[0]
        passwd = recv_exact(conn, plen).decode('utf-8', errors='ignore')
        if uname != AUTH_USER or passwd != AUTH_PASS:
            conn.sendall(b'\\x01\\x01')
            conn.close()
            return
        conn.sendall(b'\\x01\\x00')

        req = recv_exact(conn, 4)
        if not req or req[1] != 1:
            conn.sendall(b'\\x05\\x07\\x00\\x01\\x00\\x00\\x00\\x00\\x00\\x00')
            conn.close()
            return
        atyp = req[3]
        if atyp == 1:
            dst_host = socket.inet_ntoa(recv_exact(conn, 4))
        elif atyp == 3:
            dlen = recv_exact(conn, 1)[0]
            dst_host = recv_exact(conn, dlen).decode('utf-8', errors='ignore')
        elif atyp == 4:
            dst_host = socket.inet_ntop(socket.AF_INET6, recv_exact(conn, 16))
        else:
            conn.close()
            return
        dst_port = struct.unpack('!H', recv_exact(conn, 2))[0]

        remote = socket.create_connection((dst_host, dst_port), timeout=10)
        tune_socket(remote)
        conn.sendall(b'\\x05\\x00\\x00\\x01\\x00\\x00\\x00\\x00\\x00\\x00')
        conn.settimeout(None)
        remote.settimeout(None)
        pipe_sockets(conn, remote)
        return
    except Exception:
        pass
    for s in (conn, remote):
        if s:
            try:
                s.close()
            except Exception:
                pass


def socks5_server():
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(('0.0.0.0', SOCKS5_PORT))
    srv.listen(512)
    while True:
        conn, _ = srv.accept()
        threading.Thread(target=handle_socks5, args=(conn,), daemon=True).start()


if __name__ == '__main__':
    threading.Thread(target=tunnel_server, daemon=True).start()
    threading.Thread(target=public_forward_server, args=(WEB_PORT, 1), daemon=True).start()
    threading.Thread(target=public_forward_server, args=(BT_PORT, 2), daemon=True).start()
    socks5_server()
'''


def tune_socket(sock):
    try:
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, SOCK_BUF_SIZE)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, SOCK_BUF_SIZE)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
    except Exception:
        pass


def recv_exact(sock, n):
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            return None
        buf.extend(chunk)
    return bytes(buf)


def pipe_sockets(sock_a, sock_b):
    def forward(src, dst):
        try:
            while True:
                data = src.recv(262144)
                if not data:
                    break
                dst.sendall(data)
        except Exception:
            pass
        finally:
            try:
                dst.shutdown(socket.SHUT_WR)
            except Exception:
                pass

    t1 = threading.Thread(target=forward, args=(sock_a, sock_b), daemon=True)
    t2 = threading.Thread(target=forward, args=(sock_b, sock_a), daemon=True)
    t1.start()
    t2.start()
    t1.join()
    t2.join()
    for s in (sock_a, sock_b):
        try:
            s.close()
        except Exception:
            pass


# ====== Flask & 全局设置状态 ======

app = Flask(__name__)
app.secret_key = os.urandom(24)

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DOWNLOAD_DIR = os.path.join(BASE_DIR, "downloads")
USER_DATA_DIR = os.path.join(BASE_DIR, "user_data")
USERS_FILE = os.path.join(BASE_DIR, "users.json")
SETTINGS_FILE = os.path.join(USER_DATA_DIR, "settings.json")
META_TMP_DIR = os.path.join(BASE_DIR, ".meta_tmp")
DHT_STATE_FILE = os.path.join(USER_DATA_DIR, "dht_state.dat")

shutil.rmtree(META_TMP_DIR, ignore_errors=True)
os.makedirs(DOWNLOAD_DIR, exist_ok=True)
os.makedirs(USER_DATA_DIR, exist_ok=True)
os.makedirs(META_TMP_DIR, exist_ok=True)

data_lock = threading.Lock()


def load_global_settings():
    with data_lock:
        if not os.path.isfile(SETTINGS_FILE):
            return {
                'upload_limit_mb': DEFAULT_UPLOAD_LIMIT_MB,
                'sg_public_ip': SG_PUBLIC_IP.strip()
            }
        try:
            with open(SETTINGS_FILE, 'r', encoding='utf-8') as f:
                data = json.load(f)
                if isinstance(data, dict):
                    return data
        except Exception:
            pass
        return {
            'upload_limit_mb': DEFAULT_UPLOAD_LIMIT_MB,
            'sg_public_ip': SG_PUBLIC_IP.strip()
        }


def save_global_settings(settings_data):
    with data_lock:
        tmp = SETTINGS_FILE + ".tmp"
        with open(tmp, 'w', encoding='utf-8') as f:
            json.dump(settings_data, f, ensure_ascii=False, indent=2)
        os.replace(tmp, SETTINGS_FILE)


def get_current_sg_ip():
    return str(load_global_settings().get('sg_public_ip', SG_PUBLIC_IP) or '').strip()


def get_upload_limit_mb():
    val = load_global_settings().get('upload_limit_mb', DEFAULT_UPLOAD_LIMIT_MB)
    try:
        val = float(val)
        if math.isnan(val) or math.isinf(val) or val <= 0:
            return 0
        return int(val) if val.is_integer() else round(val, 2)
    except Exception:
        return DEFAULT_UPLOAD_LIMIT_MB


def mb_to_rate_limit(mb_val):
    try:
        val = float(mb_val)
        if math.isnan(val) or math.isinf(val) or val <= 0:
            return 0
        return int(val * 1024 * 1024)
    except Exception:
        return 0


# ====== 动态隧道客户端管理 ======

tunnel_state_lock = threading.Lock()
tunnel_generation = 0
active_ctrl_socket = None


def open_data_stream(sg_ip, service_code, cid):
    local_port = LOCAL_WEB_PORT if service_code == 1 else LOCAL_BT_PORT
    local_sock = None
    remote_sock = None
    try:
        local_sock = socket.create_connection(('127.0.0.1', local_port), timeout=5)
        tune_socket(local_sock)

        remote_sock = socket.create_connection((sg_ip, SG_TUNNEL_PORT), timeout=8)
        tune_socket(remote_sock)

        secret_b = MASTER_DEFAULT_PASSWORD.encode('utf-8')
        remote_sock.sendall(
            b'DATA' + struct.pack('!I', cid) + bytes([len(secret_b)]) + secret_b
        )

        local_sock.settimeout(None)
        remote_sock.settimeout(None)
        pipe_sockets(remote_sock, local_sock)
    except Exception:
        for s in (local_sock, remote_sock):
            if s:
                try:
                    s.close()
                except Exception:
                    pass


def tunnel_client_worker(my_gen, sg_ip):
    global active_ctrl_socket
    secret_b = MASTER_DEFAULT_PASSWORD.encode('utf-8')
    while True:
        with tunnel_state_lock:
            if my_gen != tunnel_generation or not sg_ip:
                return
        ctrl = None
        try:
            ctrl = socket.create_connection((sg_ip, SG_TUNNEL_PORT), timeout=8)
            tune_socket(ctrl)
            ctrl.sendall(b'CTRL' + bytes([len(secret_b)]) + secret_b)

            ack = recv_exact(ctrl, 3)
            if ack != b'OK\n':
                print("[隧道鉴权失败] 请检查本地与中转 VPS 的密码是否一致")
                ctrl.close()
                time.sleep(5)
                continue

            with tunnel_state_lock:
                if my_gen != tunnel_generation:
                    ctrl.close()
                    return
                active_ctrl_socket = ctrl

            print(f"[隧道已打通] 外网入口已就绪: http://{sg_ip}:{LOCAL_WEB_PORT}")
            stop_hb = threading.Event()

            def heartbeat():
                while not stop_hb.wait(10):
                    try:
                        ctrl.sendall(b'\x00')
                    except Exception:
                        break

            threading.Thread(target=heartbeat, daemon=True).start()

            ctrl.settimeout(None)
            while True:
                hdr = recv_exact(ctrl, 5)
                if not hdr:
                    break
                svc = hdr[0]
                cid = struct.unpack('!I', hdr[1:5])[0]
                threading.Thread(target=open_data_stream, args=(sg_ip, svc, cid), daemon=True).start()

            stop_hb.set()
        except Exception as e:
            with tunnel_state_lock:
                if my_gen != tunnel_generation:
                    return
            print(f"[等待中转网关] 正在重连 {sg_ip}:{SG_TUNNEL_PORT} ({e})...")
        finally:
            with tunnel_state_lock:
                if active_ctrl_socket is ctrl:
                    active_ctrl_socket = None
            if ctrl:
                try:
                    ctrl.close()
                except Exception:
                    pass
        time.sleep(3)


def restart_tunnel_worker(sg_ip):
    global tunnel_generation, active_ctrl_socket
    sg_ip = (sg_ip or '').strip()
    with tunnel_state_lock:
        tunnel_generation += 1
        my_gen = tunnel_generation
        old_sock = active_ctrl_socket
        active_ctrl_socket = None
    if old_sock:
        try:
            old_sock.close()
        except Exception:
            pass
    if sg_ip:
        threading.Thread(target=tunnel_client_worker, args=(my_gen, sg_ip), daemon=True).start()


# ====== 双引擎下载核心 ======

proxy_type_none = int(getattr(lt.proxy_type_t, 'none', 0)) if hasattr(lt, 'proxy_type_t') else 0
proxy_type_socks5_pw = int(getattr(lt.proxy_type_t, 'socks5_pw', 3)) if hasattr(lt, 'proxy_type_t') else 3


def build_engine_settings(mb_val, sg_ip):
    use_sg = bool(sg_ip)
    rate_bytes = mb_to_rate_limit(mb_val)
    if rate_bytes == 0:
        cfg = {
            'upload_rate_limit': 0,
            'download_rate_limit': 0,
            'enable_outgoing_utp': not use_sg,
            'enable_incoming_utp': not use_sg,
            'rate_limit_utp': True,
            'rate_limit_ip_overhead': False,
            'mixed_mode_algorithm': 1,
            'unchoke_slots_limit': -1,
            'connections_limit': 500 if use_sg else 1500
        }
    else:
        val_f = float(mb_val)
        slots = 0 if val_f <= 0.5 else max(1, min(6, int(val_f * 2)))
        cfg = {
            'upload_rate_limit': rate_bytes,
            'download_rate_limit': 0,
            'enable_outgoing_utp': False,
            'enable_incoming_utp': False,
            'rate_limit_utp': True,
            'rate_limit_ip_overhead': False,
            'mixed_mode_algorithm': 0,
            'choking_algorithm': 0,
            'unchoke_slots_limit': slots,
            'connections_limit': 500 if use_sg else 2000
        }

    cfg.update({
        'enable_lsd': not use_sg,
        'enable_upnp': not use_sg,
        'enable_natpmp': not use_sg
    })

    if use_sg:
        cfg.update({
            'announce_ip': sg_ip,
            'proxy_type': proxy_type_socks5_pw,
            'proxy_hostname': sg_ip,
            'proxy_port': SG_SOCKS5_PORT,
            'proxy_username': MASTER_USERNAME,
            'proxy_password': MASTER_DEFAULT_PASSWORD,
            'proxy_peer_connections': True,
            'proxy_tracker_connections': True,
            'proxy_hostnames': True,
            'anonymous_mode': False
        })
    else:
        cfg.update({
            'announce_ip': '',
            'proxy_type': proxy_type_none,
            'proxy_hostname': '',
            'proxy_port': 0,
            'proxy_username': '',
            'proxy_password': '',
            'proxy_peer_connections': False,
            'proxy_tracker_connections': False,
            'proxy_hostnames': False
        })
    return cfg


def apply_runtime_settings(mb_val=None, sg_ip=None):
    if mb_val is None:
        mb_val = get_upload_limit_mb()
    if sg_ip is None:
        sg_ip = get_current_sg_ip()
    cfg = build_engine_settings(mb_val, sg_ip)
    try:
        ses.apply_settings(cfg)
    except Exception:
        pass
    try:
        meta_ses.apply_settings({
            'upload_rate_limit': cfg['upload_rate_limit'],
            'download_rate_limit': 0,
            'rate_limit_utp': True,
            'rate_limit_ip_overhead': False
        })
    except Exception:
        pass


INITIAL_SG_IP = get_current_sg_ip()
INITIAL_USE_SG = bool(INITIAL_SG_IP)
INITIAL_RATE_CFG = build_engine_settings(get_upload_limit_mb(), INITIAL_SG_IP)

DHT_NODES = (
    'router.bittorrent.com:6881,'
    'router.utorrent.com:6881,'
    'dht.transmissionbt.com:6881,'
    'dht.aelitis.com:6881,'
    'dht.libtorrent.org:25401'
)

# 1. 主下载引擎
ses = lt.session({
    'listen_interfaces': f'0.0.0.0:{LOCAL_BT_PORT}',
    'enable_dht': True,
    'enable_lsd': not INITIAL_USE_SG,
    'enable_upnp': not INITIAL_USE_SG,
    'enable_natpmp': not INITIAL_USE_SG,
    'out_enc_policy': 1,
    'in_enc_policy': 1,
    'announce_to_all_trackers': True,
    'announce_to_all_tiers': True,
    'connections_limit': INITIAL_RATE_CFG['connections_limit'],
    'connection_speed': 250,
    'request_timeout': 10,
    'dht_bootstrap_nodes': DHT_NODES
})
try:
    main_settings = {
        'prefer_rc4': False,
        'max_out_request_queue': 4000,
        'max_allowed_in_request_queue': 500,
        'request_queue_time': 5,
        'strict_end_game_mode': False,
        'send_buffer_watermark': 10 * 1024 * 1024,
        'send_buffer_low_watermark': 2 * 1024 * 1024,
        'send_buffer_watermark_factor': 150,
        'aio_threads': 4,
        'cache_size': 4096,
        'allow_multiple_connections_per_ip': True
    }
    main_settings.update(INITIAL_RATE_CFG)
    ses.apply_settings(main_settings)
except Exception:
    pass

# 2. 元数据专用的本地直连全开 DHT/uTP 引擎
meta_ses = lt.session({
    'listen_interfaces': f'0.0.0.0:{LOCAL_META_PORT}',
    'enable_dht': True,
    'enable_lsd': True,
    'enable_upnp': True,
    'enable_natpmp': True,
    'out_enc_policy': 1,
    'in_enc_policy': 1,
    'announce_to_all_trackers': True,
    'announce_to_all_tiers': True,
    'connections_limit': 400,
    'connection_speed': 150,
    'request_timeout': 6,
    'dht_bootstrap_nodes': DHT_NODES
})
try:
    meta_ses.apply_settings({
        'enable_outgoing_utp': True,
        'enable_incoming_utp': True,
        'prefer_rc4': False,
        'allow_multiple_connections_per_ip': True,
        'upload_rate_limit': INITIAL_RATE_CFG['upload_rate_limit'],
        'download_rate_limit': 0,
        'rate_limit_utp': True,
        'rate_limit_ip_overhead': False
    })
    if os.path.isfile(DHT_STATE_FILE):
        with open(DHT_STATE_FILE, 'rb') as f:
            st_dict = lt.bdecode(f.read())
            if st_dict:
                meta_ses.load_state(st_dict)
except Exception:
    pass

if INITIAL_SG_IP:
    restart_tunnel_worker(INITIAL_SG_IP)

DEFAULT_TRACKERS = [
    "udp://tracker.opentrackr.org:1337/announce",
    "http://tracker.opentrackr.org:1337/announce",
    "https://tracker.tamersunion.org:443/announce",
    "udp://open.stealth.si:80/announce",
    "udp://tracker.torrent.eu.org:451/announce",
    "udp://exodus.desync.com:6969/announce",
    "udp://open.demonii.com:1337/announce",
    "udp://tracker.openbittorrent.com:6969/announce",
    "http://tracker.openbittorrent.com:80/announce",
    "udp://tracker.moeking.me:6969/announce",
    "udp://tracker.bittor.pw:1337/announce",
    "udp://public.popcorn-tracker.org:6969/announce",
    "udp://tracker.dler.org:6969/announce",
    "http://open.acgnxtracker.com:80/announce",
    "https://tracker.lilithraws.org:443/announce",
    "http://tracker.gbitt.info:80/announce",
    "http://t.nyaatracker.com:80/announce",
    "http://tracker.files.fm:6969/announce",
    "http://tracker.bt4g.com:2095/announce",
    "http://tracker.mywaifu.best:6969/announce"
]

user_torrents = {}
hash_owner = {}

STATE_MAP = {
    0: "排队中",
    1: "校验文件中",
    2: "获取元数据中...",
    3: "下载中",
    4: "已完成",
    5: "做种中",
    6: "分配空间中",
    7: "校验恢复数据"
}


# ====== 多路并发云端种子缓存秒解析 ======

def _decode_chunked_body(data):
    out = bytearray()
    pos = 0
    while pos < len(data):
        line_end = data.find(b'\r\n', pos)
        if line_end == -1:
            break
        size_str = data[pos:line_end].split(b';')[0].strip()
        if not size_str:
            break
        chunk_size = int(size_str, 16)
        if chunk_size == 0:
            break
        pos = line_end + 2
        out.extend(data[pos:pos + chunk_size])
        pos += chunk_size + 2
    return bytes(out)


def _fetch_cache_direct(host, path):
    try:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        req = urllib.request.Request(
            f"https://{host}{path}",
            headers={"User-Agent": CHROME_UA}
        )
        with urllib.request.urlopen(req, timeout=2.5, context=ctx) as resp:
            if resp.status == 200:
                body = resp.read()
                info_dict = lt.bdecode(body)
                if info_dict:
                    return lt.torrent_info(info_dict)
    except Exception:
        pass
    return None


def _fetch_cache_via_sg(sg_ip, host, path):
    if not sg_ip:
        return None
    sock = None
    try:
        sock = socket.create_connection((sg_ip, SG_SOCKS5_PORT), timeout=3)
        sock.settimeout(3)
        sock.sendall(b'\x05\x01\x02')
        if recv_exact(sock, 2) != b'\x05\x02':
            sock.close()
            return None

        u_b = MASTER_USERNAME.encode('utf-8')
        p_b = MASTER_DEFAULT_PASSWORD.encode('utf-8')
        sock.sendall(b'\x01' + bytes([len(u_b)]) + u_b + bytes([len(p_b)]) + p_b)
        if recv_exact(sock, 2) != b'\x01\x00':
            sock.close()
            return None

        h_b = host.encode('utf-8')
        sock.sendall(b'\x05\x01\x00\x03' + bytes([len(h_b)]) + h_b + struct.pack('!H', 443))
        resp = recv_exact(sock, 4)
        if not resp or resp[1] != 0:
            sock.close()
            return None
        atyp = resp[3]
        if atyp == 1:
            recv_exact(sock, 6)
        elif atyp == 3:
            dlen = recv_exact(sock, 1)[0]
            recv_exact(sock, dlen + 2)
        elif atyp == 4:
            recv_exact(sock, 18)

        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        ssock = ctx.wrap_socket(sock, server_hostname=host)
        req = (
            f"GET {path} HTTP/1.1\r\n"
            f"Host: {host}\r\n"
            f"User-Agent: {CHROME_UA}\r\n"
            f"Accept: */*\r\n"
            f"Connection: close\r\n\r\n"
        ).encode('utf-8')
        ssock.sendall(req)

        raw = bytearray()
        while True:
            chunk = ssock.recv(65536)
            if not chunk:
                break
            raw.extend(chunk)
        ssock.close()

        hdr_end = raw.find(b'\r\n\r\n')
        if hdr_end == -1:
            return None
        headers = raw[:hdr_end].decode('latin-1')
        if '200 OK' not in headers.split('\r\n')[0]:
            return None

        body = bytes(raw[hdr_end + 4:])
        if 'transfer-encoding: chunked' in headers.lower():
            body = _decode_chunked_body(body)

        info_dict = lt.bdecode(body)
        if info_dict:
            return lt.torrent_info(info_dict)
    except Exception:
        if sock:
            try:
                sock.close()
            except Exception:
                pass
    return None


def fetch_torrent_cache_parallel(info_hash_hex):
    """本地直连 + 中转代理多路并发秒拉种子结构，谁先返回用谁"""
    if not re.match(r'^[0-9a-fA-F]{40}$', info_hash_hex):
        return None
    sg_ip = get_current_sg_ip()
    h_upper = info_hash_hex.upper()
    mirrors = [
        ("itorrents.org", f"/torrent/{h_upper}.torrent"),
        ("btcache.me", f"/torrent/{h_upper}"),
        ("torrage.info", f"/torrent.php?h={h_upper}")
    ]
    workers = 6 if sg_ip else 3
    executor = ThreadPoolExecutor(max_workers=workers)
    futures = []
    for host, path in mirrors:
        futures.append(executor.submit(_fetch_cache_direct, host, path))
        if sg_ip:
            futures.append(executor.submit(_fetch_cache_via_sg, sg_ip, host, path))

    try:
        for fut in as_completed(futures, timeout=3.2):
            ti = fut.result()
            if ti is not None:
                executor.shutdown(wait=False, cancel_futures=True)
                return ti
    except Exception:
        pass
    executor.shutdown(wait=False, cancel_futures=True)
    return None


# ====== 用户与路径隔离管理（无账号位数及密码复杂度限制） ======

def is_valid_username(username):
    if not username or not isinstance(username, str):
        return False
    u = username.strip()
    if not u or u in ('.', '..'):
        return False
    if any(ch in u for ch in ('/', '\\', '\x00')):
        return False
    return True


def load_users():
    with data_lock:
        if not os.path.isfile(USERS_FILE):
            return {}
        try:
            with open(USERS_FILE, 'r', encoding='utf-8') as f:
                data = json.load(f)
                return data if isinstance(data, dict) else {}
        except Exception:
            return {}


def save_users(users_data):
    with data_lock:
        tmp = USERS_FILE + ".tmp"
        with open(tmp, 'w', encoding='utf-8') as f:
            json.dump(users_data, f, ensure_ascii=False, indent=2)
        os.replace(tmp, USERS_FILE)


def ensure_master_user():
    users = load_users()
    if MASTER_USERNAME not in users:
        users[MASTER_USERNAME] = {
            'password': MASTER_DEFAULT_PASSWORD,
            'role': 'admin',
            'token': secrets.token_hex(16),
            'created_at': int(time.time())
        }
        save_users(users)
    os.makedirs(get_user_download_dir(MASTER_USERNAME), exist_ok=True)


def get_user_download_dir(username):
    if not is_valid_username(username):
        raise ValueError("Invalid username")
    path = os.path.abspath(os.path.join(DOWNLOAD_DIR, username))
    if os.path.commonpath([DOWNLOAD_DIR, path]) != DOWNLOAD_DIR:
        raise ValueError("Invalid username path")
    os.makedirs(path, exist_ok=True)
    return path


def get_user_tasks_file(username):
    if not is_valid_username(username):
        raise ValueError("Invalid username")
    path = os.path.abspath(os.path.join(USER_DATA_DIR, f"tasks_{username}.json"))
    if os.path.commonpath([USER_DATA_DIR, path]) != USER_DATA_DIR:
        raise ValueError("Invalid tasks file path")
    return path


def safe_join_user(username, rel_path):
    user_root = get_user_download_dir(username)
    full_path = os.path.abspath(os.path.join(user_root, rel_path))
    if os.path.commonpath([user_root, full_path]) != user_root:
        return None
    return full_path


def cleanup_user_empty_dirs(username):
    user_root = get_user_download_dir(username)
    for root, dirs, files in os.walk(user_root, topdown=False):
        if root == user_root:
            continue
        if not os.listdir(root):
            try:
                os.rmdir(root)
            except OSError:
                pass


def load_user_tasks_json(username):
    tasks_file = get_user_tasks_file(username)
    with data_lock:
        if not os.path.isfile(tasks_file):
            return {}
        try:
            with open(tasks_file, 'r', encoding='utf-8') as f:
                data = json.load(f)
                return data if isinstance(data, dict) else {}
        except Exception:
            return {}


def save_user_tasks_json(username, data):
    tasks_file = get_user_tasks_file(username)
    with data_lock:
        tmp_path = tasks_file + ".tmp"
        with open(tmp_path, 'w', encoding='utf-8') as f:
            json.dump(data, f, ensure_ascii=False, indent=2)
        os.replace(tmp_path, tasks_file)


def upsert_user_task(username, info_hash, magnet=None, name=None, selected_indices=None, completed=None, max_download_rate=None):
    data = load_user_tasks_json(username)
    rec = data.get(info_hash, {
        'magnet': f"magnet:?xt=urn:btih:{info_hash}",
        'name': '',
        'selected_indices': [],
        'completed': False,
        'max_download_rate': 0,
        'added_at': int(time.time())
    })
    if magnet:
        rec['magnet'] = magnet
    if name:
        rec['name'] = name
    if selected_indices is not None:
        rec['selected_indices'] = list(selected_indices)
    if completed is not None:
        rec['completed'] = bool(completed)
    if max_download_rate is not None:
        rec['max_download_rate'] = max(int(rec.get('max_download_rate', 0)), int(max_download_rate))
    data[info_hash] = rec
    save_user_tasks_json(username, data)


def delete_user_task_record(username, info_hash):
    data = load_user_tasks_json(username)
    if info_hash in data:
        del data[info_hash]
        save_user_tasks_json(username, data)


def normalize_magnet(raw_text):
    raw_text = raw_text.strip()
    if raw_text.startswith('magnet:?xt='):
        return raw_text
    match_hex = re.search(r'[0-9a-fA-F]{40}', raw_text)
    if match_hex:
        return f"magnet:?xt=urn:btih:{match_hex.group(0).lower()}"
    match_b32 = re.search(r'\b[A-Z2-7]{32}\b', raw_text, re.IGNORECASE)
    if match_b32:
        return f"magnet:?xt=urn:btih:{match_b32.group(0).upper()}"
    return None


def get_torrent_info_compat(handle):
    if hasattr(handle, 'torrent_file'):
        return handle.torrent_file()
    return handle.get_torrent_info()


def get_file_priorities_compat(handle, num_files):
    if hasattr(handle, 'get_file_priorities'):
        prios = handle.get_file_priorities()
    elif hasattr(handle, 'file_priorities'):
        prios = handle.file_priorities()
    else:
        prios = [4] * num_files
    if not prios or len(prios) != num_files:
        return [4] * num_files
    return list(prios)


def get_file_progress_compat(handle, num_files):
    try:
        prog = handle.file_progress()
        if prog and len(prog) == num_files:
            return list(prog)
    except Exception:
        pass
    return [0] * num_files


def attach_trackers(params):
    existing = list(params.trackers)
    for tr in DEFAULT_TRACKERS:
        if tr not in existing:
            existing.append(tr)
    params.trackers = existing


def cleanup_meta_handle(item):
    mh = item.get('meta_handle')
    if mh:
        try:
            if mh.is_valid():
                meta_ses.remove_torrent(mh, getattr(lt.session, 'delete_files', 1))
        except Exception:
            pass
        item['meta_handle'] = None


def restore_all_users_tasks():
    ensure_master_user()
    users = load_users()
    for username in users.keys():
        saved = load_user_tasks_json(username)
        user_dir = get_user_download_dir(username)
        for info_hash, rec in saved.items():
            if info_hash in hash_owner:
                continue
            magnet = rec.get('magnet') or f"magnet:?xt=urn:btih:{info_hash}"
            selected = rec.get('selected_indices', [])
            saved_max_rate = int(rec.get('max_download_rate', 0) or 0)
            try:
                params = lt.parse_magnet_uri(magnet)
                params.save_path = user_dir
                if selected:
                    sel_set = set(selected)
                    max_idx = max(sel_set)
                    params.file_priorities = [4 if i in sel_set else 0 for i in range(max_idx + 1)]
                attach_trackers(params)

                handle = ses.add_torrent(params)
                user_torrents[(username, info_hash)] = {
                    'handle': handle,
                    'meta_handle': None,
                    'confirmed': True,
                    'meta_paused': False,
                    'magnet': magnet,
                    'name': rec.get('name', ''),
                    'selected_indices': selected,
                    'prios_applied': False,
                    'max_download_rate': saved_max_rate,
                    'last_saved_max_rate': saved_max_rate
                }
                hash_owner[info_hash] = username
            except Exception:
                pass


def auto_stop_seeding_worker():
    last_dht_save = 0
    last_rate_persist = 0
    while True:
        now = time.time()
        if now - last_dht_save > 60:
            try:
                st = meta_ses.save_state()
                raw = lt.bencode(st) if isinstance(st, dict) else st
                if isinstance(raw, (bytes, bytearray)):
                    with open(DHT_STATE_FILE, 'wb') as f:
                        f.write(raw)
                last_dht_save = now
            except Exception:
                pass

        should_persist_rates = (now - last_rate_persist > 20)
        if should_persist_rates:
            last_rate_persist = now

        for (username, info_hash), item in list(user_torrents.items()):
            handle = item['handle']
            if not handle.is_valid():
                continue
            try:
                s = handle.status()

                if item.get('confirmed'):
                    cur_rate = int(s.download_rate or 0)
                    if cur_rate > item.get('max_download_rate', 0):
                        item['max_download_rate'] = cur_rate
                    if should_persist_rates and item.get('max_download_rate', 0) > item.get('last_saved_max_rate', 0):
                        upsert_user_task(username, info_hash, max_download_rate=item['max_download_rate'])
                        item['last_saved_max_rate'] = item['max_download_rate']

                if not item.get('confirmed'):
                    if s.has_metadata and not item.get('meta_paused'):
                        ti = get_torrent_info_compat(handle)
                        handle.prioritize_files([0] * ti.files().num_files())
                        handle.auto_managed(False)
                        handle.pause()
                        item['meta_paused'] = True
                        cleanup_meta_handle(item)
                    continue

                if s.has_metadata:
                    if not item.get('prios_applied') and item.get('selected_indices') is not None:
                        ti = get_torrent_info_compat(handle)
                        num_files = ti.files().num_files()
                        sel_set = set(item['selected_indices'])
                        handle.prioritize_files([4 if i in sel_set else 0 for i in range(num_files)])
                        item['prios_applied'] = True

                    if s.name and item.get('name') != s.name:
                        item['name'] = s.name
                        upsert_user_task(username, info_hash, name=s.name)

                is_paused = getattr(s, 'paused', False)
                if not is_paused and hasattr(lt, 'torrent_flags') and hasattr(s, 'flags'):
                    is_paused = bool(s.flags & lt.torrent_flags.paused)

                if s.has_metadata and (s.is_seeding or s.progress >= 1.0) and not is_paused:
                    handle.auto_managed(False)
                    handle.pause()
                    upsert_user_task(
                        username,
                        info_hash,
                        completed=True,
                        max_download_rate=item.get('max_download_rate', 0)
                    )
                    item['last_saved_max_rate'] = item.get('max_download_rate', 0)
            except Exception:
                pass
        time.sleep(1.5)


restore_all_users_tasks()
threading.Thread(target=auto_stop_seeding_worker, daemon=True).start()


@app.before_request
def require_login():
    if request.endpoint in ('login', 'register', 'static'):
        return

    users = load_users()

    sess_user = session.get('username')
    if sess_user and sess_user in users:
        g.current_user = sess_user
        g.is_admin = (sess_user == MASTER_USERNAME)
        return

    q_user = request.args.get('u', '')
    q_token = request.args.get('token', '')
    if q_user in users and q_token:
        expected_token = users[q_user].get('token', '')
        if expected_token and hmac.compare_digest(q_token, expected_token):
            g.current_user = q_user
            g.is_admin = (q_user == MASTER_USERNAME)
            return

    auth = request.authorization
    if auth and auth.username in users and auth.password:
        expected_pwd = users[auth.username].get('password', '')
        if expected_pwd and hmac.compare_digest(auth.password, expected_pwd):
            g.current_user = auth.username
            g.is_admin = (auth.username == MASTER_USERNAME)
            return

    session.pop('username', None)
    if request.path.startswith('/api/'):
        return jsonify({'error': '未登录或会话已过期'}), 401
    return redirect(url_for('login'))


LOGIN_TEMPLATE = r"""
<!DOCTYPE html>
<html lang="zh-CN">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>登录 / 注册 - VPS 离线下载控制台</title>
    <style>
        body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; display: flex; justify-content: center; align-items: center; height: 100vh; margin: 0; background: #f0f2f5; color: #333; }
        .login-box { background: white; padding: 30px; border-radius: 10px; box-shadow: 0 4px 16px rgba(0,0,0,0.08); width: 100%; max-width: 360px; }
        h2 { margin-top: 0; text-align: center; font-size: 19px; margin-bottom: 16px; }
        .auth-tabs { display: flex; border-bottom: 1px solid #f0f0f0; margin-bottom: 16px; }
        .auth-tab { flex: 1; text-align: center; padding: 10px 0; cursor: pointer; font-size: 14px; color: #666; border-bottom: 2px solid transparent; transition: all 0.15s; }
        .auth-tab.active { color: #1677ff; font-weight: 600; border-bottom-color: #1677ff; }
        input[type="text"], input[type="password"] { width: 100%; padding: 11px 12px; margin: 8px 0; border: 1px solid #d9d9d9; border-radius: 6px; box-sizing: border-box; font-size: 14px; }
        input:focus { border-color: #1677ff; outline: none; }
        button { width: 100%; padding: 11px; margin-top: 12px; border: none; border-radius: 6px; background: #1677ff; color: white; font-size: 15px; cursor: pointer; }
        button:hover { background: #0958d9; }
        button.reg-btn { background: #52c41a; }
        button.reg-btn:hover { background: #389e0d; }
        .error { color: #ff4d4f; font-size: 13px; text-align: center; margin-bottom: 10px; background: #fff2f0; border: 1px solid #ffccc7; padding: 6px 10px; border-radius: 6px; }
        .tip { font-size: 12px; color: #8c8c8c; text-align: center; margin-top: 10px; }
    </style>
</head>
<body>
    <div class="login-box">
        <h2>VPS 离线下载控制台</h2>
        <div class="auth-tabs">
            <div class="auth-tab {{ 'active' if mode != 'register' else '' }}" id="tabLogin" onclick="switchAuthTab('login')">账号登录</div>
            <div class="auth-tab {{ 'active' if mode == 'register' else '' }}" id="tabRegister" onclick="switchAuthTab('register')">注册账号</div>
        </div>
        {% if error %}<div class="error">{{ error }}</div>{% endif %}

        <form method="POST" action="/login" id="loginForm" style="display: {{ 'none' if mode == 'register' else 'block' }};">
            <input type="text" name="username" placeholder="请输入账号" autofocus required>
            <input type="password" name="password" placeholder="请输入密码" required>
            <button type="submit">登录</button>
        </form>

        <form method="POST" action="/register" id="registerForm" style="display: {{ 'block' if mode == 'register' else 'none' }};">
            <input type="text" name="username" placeholder="输入新账号（无位数限制）" required>
            <input type="password" name="password" placeholder="输入密码（无格式要求）" required>
            <button type="submit" class="reg-btn">立即注册并登录</button>
            <div class="tip">免邮箱验证 · 每个账号拥有独立下载目录与任务列表</div>
        </form>
    </div>
    <script>
        function switchAuthTab(mode) {
            const isReg = (mode === 'register');
            document.getElementById('tabLogin').classList.toggle('active', !isReg);
            document.getElementById('tabRegister').classList.toggle('active', isReg);
            document.getElementById('loginForm').style.display = isReg ? 'none' : 'block';
            document.getElementById('registerForm').style.display = isReg ? 'block' : 'none';
        }
    </script>
</body>
</html>
"""

HTML_TEMPLATE = r"""
<!DOCTYPE html>
<html lang="zh-CN">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>VPS 离线下载控制台</title>
    <style>
        body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; max-width: 1120px; margin: 20px auto; padding: 0 18px; background: #f0f2f5; color: #1f1f1f; }
        .top-bar { display: flex; justify-content: space-between; align-items: center; margin-bottom: 16px; flex-wrap: wrap; gap: 10px; }
        .top-bar h2 { margin: 0; font-size: 20px; }
        .user-bar { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
        .user-tag { background: #e6f4ff; color: #0958d9; border: 1px solid #91caff; padding: 4px 10px; border-radius: 6px; font-size: 13px; font-weight: 500; }
        .gw-tag { background: #f6ffed; color: #389e0d; border: 1px solid #b7eb8f; padding: 4px 10px; border-radius: 6px; font-size: 12px; }
        .limit-box { display: inline-flex; align-items: center; gap: 5px; background: #fff; border: 1px solid #d9d9d9; padding: 3px 8px; border-radius: 6px; font-size: 12px; color: #595959; }
        .limit-box input { padding: 3px 6px; border: 1px solid #d9d9d9; border-radius: 4px; font-size: 12px; outline: none; }
        .limit-box input:focus { border-color: #1677ff; }

        h3 { margin: 0 0 14px 0; font-size: 16px; }
        .card { background: white; padding: 18px; border-radius: 10px; box-shadow: 0 2px 8px rgba(0,0,0,0.05); margin-bottom: 18px; }
        .input-group { display: flex; gap: 10px; flex-wrap: wrap; }
        input[type="text"], input[type="password"], input[type="number"] { padding: 9px 12px; border: 1px solid #d9d9d9; border-radius: 6px; font-size: 14px; outline: none; }
        .input-group input { flex: 1; min-width: 140px; }
        input:focus { border-color: #1677ff; }
        select { padding: 6px 10px; border: 1px solid #d9d9d9; border-radius: 6px; font-size: 13px; background: white; }
        button { padding: 8px 16px; border: none; border-radius: 6px; background: #1677ff; color: white; cursor: pointer; font-size: 13px; transition: background 0.15s; }
        button:hover { background: #0958d9; }
        button:disabled { background: #bae0ff; cursor: not-allowed; }
        button.success { background: #52c41a; }
        button.success:hover { background: #389e0d; }
        button.danger { background: #ff4d4f; }
        button.danger:hover { background: #cf1322; }
        button.secondary { background: #8c8c8c; }
        button.secondary:hover { background: #595959; }
        button.outline { background: white; color: #1677ff; border: 1px solid #1677ff; }
        button.outline:hover { background: #e6f4ff; }
        button.sm { padding: 5px 10px; font-size: 12px; }

        .task { border: 1px solid #f0f0f0; border-radius: 8px; padding: 14px; margin-bottom: 10px; cursor: pointer; transition: all 0.15s; }
        .task:last-child { margin-bottom: 0; }
        .task:hover { border-color: #91caff; background: #fafafa; }
        .task.active { border-color: #1677ff; background: #f0f7ff; }
        .task-header { display: flex; justify-content: space-between; align-items: center; gap: 10px; margin-bottom: 8px; flex-wrap: wrap; }
        .task-name { font-weight: 600; word-break: break-all; flex: 1; font-size: 14px; }
        .progress-bar { width: 100%; height: 8px; background: #e9ecef; border-radius: 4px; overflow: hidden; margin: 8px 0; }
        .progress-fill { height: 100%; background: #52c41a; transition: width 0.3s; }
        .meta { font-size: 12px; color: #666; display: flex; justify-content: space-between; flex-wrap: wrap; gap: 8px; }
        .badge { display: inline-block; padding: 2px 7px; border-radius: 4px; font-size: 11px; font-weight: 500; }
        .badge-done { background: #f6ffed; color: #389e0d; border: 1px solid #b7eb8f; }
        .badge-ing { background: #e6f4ff; color: #0958d9; border: 1px solid #91caff; }

        .panel-header { display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 8px; margin-bottom: 12px; }
        .toolbar { display: flex; flex-wrap: wrap; gap: 8px; align-items: center; margin-bottom: 12px; padding-bottom: 12px; border-bottom: 1px solid #f0f0f0; }
        .tip-bar { font-size: 12px; color: #595959; background: #f6ffed; border: 1px solid #b7eb8f; padding: 8px 12px; border-radius: 6px; margin-bottom: 12px; }
        .file-row { display: flex; align-items: center; justify-content: space-between; padding: 10px 8px; border-bottom: 1px solid #f5f5f5; gap: 10px; }
        .file-row:hover { background: #fafafa; }
        .file-row:last-child { border-bottom: none; }
        .file-info { display: flex; align-items: center; gap: 10px; flex: 1; min-width: 0; }
        .file-path { word-break: break-all; font-size: 13px; }
        .folder-link { color: #1677ff; cursor: pointer; font-weight: 500; }
        .folder-link:hover { text-decoration: underline; }
        .file-size { color: #8c8c8c; font-size: 12px; white-space: nowrap; }
        .file-actions { display: flex; gap: 6px; white-space: nowrap; }
        a.btn-link { text-decoration: none; display: inline-block; padding: 5px 10px; font-size: 12px; border-radius: 6px; background: #52c41a; color: white; }
        a.btn-link:hover { background: #389e0d; }

        .modal-overlay { display: none; position: fixed; inset: 0; background: rgba(0,0,0,0.5); z-index: 1000; justify-content: center; align-items: center; padding: 16px; }
        .modal-overlay.show { display: flex; }
        .modal-box { background: white; border-radius: 10px; width: 100%; max-width: 780px; max-height: 86vh; display: flex; flex-direction: column; box-shadow: 0 8px 28px rgba(0,0,0,0.2); }
        .modal-header { padding: 16px 20px; border-bottom: 1px solid #f0f0f0; display: flex; justify-content: space-between; align-items: center; gap: 10px; }
        .modal-header h3 { margin: 0; font-size: 15px; word-break: break-all; }
        .modal-body { padding: 14px 20px; overflow-y: auto; flex: 1; }
        .modal-footer { padding: 14px 20px; border-top: 1px solid #f0f0f0; display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 10px; }
        .breadcrumb { font-size: 12px; color: #595959; margin-bottom: 10px; padding: 6px 10px; background: #f5f5f5; border-radius: 6px; word-break: break-all; }
        .breadcrumb span { color: #1677ff; cursor: pointer; }
        .breadcrumb span:hover { text-decoration: underline; }
        .spinner-box { text-align: center; padding: 40px 20px; color: #595959; }
        .spinner { width: 32px; height: 32px; border: 3px solid #e6f4ff; border-top-color: #1677ff; border-radius: 50%; animation: spin 0.8s linear infinite; margin: 0 auto 14px; }
        @keyframes spin { to { transform: rotate(360deg); } }

        .form-grid { display: grid; grid-template-columns: 95px 1fr; gap: 10px 12px; align-items: center; }
        .form-grid label { font-size: 13px; color: #595959; text-align: right; }
        .log-pre { background: #1e1e1e; color: #d4d4d4; padding: 12px; border-radius: 6px; font-family: monospace; font-size: 12px; max-height: 220px; overflow-y: auto; white-space: pre-wrap; word-break: break-all; margin-top: 10px; }
    </style>
</head>
<body>
    <div class="top-bar">
        <h2>VPS 离线下载控制台</h2>
        <div class="user-bar">
            <span class="gw-tag" id="gwStatusBadge">
                {% if sg_ip %}中转网关出口: {{ sg_ip }}{% else %}本机直连模式{% endif %}
            </span>

            {% if is_admin %}
            <div class="limit-box" title="输入中转VPS IP；留空点确定切回直连">
                <span>隧道IP:</span>
                <input type="text" id="sgIpInput" style="width: 132px;" value="{{ sg_ip }}" placeholder="留空=直连模式"
                       onkeydown="if(event.key==='Enter') confirmTunnelIp(document.getElementById('btnTunnelConfirm'))">
                <button class="sm" id="btnTunnelConfirm" style="padding:3px 8px;" onclick="confirmTunnelIp(this)">1.确定</button>
                <button class="outline sm" id="btnTunnelInstall" style="padding:3px 8px;" onclick="openTunnelInstallModal()">2.安装</button>
                <button class="success sm" id="btnTunnelTest" style="padding:3px 8px;" onclick="testTunnelIp(this)">3.测试</button>
            </div>

            <div class="limit-box" title="省流量上传限速（纯TCP隔离模式，填 0 不限速）">
                <span>上传限速:</span>
                <input type="number" id="uploadLimitInput" style="width: 58px;" min="0" step="0.1" value="{{ upload_limit_mb }}"
                       onkeydown="if(event.key==='Enter') saveUploadLimit(document.getElementById('saveUploadLimitBtn'))">
                <span>MB/s</span>
                <button class="outline sm" id="saveUploadLimitBtn" style="padding:3px 8px;" onclick="saveUploadLimit(this)">保存</button>
            </div>
            {% endif %}

            <span class="user-tag">当前账号: {{ username }}{% if is_admin %} (主账号){% endif %}</span>
            {% if is_admin %}
            <button class="outline sm" onclick="openAdminModal()">账号管理</button>
            {% endif %}
            <button class="secondary sm" onclick="location.href='/logout'">退出登录</button>
        </div>
    </div>

    <div class="card" id="dropCard">
        <div class="input-group">
            <input type="text" id="magnetInput" placeholder="粘贴 magnet:?xt=... / 40位哈希值，或直接将 .torrent 种子文件拖入此处"
                   onkeydown="if(event.key==='Enter') parseMagnet()">
            <button id="parseBtn" onclick="parseMagnet()">新建任务</button>
            <button class="outline" onclick="document.getElementById('torrentFileInput').click()">上传 .torrent</button>
            <input type="file" id="torrentFileInput" accept=".torrent" style="display:none;" onchange="uploadTorrentFile(this)">
        </div>
    </div>

    <div class="card">
        <div class="panel-header">
            <h3>我的下载任务 <span style="font-size:12px;color:#8c8c8c;font-weight:normal;">(独立 JSON 隔离存储，点击任务查看文件，下完自动停止上传)</span></h3>
        </div>
        <div id="taskList"><p style="color:#999;font-size:13px;">加载中...</p></div>
    </div>

    <div class="card" id="taskDetailCard" style="display:none;">
        <div class="panel-header">
            <h3 id="detailTitle" style="word-break:break-all;">任务文件</h3>
            <label style="font-size:13px; color:#595959; cursor:pointer;">
                <input type="checkbox" id="onlyCompletedCb" checked onchange="renderTaskFiles()"> 仅显示已下载完成 (100%)
            </label>
        </div>
        <div class="tip-bar">
            ⚡ <b>提速提示：</b>已支持 HTTP Range 多线程分片直链！外网设备提取请点<b>「复制链接」</b>粘贴到 <b>IDM / 迅雷</b> 多线程下载；若当前就在本机桌面，点<b>「打开文件夹」</b>可直接访问本地硬盘文件。
        </div>
        <div class="toolbar">
            <label style="cursor:pointer; font-size:13px; margin-right:6px;">
                <input type="checkbox" id="selectAllFiles" onchange="toggleSelectAllFiles(this)"> 全选
            </label>
            <button class="outline sm" id="copySelectedBtn" onclick="copySelectedLinks(this)">复制选中链接</button>
            <button class="success sm" onclick="downloadSelectedZip()">打包提取选中 (ZIP)</button>
            <button class="danger sm" onclick="deleteSelectedTaskFiles()">删除选中文件</button>
            <button class="secondary sm" onclick="loadTaskDetail(activeTaskHash)">刷新</button>
        </div>
        <div id="taskFileList"></div>
    </div>

    <!-- 种子文件选择弹窗 -->
    <div class="modal-overlay" id="torrentModal">
        <div class="modal-box">
            <div class="modal-header">
                <h3 id="modalTitle">正在解析磁力链接...</h3>
                <button class="secondary sm" onclick="cancelModal()">关闭</button>
            </div>
            <div class="modal-body" id="modalBody">
                <div id="modalLoading" class="spinner-box">
                    <div class="spinner"></div>
                    <div id="modalLoadingText">正在并发检索云端缓存、本地 DHT 与网络节点...</div>
                    <div id="modalPeersText" style="font-size:12px;color:#8c8c8c;margin-top:6px;">已连接节点: 0</div>
                </div>
                <div id="modalContent" style="display:none;">
                    <div class="toolbar">
                        <button class="sm" onclick="modalSelectAll(true)">全部选择</button>
                        <button class="secondary sm" onclick="modalSelectAll(false)">全部取消</button>
                        <select id="modalSort" onchange="renderModalList()">
                            <option value="size_desc">按大小排列 (大 → 小)</option>
                            <option value="size_asc">按大小排列 (小 → 大)</option>
                            <option value="name_asc">按名称排列 (A → Z)</option>
                        </select>
                    </div>
                    <div class="breadcrumb" id="modalBreadcrumb"></div>
                    <div id="modalFileList"></div>
                </div>
            </div>
            <div class="modal-footer">
                <span id="modalSummary" style="font-size:13px; color:#595959;">等待元数据...</span>
                <div style="display:flex; gap:8px;">
                    <button class="secondary" onclick="cancelModal()">取消</button>
                    <button class="success" id="modalConfirmBtn" disabled onclick="confirmTorrentSelection()">立即下载</button>
                </div>
            </div>
        </div>
    </div>

    {% if is_admin %}
    <!-- 隧道一键安装弹窗 -->
    <div class="modal-overlay" id="tunnelInstallModal">
        <div class="modal-box" style="max-width: 520px;">
            <div class="modal-header">
                <h3>一键安装中转网关服务到目标 VPS</h3>
                <button class="secondary sm" onclick="closeTunnelInstallModal()">关闭</button>
            </div>
            <div class="modal-body">
                <div class="form-grid">
                    <label>目标 VPS IP:</label>
                    <input type="text" id="installTargetIp" placeholder="中转 VPS 公网 IP">
                    <label>SSH 端口:</label>
                    <input type="number" id="installSshPort" value="22">
                    <label>SSH 账号:</label>
                    <input type="text" id="installSshUser" value="root">
                    <label>SSH 密码:</label>
                    <input type="text" id="installSshPass" value="NP1215GP55*3*">
                </div>
                <div id="installLogBox" class="log-pre" style="display:none;"></div>
            </div>
            <div class="modal-footer">
                <span style="font-size:12px;color:#8c8c8c;">自动部署中转网关并放行 5000 / 51413 / 51820 / 51821 端口</span>
                <div style="display:flex; gap:8px;">
                    <button class="secondary" onclick="closeTunnelInstallModal()">取消</button>
                    <button class="success" id="startInstallBtn" onclick="executeTunnelInstall()">开始安装</button>
                </div>
            </div>
        </div>
    </div>

    <!-- 隧道连通性测试弹窗 -->
    <div class="modal-overlay" id="tunnelTestModal">
        <div class="modal-box" style="max-width: 500px;">
            <div class="modal-header">
                <h3 id="testModalTitle">中转隧道连通性测试</h3>
                <button class="secondary sm" onclick="document.getElementById('tunnelTestModal').classList.remove('show')">关闭</button>
            </div>
            <div class="modal-body">
                <div id="testResultBody" style="font-size:13px;line-height:1.8;">正在测试中...</div>
            </div>
            <div class="modal-footer">
                <span></span>
                <button onclick="document.getElementById('tunnelTestModal').classList.remove('show')">关闭</button>
            </div>
        </div>
    </div>

    <!-- 多用户账号管理弹窗 -->
    <div class="modal-overlay" id="adminModal">
        <div class="modal-box" style="max-width: 620px;">
            <div class="modal-header">
                <h3>多用户账号管理 (每个账号独立 JSON 与独立目录)</h3>
                <button class="secondary sm" onclick="closeAdminModal()">关闭</button>
            </div>
            <div class="modal-body">
                <div class="input-group" style="margin-bottom: 16px;">
                    <input type="text" id="newUsername" placeholder="新账号名 (无位数限制)">
                    <input type="text" id="newPassword" placeholder="登录密码 (无限制)">
                    <button class="success" onclick="createNewUser()">创建账号</button>
                </div>
                <div id="userListContainer">加载中...</div>
            </div>
        </div>
    </div>
    {% endif %}

    <script>
        const USER_NAME = {{ username | tojson }};
        const USER_TOKEN = {{ user_token | tojson }};
        const IS_ADMIN = {{ is_admin | tojson }};
        let CURRENT_SG_IP = {{ sg_ip | tojson }};
        const CAN_OPEN_FOLDER = {{ can_open_folder | tojson }};
        const IS_LOCAL_HOST = (window.location.hostname === '127.0.0.1' || window.location.hostname === 'localhost' || window.location.hostname.startsWith('192.168.') || window.location.hostname.startsWith('10.'));

        let activeTaskHash = null;
        let currentTaskFiles = [];
        let currentModalHash = null;
        let isNewUnconfirmed = false;
        let modalPollTimer = null;
        let modalFiles = [];
        let currentDir = "";

        // ====== 隧道配置（1.确定 / 2.安装 / 3.测试） ======
        async function confirmTunnelIp(btnEl) {
            const input = document.getElementById('sgIpInput');
            const ip = input.value.trim();
            const orig = btnEl ? btnEl.textContent : '1.确定';
            if (btnEl) btnEl.disabled = true;
            try {
                const res = await apiFetch('/api/tunnel/config', {
                    method: 'POST',
                    headers: {'Content-Type': 'application/json'},
                    body: JSON.stringify({ip})
                });
                if (!res) return;
                const data = await res.json();
                if (data.error) {
                    alert(data.error);
                    return;
                }
                CURRENT_SG_IP = data.ip || '';
                input.value = CURRENT_SG_IP;
                document.getElementById('gwStatusBadge').textContent =
                    CURRENT_SG_IP ? `中转网关出口: ${CURRENT_SG_IP}` : '本机直连模式';
                if (btnEl) {
                    btnEl.textContent = '✓ 已应用';
                    setTimeout(() => { btnEl.textContent = orig; }, 1500);
                }
            } finally {
                if (btnEl) btnEl.disabled = false;
            }
        }

        function openTunnelInstallModal() {
            const ip = document.getElementById('sgIpInput').value.trim();
            if (!ip) {
                alert('请先在左侧输入框填写要安装中转网关的 VPS IP');
                document.getElementById('sgIpInput').focus();
                return;
            }
            document.getElementById('installTargetIp').value = ip;
            const logBox = document.getElementById('installLogBox');
            logBox.style.display = 'none';
            logBox.textContent = '';
            document.getElementById('tunnelInstallModal').classList.add('show');
        }

        function closeTunnelInstallModal() {
            document.getElementById('tunnelInstallModal').classList.remove('show');
        }

        async function executeTunnelInstall() {
            const ip = document.getElementById('installTargetIp').value.trim();
            const port = parseInt(document.getElementById('installSshPort').value, 10) || 22;
            const username = document.getElementById('installSshUser').value.trim() || 'root';
            const password = document.getElementById('installSshPass').value;

            if (!ip) {
                alert('请填写目标 VPS IP');
                return;
            }
            if (!password) {
                alert('请填写 SSH 密码');
                return;
            }

            const btn = document.getElementById('startInstallBtn');
            const logBox = document.getElementById('installLogBox');
            btn.disabled = true;
            btn.textContent = '正在连接并安装...';
            logBox.style.display = 'block';
            logBox.textContent = `[1/3] 正在通过 SSH (${username}@${ip}:${port}) 连接目标服务器...\n[2/3] 正在检测 Python3 环境并上传中转网关脚本...\n[3/3] 正在启动服务并放行防火墙端口，请稍候...\n`;

            try {
                const res = await apiFetch('/api/tunnel/install', {
                    method: 'POST',
                    headers: {'Content-Type': 'application/json'},
                    body: JSON.stringify({ip, port, username, password})
                });
                if (!res) return;
                const data = await res.json();
                if (data.error) {
                    logBox.textContent += `\n❌ 安装失败：\n${data.error}`;
                    return;
                }
                logBox.textContent += `\n✅ 安装并启动成功！\n${data.output || ''}`;
                document.getElementById('sgIpInput').value = ip;
                await confirmTunnelIp(document.getElementById('btnTunnelConfirm'));
            } finally {
                btn.disabled = false;
                btn.textContent = '开始安装';
            }
        }

        async function testTunnelIp(btnEl) {
            const ip = document.getElementById('sgIpInput').value.trim();
            if (!ip) {
                alert('请先在左侧输入框填写要测试的中转 VPS IP');
                document.getElementById('sgIpInput').focus();
                return;
            }
            const modal = document.getElementById('tunnelTestModal');
            const title = document.getElementById('testModalTitle');
            const body = document.getElementById('testResultBody');
            title.textContent = `测试中转节点：${ip}`;
            body.innerHTML = '<div class="spinner-box" style="padding:20px;"><div class="spinner"></div><div>正在检测隧道端口、代理鉴权与延迟...</div></div>';
            modal.classList.add('show');

            if (btnEl) btnEl.disabled = true;
            try {
                const res = await apiFetch('/api/tunnel/test', {
                    method: 'POST',
                    headers: {'Content-Type': 'application/json'},
                    body: JSON.stringify({ip})
                });
                if (!res) return;
                const data = await res.json();
                if (data.error) {
                    body.innerHTML = `<p style="color:#cf1322;">❌ 测试异常：${escapeHtml(data.error)}</p>`;
                    return;
                }
                const fmtCheck = (item) => {
                    const icon = item.ok ? '✅' : '❌';
                    const color = item.ok ? '#389e0d' : '#cf1322';
                    const lat = item.latency_ms !== null ? ` (${item.latency_ms} ms)` : '';
                    return `<div style="padding:6px 0;border-bottom:1px solid #f0f0f0;">
                        ${icon} <b>${escapeHtml(item.name)}</b>：
                        <span style="color:${color};">${escapeHtml(item.detail)}${lat}</span>
                    </div>`;
                };
                body.innerHTML = (data.checks || []).map(fmtCheck).join('') +
                    `<div style="margin-top:12px;font-size:12px;color:#666;">
                        ${data.all_ok ? '🎉 全部检测通过！可点击「1.确定」启用该中转节点。' : '⚠️ 部分端口未通，请确认目标服务器防火墙已放行对应端口，或点击「2.安装」重新部署。'}
                    </div>`;
            } finally {
                if (btnEl) btnEl.disabled = false;
            }
        }

        // ====== BT 下载与文件管理逻辑 ======

        document.addEventListener('dragover', e => e.preventDefault());
        document.addEventListener('drop', e => {
            e.preventDefault();
            if (e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files.length > 0) {
                const file = e.dataTransfer.files[0];
                if (file.name.toLowerCase().endsWith('.torrent')) {
                    uploadTorrentBlob(file);
                } else {
                    alert('请拖入 .torrent 后缀的种子文件');
                }
            }
        });

        function escapeHtml(str) {
            return String(str)
                .replace(/&/g, "&amp;")
                .replace(/</g, "&lt;")
                .replace(/>/g, "&gt;")
                .replace(/"/g, "&quot;");
        }

        function formatSize(bytes) {
            if (bytes < 1024) return bytes + ' B';
            if (bytes < 1048576) return (bytes / 1024).toFixed(1) + ' KB';
            if (bytes < 1073741824) return (bytes / 1048576).toFixed(2) + ' MB';
            return (bytes / 1073741824).toFixed(2) + ' GB';
        }

        function formatEta(seconds, isDone) {
            if (isDone || seconds === 0) return '已完成';
            if (seconds == null || seconds < 0 || !isFinite(seconds)) return '计算中...';
            const d = Math.floor(seconds / 86400);
            const h = Math.floor((seconds % 86400) / 3600);
            const m = Math.floor((seconds % 3600) / 60);
            const s = Math.floor(seconds % 60);
            if (d > 0) return `${d}天${h}小时`;
            if (h > 0) return `${h}小时${m}分`;
            if (m > 0) return `${m}分${s}秒`;
            return `${s}秒`;
        }

        function buildDownloadUrl(relPath) {
            const host = (IS_LOCAL_HOST && CURRENT_SG_IP) ? `${CURRENT_SG_IP}:5000` : window.location.host;
            return `${window.location.protocol}//${host}/api/download?path=${encodeURIComponent(relPath)}&u=${encodeURIComponent(USER_NAME)}&token=${encodeURIComponent(USER_TOKEN)}`;
        }

        function copyTextToClipboard(text, btnEl, originalText) {
            const finish = () => {
                if (!btnEl) return;
                btnEl.textContent = '✓ 已复制';
                setTimeout(() => { btnEl.textContent = originalText; }, 1500);
            };
            if (navigator.clipboard && window.isSecureContext) {
                navigator.clipboard.writeText(text).then(finish).catch(() => fallbackCopy(text, finish));
            } else {
                fallbackCopy(text, finish);
            }
        }

        function fallbackCopy(text, cb) {
            const ta = document.createElement('textarea');
            ta.value = text;
            ta.style.position = 'fixed';
            ta.style.left = '-9999px';
            document.body.appendChild(ta);
            ta.select();
            try {
                document.execCommand('copy');
                if (cb) cb();
            } catch (e) {}
            document.body.removeChild(ta);
        }

        async function apiFetch(url, options) {
            const res = await fetch(url, options);
            if (res.status === 401) {
                location.href = '/login';
                return null;
            }
            return res;
        }

        async function saveUploadLimit(btnEl) {
            const input = document.getElementById('uploadLimitInput');
            const val = parseFloat(input.value);
            if (isNaN(val) || val < 0) {
                alert('请输入大于或等于 0 的数字（0 表示不限速）');
                return;
            }
            const res = await apiFetch('/api/settings/upload_limit', {
                method: 'POST',
                headers: {'Content-Type': 'application/json'},
                body: JSON.stringify({upload_limit_mb: val})
            });
            if (!res) return;
            const data = await res.json();
            if (data.error) {
                alert(data.error);
                return;
            }
            input.value = data.upload_limit_mb;
            if (btnEl) {
                btnEl.textContent = '✓ 已生效';
                setTimeout(() => { btnEl.textContent = '保存'; }, 1500);
            }
        }

        async function openAdminModal() {
            if (!IS_ADMIN) return;
            document.getElementById('adminModal').classList.add('show');
            await loadUsersList();
        }

        function closeAdminModal() {
            document.getElementById('adminModal').classList.remove('show');
        }

        async function loadUsersList() {
            const res = await apiFetch('/api/admin/users');
            if (!res) return;
            const users = await res.json();
            const container = document.getElementById('userListContainer');
            container.innerHTML = users.map(u => `
                <div class="file-row">
                    <div class="file-info">
                        <b>${escapeHtml(u.username)}</b>
                        ${u.role === 'admin' ? '<span class="badge badge-done">主账号</span>' : '<span class="badge badge-ing">子账号</span>'}
                        <span class="file-size">任务数: ${u.task_count} | JSON: tasks_${escapeHtml(u.username)}.json</span>
                    </div>
                    <div class="file-actions">
                        <button class="outline sm" onclick="resetUserPassword('${escapeHtml(u.username)}')">改密码</button>
                        ${u.role !== 'admin' ? `<button class="danger sm" onclick="deleteUserAccount('${escapeHtml(u.username)}')">删除账号</button>` : ''}
                    </div>
                </div>
            `).join('');
        }

        async function createNewUser() {
            const username = document.getElementById('newUsername').value.trim();
            const password = document.getElementById('newPassword').value;
            if (!username || !password) {
                alert('请填写新账号名和密码');
                return;
            }
            const res = await apiFetch('/api/admin/users', {
                method: 'POST',
                headers: {'Content-Type': 'application/json'},
                body: JSON.stringify({username, password})
            });
            if (!res) return;
            const data = await res.json();
            if (data.error) {
                alert(data.error);
                return;
            }
            document.getElementById('newUsername').value = '';
            document.getElementById('newPassword').value = '';
            loadUsersList();
        }

        async function resetUserPassword(username) {
            const newPwd = prompt(`请输入账号 [${username}] 的新密码：`);
            if (!newPwd) return;
            const res = await apiFetch('/api/admin/users/password', {
                method: 'POST',
                headers: {'Content-Type': 'application/json'},
                body: JSON.stringify({username, password: newPwd})
            });
            if (!res) return;
            const data = await res.json();
            if (data.error) alert(data.error);
            else alert('密码修改成功');
        }

        async function deleteUserAccount(username) {
            if (!confirm(`确定删除账号 [${username}] 吗？\n该账号的 tasks_${username}.json 和所有下载文件都将被永久清除！`)) return;
            const res = await apiFetch('/api/admin/users/delete', {
                method: 'POST',
                headers: {'Content-Type': 'application/json'},
                body: JSON.stringify({username})
            });
            if (!res) return;
            const data = await res.json();
            if (data.error) alert(data.error);
            else loadUsersList();
        }

        async function parseMagnet() {
            const input = document.getElementById('magnetInput');
            const btn = document.getElementById('parseBtn');
            const magnet = input.value.trim();
            if (!magnet) return;

            btn.disabled = true;
            btn.textContent = '解析中...';
            try {
                const res = await apiFetch('/api/parse', {
                    method: 'POST',
                    headers: {'Content-Type': 'application/json'},
                    body: JSON.stringify({magnet})
                });
                if (!res) return;
                const data = await res.json();
                if (data.error) {
                    alert(data.error);
                    return;
                }
                input.value = '';
                openModalForTask(data.hash, true);
            } finally {
                btn.disabled = false;
                btn.textContent = '新建任务';
            }
        }

        async function uploadTorrentBlob(file) {
            const fd = new FormData();
            fd.append('torrent', file);
            const res = await apiFetch('/api/upload_torrent', {
                method: 'POST',
                body: fd
            });
            if (!res) return;
            const data = await res.json();
            if (data.error) {
                alert(data.error);
                return;
            }
            openModalForTask(data.hash, true);
        }

        function uploadTorrentFile(fileInput) {
            if (!fileInput.files || !fileInput.files[0]) return;
            const file = fileInput.files[0];
            fileInput.value = '';
            uploadTorrentBlob(file);
        }

        function openModalForTask(hash, isNew) {
            currentModalHash = hash;
            isNewUnconfirmed = isNew;
            currentDir = "";
            modalFiles = [];

            document.getElementById('modalTitle').textContent = isNew ? '正在解析种子信息...' : '调整下载文件';
            document.getElementById('modalLoading').style.display = 'block';
            document.getElementById('modalContent').style.display = 'none';
            document.getElementById('modalConfirmBtn').disabled = true;
            document.getElementById('modalConfirmBtn').textContent = isNew ? '立即下载' : '保存修改';
            document.getElementById('modalSummary').textContent = '等待获取文件目录...';
            document.getElementById('torrentModal').classList.add('show');

            pollModalMetadata();
        }

        async function pollModalMetadata() {
            if (!currentModalHash) return;
            const res = await apiFetch(`/api/torrent_files/${currentModalHash}`);
            if (!res) return;
            const data = await res.json();

            if (data.pending) {
                document.getElementById('modalPeersText').textContent =
                    `已连接节点: ${data.peers || 0} (本地直连DHT: ${data.meta_peers || 0} / 主下载节点: ${data.sg_peers || 0})`;
                modalPollTimer = setTimeout(pollModalMetadata, 900);
                return;
            }
            if (data.error) {
                alert(data.error);
                closeModalOnly();
                return;
            }

            document.getElementById('modalTitle').textContent = data.name;
            document.getElementById('modalLoading').style.display = 'none';
            document.getElementById('modalContent').style.display = 'block';
            document.getElementById('modalConfirmBtn').disabled = false;

            modalFiles = data.files.map(f => ({
                index: f.index,
                path: f.path,
                size: f.size,
                selected: isNewUnconfirmed ? true : (f.priority > 0)
            }));
            renderModalList();
        }

        function closeModalOnly() {
            if (modalPollTimer) {
                clearTimeout(modalPollTimer);
                modalPollTimer = null;
            }
            document.getElementById('torrentModal').classList.remove('show');
            currentModalHash = null;
            isNewUnconfirmed = false;
        }

        async function cancelModal() {
            const hashToCancel = currentModalHash;
            const shouldDelete = isNewUnconfirmed;
            closeModalOnly();
            if (shouldDelete && hashToCancel) {
                await apiFetch('/api/remove', {
                    method: 'POST',
                    headers: {'Content-Type': 'application/json'},
                    body: JSON.stringify({hash: hashToCancel, delete_files: true})
                });
            }
        }

        async function confirmTorrentSelection() {
            if (!currentModalHash) return;
            const selectedIndices = modalFiles.filter(f => f.selected).map(f => f.index);
            if (selectedIndices.length === 0) {
                alert('请至少选择一个要下载的文件');
                return;
            }
            const targetHash = currentModalHash;
            const res = await apiFetch(`/api/torrent_files/${targetHash}`, {
                method: 'POST',
                headers: {'Content-Type': 'application/json'},
                body: JSON.stringify({ selected_indices: selectedIndices })
            });
            if (!res) return;
            const data = await res.json();
            if (data.error) {
                alert(data.error);
                return;
            }
            closeModalOnly();
            activeTaskHash = targetHash;
            await fetchStatus();
            loadTaskDetail(targetHash);
        }

        function modalSelectAll(checked) {
            modalFiles.forEach(f => f.selected = checked);
            renderModalList();
        }

        function enterDir(encodedDir) {
            currentDir = decodeURIComponent(encodedDir);
            renderModalList();
        }

        function toggleFolder(encodedFolder, checked) {
            const prefix = decodeURIComponent(encodedFolder) + "/";
            modalFiles.forEach(f => {
                if (f.path.startsWith(prefix)) f.selected = checked;
            });
            renderModalList();
        }

        function toggleSingleFile(index, checked) {
            const f = modalFiles.find(x => x.index === index);
            if (f) f.selected = checked;
            updateModalSummary();
        }

        function updateModalSummary() {
            const selected = modalFiles.filter(f => f.selected);
            const totalSize = selected.reduce((sum, f) => sum + f.size, 0);
            document.getElementById('modalSummary').textContent =
                `已选 ${selected.length} / ${modalFiles.length} 个文件，共 ${formatSize(totalSize)}`;
        }

        function renderBreadcrumb() {
            const bc = document.getElementById('modalBreadcrumb');
            if (!currentDir) {
                bc.innerHTML = '当前位置: <b>根目录</b>';
                return;
            }
            const parts = currentDir.split('/');
            let html = '当前位置: <span onclick="enterDir(\'\')">根目录</span>';
            let acc = '';
            parts.forEach((p, idx) => {
                acc = acc ? acc + '/' + p : p;
                if (idx === parts.length - 1) {
                    html += ` / <b>${escapeHtml(p)}</b>`;
                } else {
                    html += ` / <span onclick="enterDir('${encodeURIComponent(acc)}')">${escapeHtml(p)}</span>`;
                }
            });
            bc.innerHTML = html;
        }

        function renderModalList() {
            renderBreadcrumb();
            const sortMode = document.getElementById('modalSort').value;
            const prefix = currentDir ? currentDir + "/" : "";
            const folderMap = {};
            const directFiles = [];

            modalFiles.forEach(f => {
                if (!f.path.startsWith(prefix)) return;
                const rest = f.path.slice(prefix.length);
                const slashIdx = rest.indexOf('/');
                if (slashIdx === -1) {
                    directFiles.push({ ...f, name: rest });
                } else {
                    const folderName = rest.slice(0, slashIdx);
                    if (!folderMap[folderName]) {
                        folderMap[folderName] = {
                            name: folderName,
                            fullPath: prefix + folderName,
                            size: 0,
                            totalCount: 0,
                            selectedCount: 0
                        };
                    }
                    folderMap[folderName].size += f.size;
                    folderMap[folderName].totalCount += 1;
                    if (f.selected) folderMap[folderName].selectedCount += 1;
                }
            });

            const folders = Object.values(folderMap);
            const comparator = (a, b) => {
                if (sortMode === 'size_desc') return b.size - a.size;
                if (sortMode === 'size_asc') return a.size - b.size;
                return a.name.localeCompare(b.name);
            };
            folders.sort(comparator);
            directFiles.sort(comparator);

            let html = '';
            if (currentDir) {
                const parentDir = currentDir.includes('/') ? currentDir.slice(0, currentDir.lastIndexOf('/')) : '';
                html += `
                    <div class="file-row">
                        <div class="file-info">
                            <span class="folder-link" onclick="enterDir('${encodeURIComponent(parentDir)}')">⬅️ 返回上一级</span>
                        </div>
                    </div>
                `;
            }

            folders.forEach((dir, i) => {
                const allSel = dir.selectedCount === dir.totalCount;
                const encPath = encodeURIComponent(dir.fullPath);
                html += `
                    <div class="file-row">
                        <div class="file-info">
                            <input type="checkbox" id="dir_cb_${i}" ${allSel ? 'checked' : ''}
                                onchange="toggleFolder('${encPath}', this.checked)">
                            <span class="file-path folder-link" onclick="enterDir('${encPath}')">
                                📁 ${escapeHtml(dir.name)} (${dir.selectedCount}/${dir.totalCount})
                            </span>
                        </div>
                        <span class="file-size">${formatSize(dir.size)}</span>
                    </div>
                `;
            });

            directFiles.forEach(f => {
                html += `
                    <div class="file-row">
                        <div class="file-info">
                            <input type="checkbox" ${f.selected ? 'checked' : ''}
                                onchange="toggleSingleFile(${f.index}, this.checked)">
                            <span class="file-path">📄 ${escapeHtml(f.name)}</span>
                        </div>
                        <span class="file-size">${formatSize(f.size)}</span>
                    </div>
                `;
            });

            document.getElementById('modalFileList').innerHTML = html || '<p style="color:#999;font-size:13px;">该目录为空</p>';

            folders.forEach((dir, i) => {
                const cb = document.getElementById(`dir_cb_${i}`);
                if (cb && dir.selectedCount > 0 && dir.selectedCount < dir.totalCount) {
                    cb.indeterminate = true;
                }
            });
            updateModalSummary();
        }

        function copyTaskMagnet(encMagnet, btnEl) {
            const magnet = decodeURIComponent(encMagnet);
            copyTextToClipboard(magnet, btnEl, '复制 Magnet');
        }

        async function fetchStatus() {
            const res = await apiFetch('/api/status');
            if (!res) return;
            const tasks = await res.json();
            const list = document.getElementById('taskList');

            if (tasks.length === 0) {
                list.innerHTML = '<p style="color:#999;font-size:13px;">当前账号暂无下载任务，请在上方粘贴磁力链接或拖入 .torrent 文件</p>';
                document.getElementById('taskDetailCard').style.display = 'none';
                activeTaskHash = null;
                return;
            }

            if (!activeTaskHash || !tasks.some(t => t.hash === activeTaskHash)) {
                activeTaskHash = tasks[0].hash;
                loadTaskDetail(activeTaskHash);
            }

            list.innerHTML = tasks.map(t => {
                const encMagnet = encodeURIComponent(t.magnet || `magnet:?xt=urn:btih:${t.hash}`);
                return `
                    <div class="task ${t.hash === activeTaskHash ? 'active' : ''}" onclick="selectTask('${t.hash}')">
                        <div class="task-header">
                            <span class="task-name">${escapeHtml(t.name)}</span>
                            <div style="display:flex;gap:6px;white-space:nowrap;" onclick="event.stopPropagation()">
                                <button class="outline sm" onclick="copyTaskMagnet('${encMagnet}', this)">复制 Magnet</button>
                                <button class="outline sm" ${t.has_metadata ? '' : 'disabled'} onclick="openModalForTask('${t.hash}', false)">调整文件</button>
                                <button class="secondary sm" onclick="removeTask('${t.hash}', false)">仅删任务</button>
                                <button class="danger sm" onclick="removeTask('${t.hash}', true)">删任务及文件</button>
                            </div>
                        </div>
                        <div class="progress-bar">
                            <div class="progress-fill" style="width: ${t.progress}%"></div>
                        </div>
                        <div class="meta">
                            <span>状态: ${escapeHtml(t.state)}</span>
                            <span>进度: ${t.progress}%</span>
                            <span>下载: ${formatSize(t.download_rate)}/s</span>
                            <span>最快下载: ${formatSize(t.max_download_rate || 0)}/s</span>
                            <span>上传: ${formatSize(t.upload_rate || 0)}/s</span>
                            <span>预计剩余: ${formatEta(t.eta_seconds, t.is_done)}</span>
                            <span>连接数: ${t.peers}</span>
                        </div>
                    </div>
                `;
            }).join('');
        }

        function selectTask(hash) {
            activeTaskHash = hash;
            fetchStatus();
            loadTaskDetail(hash);
        }

        async function removeTask(hash, deleteFiles) {
            if (deleteFiles && !confirm('确定删除任务并永久删除本地硬盘上的对应文件及记录吗？')) return;
            await apiFetch('/api/remove', {
                method: 'POST',
                headers: {'Content-Type': 'application/json'},
                body: JSON.stringify({hash, delete_files: deleteFiles})
            });
            if (activeTaskHash === hash) {
                activeTaskHash = null;
                document.getElementById('taskDetailCard').style.display = 'none';
            }
            fetchStatus();
        }

        async function loadTaskDetail(hash) {
            if (!hash) return;
            const res = await apiFetch(`/api/task_detail/${hash}`);
            if (!res) return;
            const data = await res.json();
            if (data.error) return;

            document.getElementById('taskDetailCard').style.display = 'block';
            document.getElementById('detailTitle').textContent = `任务文件：${data.name}`;
            currentTaskFiles = data.files || [];
            renderTaskFiles();
        }

        function renderTaskFiles() {
            const onlyCompleted = document.getElementById('onlyCompletedCb').checked;
            const list = document.getElementById('taskFileList');
            document.getElementById('selectAllFiles').checked = false;

            let visible = currentTaskFiles.filter(f => f.priority > 0);
            if (onlyCompleted) {
                visible = visible.filter(f => f.completed && f.exists);
            }

            if (visible.length === 0) {
                list.innerHTML = `<p style="color:#999;font-size:13px;">${
                    onlyCompleted ? '暂无已下载完成的文件（取消勾选右上角“仅显示已下载完成”可查看下载中进度）' : '当前任务没有选中的文件'
                }</p>`;
                return;
            }

            list.innerHTML = visible.map(f => {
                const encPath = encodeURIComponent(f.path);
                const canExtract = f.exists && f.downloaded > 0;
                const badge = f.completed
                    ? '<span class="badge badge-done">已完成</span>'
                    : `<span class="badge badge-ing">${f.progress}%</span>`;
                return `
                    <div class="file-row">
                        <div class="file-info">
                            <input type="checkbox" class="task-file-cb" value="${encPath}" ${canExtract ? '' : 'disabled'}>
                            ${badge}
                            <span class="file-path">${escapeHtml(f.display_name)}</span>
                        </div>
                        <span class="file-size">${formatSize(f.size)}</span>
                        <div class="file-actions">
                            ${canExtract ? `
                                ${(IS_LOCAL_HOST && CAN_OPEN_FOLDER) ? `<button class="secondary sm" onclick="openLocalFolder('${encPath}')">打开文件夹</button>` : ''}
                                <button class="outline sm" onclick="copySingleLink('${encPath}', this)">复制链接</button>
                                <a class="btn-link" href="/api/download?path=${encPath}&u=${encodeURIComponent(USER_NAME)}&token=${encodeURIComponent(USER_TOKEN)}">下载</a>
                            ` : ''}
                            <button class="danger sm" onclick="deleteTaskFile('${encPath}')">删除</button>
                        </div>
                    </div>
                `;
            }).join('');
        }

        async function openLocalFolder(encPath) {
            const path = decodeURIComponent(encPath);
            const res = await apiFetch('/api/open_folder', {
                method: 'POST',
                headers: {'Content-Type': 'application/json'},
                body: JSON.stringify({path})
            });
            if (!res) return;
            const data = await res.json();
            if (data.error) alert(data.error);
        }

        function toggleSelectAllFiles(master) {
            document.querySelectorAll('.task-file-cb:not(:disabled)').forEach(cb => cb.checked = master.checked);
        }

        function getSelectedTaskPaths() {
            return Array.from(document.querySelectorAll('.task-file-cb:checked'))
                        .map(cb => decodeURIComponent(cb.value));
        }

        function copySingleLink(encPath, btnEl) {
            const url = buildDownloadUrl(decodeURIComponent(encPath));
            copyTextToClipboard(url, btnEl, '复制链接');
        }

        function copySelectedLinks(btnEl) {
            const paths = getSelectedTaskPaths();
            if (paths.length === 0) {
                alert('请先勾选要复制链接的文件');
                return;
            }
            const urls = paths.map(p => buildDownloadUrl(p)).join('\n');
            copyTextToClipboard(urls, btnEl, '复制选中链接');
        }

        function downloadSelectedZip() {
            const paths = getSelectedTaskPaths();
            if (paths.length === 0) {
                alert('请先勾选要打包提取的文件');
                return;
            }
            const form = document.createElement('form');
            form.method = 'POST';
            form.action = '/api/download_zip';
            const input = document.createElement('input');
            input.type = 'hidden';
            input.name = 'paths';
            input.value = JSON.stringify(paths);
            form.appendChild(input);
            document.body.appendChild(form);
            form.submit();
            document.body.removeChild(form);
        }

        async function deleteTaskFile(encPath) {
            const path = decodeURIComponent(encPath);
            if (!confirm('确定删除该文件并同步移除记录吗？')) return;
            const res = await apiFetch('/api/delete_task_files', {
                method: 'POST',
                headers: {'Content-Type': 'application/json'},
                body: JSON.stringify({hash: activeTaskHash, paths: [path]})
            });
            if (!res) return;
            const data = await res.json();
            if (data.task_removed) {
                activeTaskHash = null;
                document.getElementById('taskDetailCard').style.display = 'none';
            } else {
                loadTaskDetail(activeTaskHash);
            }
            fetchStatus();
        }

        async function deleteSelectedTaskFiles() {
            const paths = getSelectedTaskPaths();
            if (paths.length === 0) {
                alert('请先勾选要删除的文件');
                return;
            }
            if (!confirm(`确定永久删除选中的 ${paths.length} 个文件并同步移除记录吗？`)) return;
            const res = await apiFetch('/api/delete_task_files', {
                method: 'POST',
                headers: {'Content-Type': 'application/json'},
                body: JSON.stringify({hash: activeTaskHash, paths})
            });
            if (!res) return;
            const data = await res.json();
            if (data.task_removed) {
                activeTaskHash = null;
                document.getElementById('taskDetailCard').style.display = 'none';
            } else {
                loadTaskDetail(activeTaskHash);
            }
            fetchStatus();
        }

        setInterval(() => {
            fetchStatus();
            if (activeTaskHash) loadTaskDetail(activeTaskHash);
        }, 2500);

        fetchStatus();
    </script>
</body>
</html>
"""


@app.route('/login', methods=['GET', 'POST'])
def login():
    error = None
    if request.method == 'POST':
        uname = request.form.get('username', '').strip()
        pwd = request.form.get('password', '')
        users = load_users()
        user_info = users.get(uname)
        if user_info and hmac.compare_digest(pwd, user_info.get('password', '')):
            session['username'] = uname
            return redirect(url_for('index'))
        error = '账号或密码错误'
    return render_template_string(LOGIN_TEMPLATE, error=error, mode='login')


@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'GET':
        return render_template_string(LOGIN_TEMPLATE, error=None, mode='register')

    uname = request.form.get('username', '').strip()
    pwd = request.form.get('password', '')

    if not is_valid_username(uname):
        return render_template_string(LOGIN_TEMPLATE, error='账号不能为空且不能包含 / 或 \\ 符号', mode='register')
    if not pwd:
        return render_template_string(LOGIN_TEMPLATE, error='密码不能为空', mode='register')

    users = load_users()
    if uname in users:
        return render_template_string(LOGIN_TEMPLATE, error='该账号已存在，请直接登录或更换账号', mode='register')

    users[uname] = {
        'password': pwd,
        'role': 'user',
        'token': secrets.token_hex(16),
        'created_at': int(time.time())
    }
    save_users(users)
    get_user_download_dir(uname)
    save_user_tasks_json(uname, {})

    session['username'] = uname
    return redirect(url_for('index'))


@app.route('/logout')
def logout():
    session.pop('username', None)
    return redirect(url_for('login'))


@app.route('/')
def index():
    users = load_users()
    user_info = users.get(g.current_user, {})
    return render_template_string(
        HTML_TEMPLATE,
        username=g.current_user,
        user_token=user_info.get('token', ''),
        is_admin=g.is_admin,
        sg_ip=get_current_sg_ip(),
        can_open_folder=CAN_OPEN_FOLDER,
        upload_limit_mb=get_upload_limit_mb()
    )


# ====== 隧道配置、SSH 一键安装与连通性测试 API ======

@app.route('/api/tunnel/config', methods=['POST'])
def api_tunnel_config():
    if not g.is_admin:
        return jsonify({'error': '无权限操作'}), 403
    data = request.get_json() or {}
    new_ip = str(data.get('ip', '') or '').strip()
    if new_ip and not re.match(r'^[a-zA-Z0-9._-]+$', new_ip):
        return jsonify({'error': 'IP 或域名格式不正确'}), 400

    settings_data = load_global_settings()
    settings_data['sg_public_ip'] = new_ip
    save_global_settings(settings_data)

    apply_runtime_settings(sg_ip=new_ip)
    restart_tunnel_worker(new_ip)
    return jsonify({'status': 'ok', 'ip': new_ip})


@app.route('/api/tunnel/install', methods=['POST'])
def api_tunnel_install():
    if not g.is_admin:
        return jsonify({'error': '无权限操作'}), 403
    data = request.get_json() or {}
    ip = str(data.get('ip', '') or '').strip()
    port = int(data.get('port', 22) or 22)
    username = str(data.get('username', 'root') or 'root').strip()
    password = str(data.get('password', '') or '')

    if not ip or not re.match(r'^[a-zA-Z0-9._-]+$', ip):
        return jsonify({'error': '无效的目标 IP 地址'}), 400
    if not password:
        return jsonify({'error': 'SSH 密码不能为空'}), 400

    try:
        import paramiko
    except ImportError:
        try:
            if not IS_WINDOWS:
                subprocess.run(
                    ['apt-get', 'update', '-qq'],
                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=30
                )
                subprocess.run(
                    ['apt-get', 'install', '-y', '-qq', 'python3-paramiko'],
                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=60
                )
            subprocess.run(
                [sys.executable, '-m', 'pip', 'install', 'paramiko', '-q'],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=60
            )
            import paramiko
        except Exception as e:
            return jsonify({'error': f'本机缺少 paramiko SSH 库且自动安装失败，请手动执行 apt install -y python3-paramiko ({e})'}), 500

    b64_script = base64.b64encode(SG_GATEWAY_SCRIPT.encode('utf-8')).decode('ascii')
    remote_cmd = (
        f"which python3 >/dev/null 2>&1 || (apt-get update -qq && apt-get install -y -qq python3); "
        f"echo '{b64_script}' | base64 -d > /root/sg_gateway.py && chmod +x /root/sg_gateway.py; "
        f"(ufw allow {LOCAL_WEB_PORT}/tcp >/dev/null 2>&1; ufw allow {LOCAL_BT_PORT}/tcp >/dev/null 2>&1; "
        f"ufw allow {LOCAL_BT_PORT}/udp >/dev/null 2>&1; ufw allow {SG_TUNNEL_PORT}/tcp >/dev/null 2>&1; "
        f"ufw allow {SG_SOCKS5_PORT}/tcp >/dev/null 2>&1) || true; "
        f"pkill -f 'sg_gateway.py' >/dev/null 2>&1 || true; "
        f"sleep 0.5; "
        f"nohup python3 -u /root/sg_gateway.py >/root/sg_gateway.log 2>&1 & "
        f"sleep 1.2; "
        f"pgrep -fa 'sg_gateway.py'"
    )

    ssh = paramiko.SSHClient()
    ssh.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    try:
        ssh.connect(
            hostname=ip,
            port=port,
            username=username,
            password=password,
            timeout=12,
            banner_timeout=12,
            auth_timeout=12
        )
        _, stdout, stderr = ssh.exec_command(remote_cmd, timeout=90)
        exit_status = stdout.channel.recv_exit_status()
        out_str = stdout.read().decode('utf-8', errors='replace').strip()
        err_str = stderr.read().decode('utf-8', errors='replace').strip()
        ssh.close()

        if exit_status != 0 or 'sg_gateway.py' not in out_str:
            detail = err_str or out_str or f'退出码: {exit_status}'
            return jsonify({'error': f'远程部署未成功确认进程运行：\n{detail}'}), 500

        return jsonify({
            'status': 'ok',
            'output': f'进程已启动: {out_str}\n监听端口: {SG_TUNNEL_PORT}(隧道), {SG_SOCKS5_PORT}(网关), {LOCAL_WEB_PORT}(Web), {LOCAL_BT_PORT}(BT)'
        })
    except Exception as e:
        try:
            ssh.close()
        except Exception:
            pass
        return jsonify({'error': f'SSH 连接或执行出错: {e}'}), 500


@app.route('/api/tunnel/test', methods=['POST'])
def api_tunnel_test():
    if not g.is_admin:
        return jsonify({'error': '无权限操作'}), 403
    data = request.get_json() or {}
    ip = str(data.get('ip', '') or '').strip()
    if not ip or not re.match(r'^[a-zA-Z0-9._-]+$', ip):
        return jsonify({'error': '无效的测试 IP 地址'}), 400

    checks = []

    t0 = time.time()
    try:
        s = socket.create_connection((ip, SG_TUNNEL_PORT), timeout=4)
        rtt = round((time.time() - t0) * 1000, 1)
        s.settimeout(2)
        try:
            s.sendall(b'PING')
            pong = recv_exact(s, 4)
            detail = '连接成功且网关响应正常' if pong == b'PONG' else '端口已连通 (服务在线)'
        except Exception:
            detail = '端口已连通'
        s.close()
        checks.append({'name': f'隧道控制端口 ({SG_TUNNEL_PORT})', 'ok': True, 'latency_ms': rtt, 'detail': detail})
    except Exception as e:
        checks.append({'name': f'隧道控制端口 ({SG_TUNNEL_PORT})', 'ok': False, 'latency_ms': None, 'detail': f'连接失败 ({e})'})

    t0 = time.time()
    try:
        s = socket.create_connection((ip, SG_SOCKS5_PORT), timeout=4)
        rtt = round((time.time() - t0) * 1000, 1)
        s.settimeout(3)
        s.sendall(b'\x05\x01\x02')
        m_resp = recv_exact(s, 2)
        if m_resp == b'\x05\x02':
            u_b = MASTER_USERNAME.encode('utf-8')
            p_b = MASTER_DEFAULT_PASSWORD.encode('utf-8')
            s.sendall(b'\x01' + bytes([len(u_b)]) + u_b + bytes([len(p_b)]) + p_b)
            a_resp = recv_exact(s, 2)
            if a_resp == b'\x01\x00':
                checks.append({'name': f'网关转发端口 ({SG_SOCKS5_PORT})', 'ok': True, 'latency_ms': rtt, 'detail': '连通且账号密码鉴权通过'})
            else:
                checks.append({'name': f'网关转发端口 ({SG_SOCKS5_PORT})', 'ok': False, 'latency_ms': rtt, 'detail': '端口已通但账号密码鉴权失败'})
        else:
            checks.append({'name': f'网关转发端口 ({SG_SOCKS5_PORT})', 'ok': False, 'latency_ms': rtt, 'detail': '协议握手异常'})
        s.close()
    except Exception as e:
        checks.append({'name': f'网关转发端口 ({SG_SOCKS5_PORT})', 'ok': False, 'latency_ms': None, 'detail': f'连接失败 ({e})'})

    t0 = time.time()
    try:
        s = socket.create_connection((ip, LOCAL_WEB_PORT), timeout=4)
        rtt = round((time.time() - t0) * 1000, 1)
        s.close()
        checks.append({'name': f'外网 Web 入口端口 ({LOCAL_WEB_PORT})', 'ok': True, 'latency_ms': rtt, 'detail': '端口已开放'})
    except Exception as e:
        checks.append({'name': f'外网 Web 入口端口 ({LOCAL_WEB_PORT})', 'ok': False, 'latency_ms': None, 'detail': f'端口未通 ({e})'})

    all_ok = all(c['ok'] for c in checks)
    return jsonify({'status': 'ok', 'all_ok': all_ok, 'checks': checks})


@app.route('/api/settings/upload_limit', methods=['POST'])
def update_upload_limit():
    if not g.is_admin:
        return jsonify({'error': '无权限操作'}), 403
    data = request.get_json() or {}
    try:
        val = float(data.get('upload_limit_mb', 0))
    except (TypeError, ValueError):
        return jsonify({'error': '请输入有效数字'}), 400
    if math.isnan(val) or math.isinf(val) or val < 0:
        return jsonify({'error': '限速值不能小于 0'}), 400

    normalized = 0 if val == 0 else (int(val) if val.is_integer() else round(val, 2))
    settings_data = load_global_settings()
    settings_data['upload_limit_mb'] = normalized
    save_global_settings(settings_data)
    apply_runtime_settings(mb_val=normalized)
    return jsonify({'status': 'ok', 'upload_limit_mb': normalized})


@app.route('/api/admin/users', methods=['GET', 'POST'])
def admin_users():
    if not g.is_admin:
        return jsonify({'error': '无权限操作'}), 403

    users = load_users()
    if request.method == 'GET':
        result = []
        for uname, info in users.items():
            tasks_cnt = len(load_user_tasks_json(uname))
            result.append({
                'username': uname,
                'role': info.get('role', 'user'),
                'task_count': tasks_cnt,
                'created_at': info.get('created_at', 0)
            })
        return jsonify(result)

    data = request.get_json()
    new_user = data.get('username', '').strip()
    new_pwd = data.get('password', '')

    if not is_valid_username(new_user):
        return jsonify({'error': '账号不能为空且不能包含 / 或 \\ 符号'}), 400
    if not new_pwd:
        return jsonify({'error': '密码不能为空'}), 400
    if new_user in users:
        return jsonify({'error': '该账号已存在'}), 400

    users[new_user] = {
        'password': new_pwd,
        'role': 'user',
        'token': secrets.token_hex(16),
        'created_at': int(time.time())
    }
    save_users(users)
    get_user_download_dir(new_user)
    save_user_tasks_json(new_user, {})
    return jsonify({'status': 'ok'})


@app.route('/api/admin/users/password', methods=['POST'])
def admin_reset_password():
    if not g.is_admin:
        return jsonify({'error': '无权限操作'}), 403
    data = request.get_json()
    target_user = data.get('username', '').strip()
    new_pwd = data.get('password', '')
    if not new_pwd:
        return jsonify({'error': '密码不能为空'}), 400

    users = load_users()
    if target_user not in users:
        return jsonify({'error': '账号不存在'}), 404
    users[target_user]['password'] = new_pwd
    save_users(users)
    return jsonify({'status': 'ok'})


@app.route('/api/admin/users/delete', methods=['POST'])
def admin_delete_user():
    if not g.is_admin:
        return jsonify({'error': '无权限操作'}), 403
    data = request.get_json()
    target_user = data.get('username', '').strip()
    if target_user == MASTER_USERNAME:
        return jsonify({'error': '主账号不可删除'}), 400

    users = load_users()
    if target_user not in users:
        return jsonify({'error': '账号不存在'}), 404

    for (uname, info_hash), item in list(user_torrents.items()):
        if uname == target_user:
            cleanup_meta_handle(item)
            user_torrents.pop((uname, info_hash), None)
            hash_owner.pop(info_hash, None)
            if item['handle'].is_valid():
                ses.remove_torrent(item['handle'], getattr(lt.session, 'delete_files', 1))

    tasks_file = get_user_tasks_file(target_user)
    if os.path.isfile(tasks_file):
        try:
            os.remove(tasks_file)
        except OSError:
            pass

    user_dir = get_user_download_dir(target_user)
    if os.path.isdir(user_dir):
        shutil.rmtree(user_dir, ignore_errors=True)

    del users[target_user]
    save_users(users)
    return jsonify({'status': 'ok'})


@app.route('/api/open_folder', methods=['POST'])
def open_local_folder():
    if not CAN_OPEN_FOLDER:
        return jsonify({'error': '当前无桌面环境，请使用复制链接或下载按钮提取'}), 400
    data = request.get_json()
    rel_path = data.get('path', '')
    full_path = safe_join_user(g.current_user, rel_path)
    if not full_path or not os.path.isfile(full_path):
        return jsonify({'error': '文件不存在'}), 404
    try:
        if IS_WINDOWS:
            subprocess.Popen(['explorer', '/select,', os.path.normpath(full_path)])
        else:
            subprocess.Popen(['xdg-open', os.path.dirname(full_path)])
        return jsonify({'status': 'ok'})
    except Exception as e:
        return jsonify({'error': str(e)}), 500


@app.route('/api/upload_torrent', methods=['POST'])
def upload_torrent():
    username = g.current_user
    f = request.files.get('torrent')
    if not f:
        return jsonify({'error': '请选择 .torrent 种子文件'}), 400
    try:
        raw_bytes = f.read()
        info_dict = lt.bdecode(raw_bytes)
        if not info_dict:
            return jsonify({'error': '无效的 .torrent 文件'}), 400
        ti = lt.torrent_info(info_dict)
        info_hash = str(ti.info_hash())

        owner = hash_owner.get(info_hash)
        if owner and owner != username:
            return jsonify({'error': '该资源正在其他队列中下载'}), 409

        params = lt.add_torrent_params()
        params.ti = ti
        params.save_path = get_user_download_dir(username)
        attach_trackers(params)

        handle = ses.add_torrent(params)
        num_files = ti.files().num_files()
        handle.prioritize_files([0] * num_files)
        handle.auto_managed(False)
        handle.pause()

        user_torrents[(username, info_hash)] = {
            'handle': handle,
            'meta_handle': None,
            'confirmed': False,
            'meta_paused': True,
            'magnet': f"magnet:?xt=urn:btih:{info_hash}",
            'name': ti.name(),
            'selected_indices': None,
            'prios_applied': False,
            'max_download_rate': 0,
            'last_saved_max_rate': 0
        }
        hash_owner[info_hash] = username
        return jsonify({'status': 'ok', 'hash': info_hash})
    except Exception as e:
        return jsonify({'error': str(e)}), 500


@app.route('/api/parse', methods=['POST'])
def parse_magnet():
    username = g.current_user
    data = request.get_json()
    raw_input = data.get('magnet', '').strip()
    magnet = normalize_magnet(raw_input)
    if not magnet:
        return jsonify({'error': '未识别到有效的磁力链接或 40 位哈希值'}), 400
    try:
        base_params = lt.parse_magnet_uri(magnet)
        info_hash = str(base_params.info_hash)

        owner = hash_owner.get(info_hash)
        if owner and owner != username:
            return jsonify({'error': '该资源正在其他队列中下载，为避免冲突请稍后再试'}), 409

        cached_ti = fetch_torrent_cache_parallel(info_hash)
        meta_handle = None

        if cached_ti is not None:
            params = lt.add_torrent_params()
            params.ti = cached_ti
            params.save_path = get_user_download_dir(username)
            attach_trackers(params)
            handle = ses.add_torrent(params)
            handle.prioritize_files([0] * cached_ti.files().num_files())
            handle.auto_managed(False)
            handle.pause()
            meta_paused = True
        else:
            params = lt.parse_magnet_uri(magnet)
            params.save_path = get_user_download_dir(username)
            attach_trackers(params)
            handle = ses.add_torrent(params)
            try:
                handle.force_reannounce()
            except Exception:
                pass

            meta_params = lt.parse_magnet_uri(magnet)
            meta_params.save_path = META_TMP_DIR
            attach_trackers(meta_params)
            meta_handle = meta_ses.add_torrent(meta_params)
            try:
                meta_handle.force_reannounce()
                meta_handle.force_dht_announce()
            except Exception:
                pass
            meta_paused = False

        info_hash = str(handle.info_hash())
        key = (username, info_hash)
        if key in user_torrents:
            cleanup_meta_handle(user_torrents[key])

        user_torrents[key] = {
            'handle': handle,
            'meta_handle': meta_handle,
            'confirmed': False,
            'meta_paused': meta_paused,
            'magnet': magnet,
            'name': '',
            'selected_indices': None,
            'prios_applied': False,
            'max_download_rate': 0,
            'last_saved_max_rate': 0
        }
        hash_owner[info_hash] = username
        return jsonify({'status': 'ok', 'hash': info_hash})
    except Exception as e:
        return jsonify({'error': str(e)}), 500


@app.route('/api/status', methods=['GET'])
def get_status():
    username = g.current_user
    result = []
    for (uname, info_hash), item in list(user_torrents.items()):
        if uname != username or not item.get('confirmed'):
            continue
        handle = item['handle']
        if not handle.is_valid():
            continue
        s = handle.status()
        cur_rate = int(s.download_rate or 0)
        if cur_rate > item.get('max_download_rate', 0):
            item['max_download_rate'] = cur_rate

        is_done = s.has_metadata and (s.is_seeding or s.progress >= 1.0)
        if is_done:
            eta_seconds = 0
        elif s.has_metadata and cur_rate > 0:
            total_wanted = getattr(s, 'total_wanted', 0)
            total_wanted_done = getattr(s, 'total_wanted_done', 0)
            if total_wanted > 0:
                remaining_bytes = max(0, total_wanted - total_wanted_done)
                eta_seconds = int(remaining_bytes / cur_rate)
            else:
                total_all = getattr(s, 'total', 0)
                done_all = getattr(s, 'total_done', 0)
                if total_all > 0:
                    remaining_bytes = max(0, total_all - done_all)
                    eta_seconds = int(remaining_bytes / cur_rate)
                else:
                    eta_seconds = -1
        else:
            eta_seconds = -1

        display_name = s.name if s.name else (item.get('name') or f"获取元数据中 ({info_hash[:8]}...)")
        result.append({
            'hash': info_hash,
            'magnet': item.get('magnet') or f"magnet:?xt=urn:btih:{info_hash}",
            'name': display_name,
            'progress': round(s.progress * 100, 2),
            'download_rate': cur_rate,
            'max_download_rate': item.get('max_download_rate', 0),
            'eta_seconds': eta_seconds,
            'is_done': is_done,
            'upload_rate': s.upload_rate,
            'peers': s.num_peers,
            'has_metadata': s.has_metadata,
            'state': "已完成 (已自动停止上传)" if is_done else STATE_MAP.get(int(s.state), str(s.state))
        })
    return jsonify(result)


@app.route('/api/torrent_files/<info_hash>', methods=['GET', 'POST'])
def torrent_files(info_hash):
    username = g.current_user
    item = user_torrents.get((username, info_hash))
    if not item or not item['handle'].is_valid():
        return jsonify({'error': '任务不存在或无权访问'}), 404
    handle = item['handle']
    s = handle.status()

    if request.method == 'GET':
        mh = item.get('meta_handle')
        if not s.has_metadata and mh and mh.is_valid() and mh.status().has_metadata:
            ti = get_torrent_info_compat(mh)
            cleanup_meta_handle(item)

            try:
                ses.remove_torrent(handle, getattr(lt.session, 'delete_files', 1))
            except Exception:
                pass

            params = lt.add_torrent_params()
            params.ti = ti
            params.save_path = get_user_download_dir(username)
            attach_trackers(params)
            new_handle = ses.add_torrent(params)
            new_handle.prioritize_files([0] * ti.files().num_files())
            new_handle.auto_managed(False)
            new_handle.pause()

            item['handle'] = new_handle
            item['meta_paused'] = True
            handle = new_handle
            s = handle.status()

        if not s.has_metadata:
            sg_peers = s.num_peers
            meta_peers = mh.status().num_peers if (mh and mh.is_valid()) else 0
            return jsonify({
                'pending': True,
                'peers': max(sg_peers, meta_peers),
                'sg_peers': sg_peers,
                'meta_peers': meta_peers
            })

        if not item.get('confirmed') and not item.get('meta_paused'):
            ti = get_torrent_info_compat(handle)
            handle.prioritize_files([0] * ti.files().num_files())
            handle.auto_managed(False)
            handle.pause()
            item['meta_paused'] = True
        cleanup_meta_handle(item)

        ti = get_torrent_info_compat(handle)
        fs = ti.files()
        num_files = fs.num_files()
        prios = get_file_priorities_compat(handle, num_files)
        files_data = []
        for i in range(num_files):
            files_data.append({
                'index': i,
                'path': fs.file_path(i).replace('\\', '/'),
                'size': fs.file_size(i),
                'priority': int(prios[i])
            })
        return jsonify({'pending': False, 'name': s.name, 'files': files_data})

    if not s.has_metadata:
        return jsonify({'error': '元数据尚未解析完成'}), 400
    cleanup_meta_handle(item)
    ti = get_torrent_info_compat(handle)
    num_files = ti.files().num_files()
    data = request.get_json()
    selected_indices = sorted(list(set(data.get('selected_indices', []))))
    selected_set = set(selected_indices)
    new_prios = [4 if i in selected_set else 0 for i in range(num_files)]

    handle.prioritize_files(new_prios)
    handle.auto_managed(True)
    handle.resume()
    try:
        handle.force_reannounce()
    except Exception:
        pass

    item['confirmed'] = True
    item['name'] = s.name
    item['selected_indices'] = selected_indices
    item['prios_applied'] = True

    upsert_user_task(
        username,
        info_hash,
        magnet=item.get('magnet'),
        name=s.name,
        selected_indices=selected_indices,
        completed=False,
        max_download_rate=item.get('max_download_rate', 0)
    )
    return jsonify({'status': 'ok'})


@app.route('/api/task_detail/<info_hash>', methods=['GET'])
def task_detail(info_hash):
    username = g.current_user
    item = user_torrents.get((username, info_hash))
    if not item or not item['handle'].is_valid():
        return jsonify({'error': '任务不存在或无权访问'}), 404
    handle = item['handle']
    s = handle.status()
    if not s.has_metadata:
        return jsonify({'name': item.get('name') or info_hash, 'files': []})

    ti = get_torrent_info_compat(handle)
    fs = ti.files()
    num_files = fs.num_files()
    prios = get_file_priorities_compat(handle, num_files)
    progs = get_file_progress_compat(handle, num_files)

    files_data = []
    for i in range(num_files):
        rel_path = fs.file_path(i).replace('\\', '/')
        full_path = safe_join_user(username, rel_path)
        size = fs.file_size(i)
        downloaded = progs[i]
        exists = bool(full_path and os.path.isfile(full_path))
        completed = (size == 0 and exists) or (size > 0 and downloaded >= size and exists)
        pct = 100.0 if completed else (round(downloaded / size * 100, 1) if size > 0 else 0.0)
        parts = rel_path.split('/', 1)
        display_name = parts[1] if len(parts) > 1 else rel_path

        files_data.append({
            'index': i,
            'path': rel_path,
            'display_name': display_name,
            'size': size,
            'downloaded': downloaded,
            'progress': pct,
            'completed': completed,
            'exists': exists,
            'priority': int(prios[i])
        })

    return jsonify({'name': s.name, 'files': files_data})


@app.route('/api/delete_task_files', methods=['POST'])
def delete_task_files():
    username = g.current_user
    data = request.get_json()
    info_hash = data.get('hash')
    paths_to_del = set(data.get('paths', []))
    task_removed = False

    item = user_torrents.get((username, info_hash))
    if item and item['handle'].is_valid():
        handle = item['handle']
        if handle.status().has_metadata:
            ti = get_torrent_info_compat(handle)
            fs = ti.files()
            num_files = fs.num_files()
            prios = get_file_priorities_compat(handle, num_files)
            remaining_indices = []
            for i in range(num_files):
                rel_path = fs.file_path(i).replace('\\', '/')
                if rel_path in paths_to_del:
                    prios[i] = 0
                elif prios[i] > 0:
                    remaining_indices.append(i)

            handle.prioritize_files(prios)
            item['selected_indices'] = remaining_indices

            if len(remaining_indices) == 0:
                cleanup_meta_handle(item)
                user_torrents.pop((username, info_hash), None)
                hash_owner.pop(info_hash, None)
                ses.remove_torrent(handle, getattr(lt.session, 'delete_files', 1))
                delete_user_task_record(username, info_hash)
                task_removed = True
            else:
                upsert_user_task(username, info_hash, selected_indices=remaining_indices)

    for p in paths_to_del:
        full_path = safe_join_user(username, p)
        if full_path and os.path.isfile(full_path):
            try:
                os.remove(full_path)
            except OSError:
                pass
    cleanup_user_empty_dirs(username)
    return jsonify({'status': 'ok', 'task_removed': task_removed})


@app.route('/api/remove', methods=['POST'])
def remove_torrent():
    username = g.current_user
    data = request.get_json()
    info_hash = data.get('hash')
    delete_files = data.get('delete_files', False)
    item = user_torrents.pop((username, info_hash), None)
    if item:
        cleanup_meta_handle(item)
        hash_owner.pop(info_hash, None)
        if item['handle'].is_valid():
            if delete_files:
                ses.remove_torrent(item['handle'], getattr(lt.session, 'delete_files', 1))
            else:
                ses.remove_torrent(item['handle'])
    delete_user_task_record(username, info_hash)
    cleanup_user_empty_dirs(username)
    return jsonify({'status': 'ok'})


@app.route('/api/download', methods=['GET'])
def download_single():
    """1MB 大块流式下载 + 完整 HTTP Range (206) 支持，适配 IDM / 迅雷多线程高速分片拉取"""
    username = g.current_user
    rel_path = request.args.get('path', '')
    full_path = safe_join_user(username, rel_path)
    if not full_path or not os.path.isfile(full_path):
        abort(404)

    file_size = os.path.getsize(full_path)
    filename = os.path.basename(full_path)
    encoded_name = urllib.parse.quote(filename)

    range_header = request.headers.get('Range', None)
    start = 0
    end = file_size - 1
    status_code = 200

    if range_header and file_size > 0:
        m = re.search(r'bytes=(\d+)-(\d*)', range_header)
        if m:
            start = int(m.group(1))
            if m.group(2):
                end = min(int(m.group(2)), file_size - 1)
            if start > end or start >= file_size:
                abort(416)
            status_code = 206

    length = max(0, end - start + 1)

    def stream_chunks():
        chunk_size = 1024 * 1024
        with open(full_path, 'rb') as f:
            f.seek(start)
            remaining = length
            while remaining > 0:
                data = f.read(min(chunk_size, remaining))
                if not data:
                    break
                remaining -= len(data)
                yield data

    headers = {
        'Content-Type': 'application/octet-stream',
        'Content-Disposition': f"attachment; filename*=UTF-8''{encoded_name}",
        'Accept-Ranges': 'bytes',
        'Content-Length': str(length),
        'Cache-Control': 'no-cache'
    }
    if status_code == 206:
        headers['Content-Range'] = f'bytes {start}-{end}/{file_size}'

    return Response(stream_chunks(), status=status_code, headers=headers, direct_passthrough=True)


@app.route('/api/download_zip', methods=['POST'])
def download_zip():
    username = g.current_user
    raw = request.form.get('paths', '[]')
    try:
        paths = json.loads(raw)
    except Exception:
        abort(400)

    target_files = []
    for p in paths:
        full_path = safe_join_user(username, p)
        if full_path and os.path.isfile(full_path):
            target_files.append((full_path, p))

    if not target_files:
        abort(404)

    tmp = tempfile.NamedTemporaryFile(delete=False, suffix='.zip')
    tmp_path = tmp.name
    tmp.close()

    with zipfile.ZipFile(tmp_path, 'w', zipfile.ZIP_STORED) as zf:
        for full_path, arcname in target_files:
            zf.write(full_path, arcname=arcname)

    @after_this_request
    def remove_temp_file(response):
        try:
            os.remove(tmp_path)
        except OSError:
            pass
        return response

    return send_file(tmp_path, as_attachment=True, download_name=f'{username}_downloads.zip')


if __name__ == '__main__':
    print(f"运行环境: {'Windows' if IS_WINDOWS else 'Linux'} | 本地控制台: http://127.0.0.1:{LOCAL_WEB_PORT}")
    cur_ip = get_current_sg_ip()
    if cur_ip:
        print(f"外网控制台: http://{cur_ip}:{LOCAL_WEB_PORT}")
    print(f"主账号: {MASTER_USERNAME} | 数据目录: {USER_DATA_DIR}")
    app.run(host='0.0.0.0', port=LOCAL_WEB_PORT, debug=False, threaded=True)
