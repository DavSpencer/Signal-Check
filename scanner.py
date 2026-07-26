#!/usr/bin/env python3

import argparse
import json
import platform
import queue
import random
import re
import shutil
import socket
import ssl
import struct
import subprocess
import threading
import time
import uuid
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from concurrent.futures import ThreadPoolExecutor

TELEGRAM_CHANNEL = '@MicroLab_SecZero'

def dns_encode_name(name):
    out = b""
    for part in name.rstrip('.').split('.'):
        if not part:
            continue
        b = part.encode('idna') if any(ord(c) > 127 for c in part) else part.encode('ascii')
        out += bytes([len(b)]) + b
    return out + b"\x00"


def dns_build_query(domain, qtype=1):
    qid = random.randint(0, 65535)
    header = struct.pack('>HHHHHH', qid, 0x0100, 1, 0, 0, 0)
    question = dns_encode_name(domain) + struct.pack('>HH', qtype, 1)
    return header + question


def dns_read_name(buf, offset):
    labels = []
    jumped = False
    original_next = offset
    safety = 0
    while True:
        safety += 1
        if safety > 128:
            raise ValueError("DNS name parse: pointer loop")
        length = buf[offset]
        if length == 0:
            offset += 1
            break
        if (length & 0xc0) == 0xc0:
            pointer = ((length & 0x3f) << 8) | buf[offset + 1]
            if not jumped:
                original_next = offset + 2
            offset = pointer
            jumped = True
            continue
        offset += 1
        labels.append(buf[offset:offset + length].decode('ascii', errors='replace'))
        offset += length
    return '.'.join(labels), (original_next if jumped else offset)


def dns_parse_response(buf):
    _qid, flags, qdcount, ancount, _ns, _ar = struct.unpack('>HHHHHH', buf[:12])
    rcode = flags & 0x0f
    truncated = bool(flags & 0x0200)
    offset = 12
    for _ in range(qdcount):
        _, offset = dns_read_name(buf, offset)
        offset += 4
    ips = []
    for _ in range(ancount):
        _, offset = dns_read_name(buf, offset)
        rtype, _rclass, _ttl, rdlength = struct.unpack('>HHIH', buf[offset:offset + 10])
        offset += 10
        if rtype == 1 and rdlength == 4:
            ips.append(socket.inet_ntoa(buf[offset:offset + 4]))
        offset += rdlength
    return rcode, ips, truncated


def _recv_exact(sock, n):
    buf = b''
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            break
        buf += chunk
    return buf if len(buf) == n else None


def _dns_over_tcp(host, port, query, timeout):
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(timeout)
        s.connect((host, port))
        framed = struct.pack('>H', len(query)) + query
        s.sendall(framed)
        length_buf = _recv_exact(s, 2)
        if not length_buf:
            return None, None
        mlen = struct.unpack('>H', length_buf)[0]
        data = _recv_exact(s, mlen)
        s.close()
        if not data:
            return None, None
        rcode, ips, _trunc = dns_parse_response(data)
        return ips, rcode
    except Exception:
        return None, None
    finally:
        try:
            s.close()
        except Exception:
            pass


def resolve_dns(server_host, server_port, domain, timeout=3.0):
    """Query a DNS server directly (no DoH, no third party). Real UDP query,
    with a TCP retry if the answer is truncated or UDP is filtered."""
    t0 = time.time()
    query = dns_build_query(domain)
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(timeout)
        s.sendto(query, (server_host, server_port))
        data, _addr = s.recvfrom(4096)
        s.close()
        rcode, ips, truncated = dns_parse_response(data)
        elapsed = (time.time() - t0) * 1000
        if truncated:
            tips, trcode = _dns_over_tcp(server_host, server_port, query, timeout)
            if tips:
                return {'success': True, 'ips': tips, 'time_ms': elapsed, 'rcode': trcode, 'method': 'tcp (truncated udp reply)'}
        if not ips:
            return {'success': False, 'ips': [], 'time_ms': elapsed, 'rcode': rcode,
                     'error': f'no A record (rcode {rcode})', 'method': 'udp'}
        return {'success': True, 'ips': ips, 'time_ms': elapsed, 'rcode': rcode, 'method': 'udp'}
    except socket.timeout:
        tips, trcode = _dns_over_tcp(server_host, server_port, query, timeout)
        elapsed = (time.time() - t0) * 1000
        if tips:
            return {'success': True, 'ips': tips, 'time_ms': elapsed, 'rcode': trcode, 'method': 'tcp (udp timed out)'}
        return {'success': False, 'ips': [], 'time_ms': elapsed, 'error': 'timeout (udp & tcp)', 'method': 'udp+tcp'}
    except Exception as e:
        return {'success': False, 'ips': [], 'time_ms': (time.time() - t0) * 1000, 'error': str(e), 'method': 'udp'}


def _ping_cmd(ip, count, timeout_s):
    system = platform.system()
    if system == 'Windows':
        return ['ping', '-n', str(count), '-w', str(int(timeout_s * 1000)), ip]
    elif system == 'Darwin':
        return ['ping', '-c', str(count), '-t', str(int(timeout_s * count) + 3), ip]
    else:
        return ['ping', '-c', str(count), '-W', str(max(1, int(timeout_s))),
                 '-w', str(int(timeout_s * count) + 3), ip]


def _parse_ping(output):
    system = platform.system()
    result = {'loss': 1.0, 'avg_ms': None, 'min_ms': None, 'max_ms': None}
    if system == 'Windows':
        loss_m = re.search(r'\((\d+)% loss\)', output)
        if loss_m:
            result['loss'] = int(loss_m.group(1)) / 100.0
        avg_m = re.search(r'Average = (\d+)ms', output)
        min_m = re.search(r'Minimum = (\d+)ms', output)
        max_m = re.search(r'Maximum = (\d+)ms', output)
        if avg_m: result['avg_ms'] = float(avg_m.group(1))
        if min_m: result['min_ms'] = float(min_m.group(1))
        if max_m: result['max_ms'] = float(max_m.group(1))
    else:
        loss_m = re.search(r'([\d.]+)% packet loss', output)
        if loss_m:
            result['loss'] = float(loss_m.group(1)) / 100.0
        rtt_m = re.search(r'= ([\d.]+)/([\d.]+)/([\d.]+)', output)
        if rtt_m:
            result['min_ms'] = float(rtt_m.group(1))
            result['avg_ms'] = float(rtt_m.group(2))
            result['max_ms'] = float(rtt_m.group(3))
    return result


_PING_AVAILABLE = shutil.which('ping') is not None


def measure_ping(ip, count=4, timeout_s=1.5):
    if not _PING_AVAILABLE:
        return {'available': False, 'loss': None, 'avg_ms': None, 'min_ms': None, 'max_ms': None}
    cmd = _ping_cmd(ip, count, timeout_s)
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=count * timeout_s + 8)
        parsed = _parse_ping(proc.stdout)
        parsed['available'] = True
        return parsed
    except subprocess.TimeoutExpired:
        return {'available': True, 'loss': 1.0, 'avg_ms': None, 'min_ms': None, 'max_ms': None, 'error': 'ping timed out'}
    except Exception as e:
        return {'available': True, 'loss': 1.0, 'avg_ms': None, 'min_ms': None, 'max_ms': None, 'error': str(e)}


def check_tls(ip, domain, port=443, timeout=5.0):
    t0 = time.time()
    try:
        raw = socket.create_connection((ip, port), timeout=timeout)
    except Exception as e:
        return {'tcp_connect': False, 'error': f'{type(e).__name__}: {e}'}
    tcp_ms = (time.time() - t0) * 1000

    ctx = ssl.create_default_context()
    t1 = time.time()
    try:
        ssock = ctx.wrap_socket(raw, server_hostname=domain)
        tls_ms = (time.time() - t1) * 1000
    except Exception as e:
        try:
            raw.close()
        except Exception:
            pass
        return {'tcp_connect': True, 'tcp_ms': round(tcp_ms, 1), 'tls_handshake': False,
                'cert_valid': False, 'error': str(e)}

    try:
        req = (f"GET / HTTP/1.1\r\nHost: {domain}\r\nUser-Agent: SignalCheck/1.0\r\n"
               f"Accept: */*\r\nConnection: close\r\n\r\n")
        ssock.settimeout(timeout)
        t2 = time.time()
        ssock.sendall(req.encode())
        chunk = ssock.recv(4096)
        ttfb_ms = (time.time() - t2) * 1000
        status_m = re.search(rb'HTTP/\d\.\d (\d+)', chunk)
        status = int(status_m.group(1)) if status_m else None
        ssock.close()
        return {
            'tcp_connect': True, 'tcp_ms': round(tcp_ms, 1),
            'tls_handshake': True, 'tls_ms': round(tls_ms, 1), 'cert_valid': True,
            'ttfb_ms': round(ttfb_ms, 1), 'status': status,
        }
    except Exception as e:
        try:
            ssock.close()
        except Exception:
            pass
        return {'tcp_connect': True, 'tcp_ms': round(tcp_ms, 1), 'tls_handshake': True,
                'cert_valid': True, 'error': f'http error: {e}'}


def score_result(r):
    if not r['resolved']:
        return 0, 'unresolved'
    ping = r['ping']
    tls = r['tls']

    resolve_pts = 20
    loss = ping.get('loss')
    loss = 1.0 if loss is None else loss
    ping_pts = (1 - loss) * 25

    avg_ms = ping.get('avg_ms')
    latency_pts = 0 if avg_ms is None else max(0, 15 - avg_ms / 40)

    content_pts = 0
    if tls.get('tcp_connect'):
        if tls.get('cert_valid') and tls.get('status') is not None and 200 <= tls['status'] < 400:
            content_pts = 40
        elif tls.get('cert_valid'):
            content_pts = 25
        else:
            content_pts = 10

    score = round(max(0, min(100, resolve_pts + ping_pts + latency_pts + content_pts)))

    if loss >= 1.0 and not tls.get('tcp_connect'):
        verdict = 'blocked'
    elif score >= 75:
        verdict = 'excellent'
    elif score >= 50:
        verdict = 'good'
    elif score >= 25:
        verdict = 'poor'
    else:
        verdict = 'blocked'
    return score, verdict


def parse_server_entry(raw):
    raw = raw.strip()
    port = 53
    host = raw
    m = re.match(r'^\[([0-9a-fA-F:]+)\](?::(\d+))?$', raw)
    if m:
        host = m.group(1)
        if m.group(2):
            port = int(m.group(2))
    else:
        parts = raw.rsplit(':', 1)
        if len(parts) == 2 and parts[1].isdigit() and parts[0].count(':') == 0:
            host, port = parts[0], int(parts[1])

    try:
        socket.inet_aton(host)
        is_ip = True
    except OSError:
        is_ip = False

    resolved_host = host
    if not is_ip:
        try:
            resolved_host = socket.gethostbyname(host)
        except Exception:
            resolved_host = None

    return {'label': raw, 'host': resolved_host, 'port': port}


def run_single_test(server, domain, rounds, timeout):
    if not server['host']:
        return {
            'server': server['label'], 'domain': domain, 'resolved': False,
            'ip': None, 'resolve_ms': None, 'error': 'could not look up DNS server hostname',
            'ping': {}, 'tls': {}, 'score': 0, 'verdict': 'unresolved',
        }

    dns_res = resolve_dns(server['host'], server['port'], domain, timeout=timeout)
    if not dns_res['success']:
        result = {
            'server': server['label'], 'domain': domain, 'resolved': False,
            'ip': None, 'resolve_ms': dns_res.get('time_ms'), 'error': dns_res.get('error'),
            'ping': {}, 'tls': {}, 'dns_method': dns_res.get('method'),
        }
        result['score'], result['verdict'] = score_result(result)
        return result

    ip = dns_res['ips'][0]
    ping = measure_ping(ip, count=rounds, timeout_s=min(2.0, timeout / 2))
    tls = check_tls(ip, domain, timeout=timeout)

    result = {
        'server': server['label'], 'domain': domain, 'resolved': True,
        'ip': ip, 'all_ips': dns_res['ips'], 'resolve_ms': round(dns_res['time_ms'], 1),
        'dns_method': dns_res.get('method'),
        'ping': ping, 'tls': tls,
    }
    result['score'], result['verdict'] = score_result(result)
    return result


JOBS = {}
JOBS_LOCK = threading.Lock()


def start_job(servers_raw, domains, rounds, timeout, concurrency, stages=1, stage_interval=5.0):
    job_id = uuid.uuid4().hex
    q = queue.Queue()
    servers = [parse_server_entry(s) for s in servers_raw if s.strip()]
    tasks = [(srv, dom) for srv in servers for dom in domains]
    total = len(tasks) * max(1, stages)
    with JOBS_LOCK:
        JOBS[job_id] = {'queue': q, 'total': total}

    def worker():
        q.put({'type': 'meta', 'total': total, 'stages': stages})
        done = 0
        for stage in range(1, max(1, stages) + 1):
            q.put({'type': 'stage_start', 'stage': stage, 'stages': stages})
            with ThreadPoolExecutor(max_workers=max(1, concurrency)) as pool:
                futures = [pool.submit(run_single_test, srv, dom, rounds, timeout) for srv, dom in tasks]
                for fut in futures:
                    try:
                        res = fut.result()
                    except Exception as e:
                        res = {'server': '?', 'domain': '?', 'resolved': False, 'error': str(e), 'score': 0, 'verdict': 'unresolved', 'ping': {}, 'tls': {}}
                    res['stage'] = stage
                    res['stages_total'] = stages
                    done += 1
                    q.put({'type': 'result', 'data': res, 'done': done, 'total': total})
            if stage < stages:
                time.sleep(max(0.0, stage_interval))
        q.put({'type': 'done'})

    threading.Thread(target=worker, daemon=True).start()
    return job_id


class Handler(BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'

    def log_message(self, fmt, *args):
        pass

    def _send_json(self, obj, status=200):
        body = json.dumps(obj).encode('utf-8')
        self.send_response(status)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == '/' or self.path == '/index.html':
            body = INDEX_HTML.encode('utf-8')
            self.send_response(200)
            self.send_header('Content-Type', 'text/html; charset=utf-8')
            self.send_header('Content-Length', str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return

        if self.path.startswith('/api/stream/'):
            job_id = self.path.rsplit('/', 1)[-1]
            with JOBS_LOCK:
                job = JOBS.get(job_id)
            if not job:
                self._send_json({'error': 'unknown job'}, 404)
                return
            self.send_response(200)
            self.send_header('Content-Type', 'text/event-stream')
            self.send_header('Cache-Control', 'no-cache')
            self.send_header('Connection', 'keep-alive')
            self.end_headers()
            q = job['queue']
            try:
                while True:
                    try:
                        item = q.get(timeout=30)
                    except queue.Empty:
                        self.wfile.write(b': keepalive\n\n')
                        self.wfile.flush()
                        continue
                    payload = f"data: {json.dumps(item)}\n\n".encode('utf-8')
                    self.wfile.write(payload)
                    self.wfile.flush()
                    if item.get('type') == 'done':
                        break
            except (BrokenPipeError, ConnectionResetError):
                pass
            return

        if self.path == '/favicon.ico':
            self.send_response(204)
            self.end_headers()
            return

        self._send_json({'error': 'not found'}, 404)

    def do_POST(self):
        if self.path == '/api/start':
            length = int(self.headers.get('Content-Length', 0))
            raw = self.rfile.read(length)
            try:
                payload = json.loads(raw)
                servers = payload['servers']
                domains = payload['domains']
                rounds = max(1, min(10, int(payload.get('rounds', 4))))
                timeout = max(0.5, min(15, float(payload.get('timeout', 3))))
                concurrency = max(1, min(32, int(payload.get('concurrency', 6))))
                stages = max(1, min(20, int(payload.get('stages', 1))))
                stage_interval = max(0.0, min(300, float(payload.get('stage_interval', 5))))
            except Exception as e:
                self._send_json({'error': f'bad request: {e}'}, 400)
                return
            job_id = start_job(servers, domains, rounds, timeout, concurrency, stages, stage_interval)
            self._send_json({'job_id': job_id})
            return
        self._send_json({'error': 'not found'}, 404)

INDEX_HTML = r"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>Signal Check — local DNS reachability tester</title>
<link rel="preconnect" href="https://fonts.googleapis.com">
<link href="https://fonts.googleapis.com/css2?family=IBM+Plex+Mono:wght@400;500;600;700&family=IBM+Plex+Sans:wght@400;500;600;700&display=swap" rel="stylesheet">
<style>
  :root{
    --bg:#0a0f14; --panel:#10171e; --panel-2:#141d25; --line:#22313b; --line-soft:#1a252d;
    --text:#dfe7ea; --text-dim:#8ca0aa; --text-faint:#56656d;
    --signal:#4be3a0; --signal-dim:#235a45; --amber:#f2b03d; --bad:#ef5b5b; --bad-dim:#5a2626;
    --ip:#6fd0ff; --ip-bg:rgba(111,208,255,0.09); --ip-border:rgba(111,208,255,0.28);
    --server:#c298ff; --server-bg:rgba(194,152,255,0.09); --server-border:rgba(194,152,255,0.28);
    --mono:'IBM Plex Mono', ui-monospace, monospace; --sans:'IBM Plex Sans', system-ui, sans-serif;
  }
  *{box-sizing:border-box;}
  html, body{height:100%;}
  body{margin:0; background:var(--bg); color:var(--text); font-family:var(--sans); line-height:1.45; position:relative;}
  #bgCanvas{position:fixed; inset:0; width:100%; height:100%; z-index:0; pointer-events:none; display:block;}
  .wrap{max-width:1180px; margin:0 auto; padding:40px 24px 80px; position:relative; z-index:1;}
  .hero{display:flex; flex-direction:column; gap:14px; border-bottom:1px solid var(--line-soft); padding-bottom:28px; margin-bottom:32px;}
  .hero-eyebrow{font-family:var(--mono); font-size:12px; letter-spacing:.14em; text-transform:uppercase; color:var(--signal); display:flex; align-items:center; gap:8px;}
  .dot{width:7px;height:7px;border-radius:50%;background:var(--signal); box-shadow:0 0 10px var(--signal); animation:pulse 2.2s infinite;}
  @keyframes pulse{0%,100%{opacity:1} 50%{opacity:.35}}
  .hero h1{font-family:var(--mono); font-size:clamp(28px,4vw,42px); font-weight:600; margin:0; letter-spacing:-0.01em;}
  .hero p{color:var(--text-dim); max-width:700px; margin:0; font-size:15px;}
  .hero-note{font-size:12.5px; color:var(--text-faint); border-left:2px solid var(--signal-dim); padding-left:10px; max-width:700px;}
  .grid{display:grid; grid-template-columns:1.1fr .9fr; gap:20px; margin-bottom:24px;}
  @media (max-width:860px){ .grid{grid-template-columns:1fr;} }
  .panel{background:linear-gradient(180deg, var(--panel), var(--panel-2)); border:1px solid var(--line); border-radius:10px; padding:20px 22px;
    box-shadow:0 12px 32px -18px rgba(0,0,0,0.6);}
  .panel h2{font-family:var(--mono); font-size:12px; text-transform:uppercase; letter-spacing:.1em; color:var(--text-dim); margin:0 0 4px;}
  .panel .sub{font-size:12.5px; color:var(--text-faint); margin:0 0 14px;}
  label.field{display:block; margin-bottom:14px;}
  label.field span.lbl{display:block; font-size:12.5px; color:var(--text-dim); margin-bottom:6px; font-family:var(--mono);}
  textarea, input[type=text], input[type=number]{width:100%; background:#0c1319; border:1px solid var(--line); border-radius:6px;
    color:var(--text); font-family:var(--mono); font-size:13px; padding:10px 12px; resize:vertical;}
  textarea:focus, input:focus{outline:none; border-color:var(--signal-dim); box-shadow:0 0 0 3px #4be3a01a;}
  textarea{min-height:120px;}
  .row2{display:grid; grid-template-columns:1fr 1fr; gap:12px;}
  .hint{font-size:11.5px; color:var(--text-faint); margin-top:5px;}
  .advanced summary{cursor:pointer; font-size:12.5px; color:var(--text-dim); font-family:var(--mono); margin:6px 0 12px;}
  .advanced[open] summary{margin-bottom:14px;}
  button.run{width:100%; background:var(--signal); color:#062018; border:none; border-radius:8px; font-family:var(--mono);
    font-weight:600; font-size:14.5px; letter-spacing:.02em; padding:13px 18px; cursor:pointer; margin-top:6px;}
  button.run:hover{background:#63eeb0;}
  button.run:disabled{background:var(--signal-dim); color:var(--text-faint); cursor:not-allowed;}
  button.run{position:relative;}
  .spinner{display:inline-block; width:13px; height:13px; border-radius:50%; border:2px solid rgba(6,32,24,0.35);
    border-top-color:#062018; margin-right:8px; vertical-align:-2px; animation:spin .7s linear infinite;}
  @keyframes spin{to{transform:rotate(360deg);}}
  .progress-wrap{margin-top:14px; display:none;}
  .progress-wrap.show{display:block;}
  .progress-bar{height:5px; background:#0c1319; border-radius:3px; overflow:hidden; border:1px solid var(--line);}
  .progress-fill{height:100%; width:0%; background:linear-gradient(90deg,var(--signal-dim),var(--signal)); transition:width .2s ease;}
  .progress-label{font-family:var(--mono); font-size:11.5px; color:var(--text-faint); margin-top:6px;}
  .results-header{display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:12px; margin-bottom:14px;}
  .results-header h2{font-family:var(--mono); font-size:15px; margin:0;}
  .results-actions{display:flex; gap:8px; flex-wrap:wrap; align-items:center;}
  select.filter{background:#0c1319; border:1px solid var(--line); color:var(--text); font-family:var(--mono); font-size:12px; padding:8px 10px; border-radius:6px;}
  button.dl{background:transparent; border:1px solid var(--line); color:var(--text); font-family:var(--mono); font-size:12px; padding:8px 14px; border-radius:6px; cursor:pointer;}
  button.dl:hover{border-color:var(--signal-dim); color:var(--signal);}
  .table-wrap{overflow-x:auto; border:1px solid var(--line); border-radius:10px; box-shadow:0 16px 40px -22px rgba(0,0,0,0.7);}
  .summary-bar{display:flex; gap:10px; flex-wrap:wrap; margin-bottom:14px; font-family:var(--mono); font-size:12px; color:var(--text-dim);}
  .summary-chip{display:inline-flex; align-items:center; gap:6px; padding:5px 12px; border-radius:20px; background:#0c1319; border:1px solid var(--line);}
  .summary-chip .dot2{width:7px; height:7px; border-radius:50%;}
  table{width:100%; border-collapse:collapse; font-size:13px; min-width:1080px;}
  thead th{text-align:left; font-family:var(--mono); font-size:11px; text-transform:uppercase; letter-spacing:.06em; color:var(--text-faint);
    padding:12px 14px; border-bottom:1px solid var(--line); background:#0c1319; position:sticky; top:0; cursor:pointer; white-space:nowrap;}
  thead th:hover{color:var(--signal);}
  tbody td{padding:11px 14px; border-bottom:1px solid var(--line-soft); font-family:var(--mono); font-size:12.5px; vertical-align:middle; white-space:nowrap;}
  tbody tr{border-left:3px solid transparent; transition:background .12s ease;}
  tbody tr:hover{background:#0e1620;}
  tbody tr.v-excellent{border-left-color:var(--signal);}
  tbody tr.v-good{border-left-color:#b7d95a;}
  tbody tr.v-poor{border-left-color:var(--amber);}
  tbody tr.v-bad{border-left-color:var(--bad);}
  .rank{color:var(--text-faint); font-size:11px;}
  .server-chip{
    display:inline-flex; align-items:center; gap:6px; color:var(--server); background:var(--server-bg);
    border:1px solid var(--server-border); border-radius:5px; padding:3px 8px; cursor:pointer; font-weight:600;
    transition:background .15s ease, border-color .15s ease;
  }
  .server-chip:hover{background:rgba(194,152,255,0.18); border-color:var(--server);}
  .server-chip .copy-icon{opacity:0; font-size:10.5px; font-weight:400; transition:opacity .15s ease; color:var(--server);}
  .server-chip:hover .copy-icon{opacity:.75;}
  .server-chip.copied{background:rgba(75,227,160,0.16); border-color:var(--signal-dim); color:var(--signal);}
  .server-chip.copied .copy-icon{opacity:1; color:var(--signal);}
  .muted{color:var(--text-faint);}
  .ip-chip{
    display:inline-flex; align-items:center; gap:6px; color:var(--ip); background:var(--ip-bg);
    border:1px solid var(--ip-border); border-radius:5px; padding:3px 8px; cursor:pointer;
    transition:background .15s ease, border-color .15s ease; position:relative;
  }
  .ip-chip:hover{background:rgba(111,208,255,0.18); border-color:var(--ip);}
  .ip-chip .copy-icon{opacity:0; font-size:10.5px; transition:opacity .15s ease; color:var(--ip);}
  .ip-chip:hover .copy-icon{opacity:.75;}
  .ip-chip.copied{background:rgba(75,227,160,0.16); border-color:var(--signal-dim); color:var(--signal);}
  .ip-chip.copied .copy-icon{opacity:1; color:var(--signal);}
  .badge{display:inline-block; padding:3px 9px; border-radius:20px; font-size:11px; font-family:var(--mono); letter-spacing:.03em; border:1px solid transparent;}
  .badge.excellent{background:#123324; color:var(--signal); border-color:var(--signal-dim);}
  .badge.good{background:#1c2712; color:#b7d95a; border-color:#3a4d1e;}
  .badge.poor{background:#2b210f; color:var(--amber); border-color:#4a3714;}
  .badge.bad{background:#2b1414; color:var(--bad); border-color:var(--bad-dim);}
  .score-bar-wrap{display:flex; align-items:center; gap:8px;}
  .score-bar{width:60px; height:5px; background:#0c1319; border-radius:3px; overflow:hidden; border:1px solid var(--line);}
  .score-bar-fill{height:100%;}
  .empty-state{padding:48px 20px; text-align:center; color:var(--text-faint); font-family:var(--mono); font-size:13px;}
  footer{margin-top:40px; padding-top:24px; border-top:1px solid var(--line-soft); color:var(--text-faint); font-size:12px;}
  footer a{color:var(--signal); text-decoration:none; font-weight:600;}
  footer a:hover{text-decoration:underline;}
  .tg-badge{display:inline-flex; align-items:center; gap:6px; background:#0c1319; border:1px solid var(--signal-dim);
    border-radius:20px; padding:6px 14px; font-family:var(--mono); font-size:12px; color:var(--text-dim); margin-bottom:16px;}
  footer details{margin-top:10px;}
  footer summary{cursor:pointer; color:var(--text-dim); font-family:var(--mono); font-size:12px;}
  footer .method{margin-top:10px; font-size:12px; line-height:1.7;}
  code{color:var(--text-dim);}
</style>
</head>
<body>
<canvas id="bgCanvas"></canvas>
<div class="wrap">
  <div class="hero">
    <div class="hero-eyebrow"><span class="dot"></span> Runs locally &middot; real DNS &middot; real ICMP ping &middot; real TLS check</div>
    <h1>Signal Check</h1>
    <p>Test a list of DNS resolvers against a target domain. For each one: does it resolve, is the resolved IP actually reachable from your connection, how much packet loss and latency, and does it serve genuine content for that domain. Ranked best to worst, one-click export.</p>
    <p class="hero-note">Every test below is executed by the Python process running on your machine — a real DNS query, a real ICMP ping, a real TLS handshake to the resolved IP with the correct hostname. Nothing is sent to a remote server.</p>
  </div>

  <div class="grid">
    <div class="panel">
      <h2>01 &middot; DNS Servers</h2>
      <p class="sub">One per line. Plain IP, <code>ip:port</code> for a non-standard port, or a hostname (resolved locally first).</p>
      <label class="field">
        <textarea id="dnsList" spellcheck="false" placeholder="1.1.1.1
8.8.8.8
9.9.9.9
178.22.122.100
185.51.200.2"></textarea>
      </label>
      <details class="advanced" id="advDetails">
        <summary>Advanced settings</summary>
        <div class="row2">
          <label class="field">
            <span class="lbl">Ping count (rounds)</span>
            <input type="number" id="rounds" value="4" min="1" max="10">
          </label>
          <label class="field">
            <span class="lbl">Timeout (seconds)</span>
            <input type="number" id="timeoutS" value="3" min="1" max="15" step="0.5">
          </label>
        </div>
        <label class="field">
          <span class="lbl">Concurrency (parallel server/domain pairs)</span>
          <input type="number" id="concurrency" value="6" min="1" max="32">
        </label>
      </details>
    </div>

    <div class="panel">
      <h2>02 &middot; Target</h2>
      <p class="sub">Domain(s) you want to reach. Add more than one to check the whole delivery chain (e.g. the site plus its CDN/video host).</p>
      <label class="field">
        <span class="lbl">Domains (comma or newline separated)</span>
        <textarea id="domainList" spellcheck="false" style="min-height:80px">youtube.com
www.youtube.com
googlevideo.com</textarea>
      </label>
      <details class="advanced" id="stressDetails">
        <summary>Stress test (test in multiple stages over time)</summary>
        <label class="field" style="display:flex; align-items:center; gap:8px; flex-direction:row;">
          <input type="checkbox" id="stressEnabled" style="width:auto;">
          <span class="lbl" style="margin:0;">Enable stress test</span>
        </label>
        <div class="row2">
          <label class="field">
            <span class="lbl">Stages</span>
            <input type="number" id="stages" value="3" min="2" max="10">
          </label>
          <label class="field">
            <span class="lbl">Interval between stages (sec)</span>
            <input type="number" id="stageInterval" value="5" min="1" max="120">
          </label>
        </div>
        <div class="hint">Runs the full test (resolve + ping + content check) repeatedly, waiting between stages, so you can see if a resolver holds up over time or degrades/gets throttled under repeat use — not just a one-off snapshot.</div>
      </details>
      <button class="run" id="runBtn">Run signal check</button>
      <div class="progress-wrap" id="progressWrap">
        <div class="progress-bar"><div class="progress-fill" id="progressFill"></div></div>
        <div class="progress-label" id="progressLabel">Idle</div>
      </div>
    </div>
  </div>

  <div id="resultsSection" style="display:none;">
    <div class="results-header">
      <h2>Results</h2>
      <div class="results-actions">
        <select class="filter" id="domainFilter"><option value="__all__">All domains</option></select>
        <select class="filter" id="statusFilter">
          <option value="__all__">All results</option>
          <option value="working">Working only</option>
          <option value="excellent">Excellent only</option>
          <option value="top10">Top 10 by score</option>
        </select>
        <button class="dl" id="snapshotBtn" title="Uses each server's best-performing domain result">Snapshot Result</button>
        <button class="dl" id="copyServers">Copy DNS servers</button>
        <button class="dl" id="copyResults">Copy results</button>
        <button class="dl" id="downloadCsv">Download CSV</button>
        <button class="dl" id="downloadJson">Download JSON</button>
        <button class="dl" id="clearResults">Clear</button>
      </div>
    </div>
    <div class="summary-bar" id="summaryBar"></div>
    <div class="table-wrap">
      <table id="resultsTable">
        <thead><tr>
          <th data-sort="rank">#</th>
          <th data-sort="server">DNS Server</th>
          <th data-sort="domain">Domain</th>
          <th data-sort="ip">Resolved IP</th>
          <th data-sort="resolve_ms">Resolve</th>
          <th data-sort="ping">Ping avg</th>
          <th data-sort="loss">Loss</th>
          <th data-sort="tls">Content check</th>
          <th data-sort="stability">Stability</th>
          <th data-sort="score">Score</th>
          <th data-sort="verdict">Verdict</th>
        </tr></thead>
        <tbody id="resultsBody"></tbody>
      </table>
    </div>
  </div>
  <div class="empty-state" id="emptyState">No results yet — add your DNS list and run a check.</div>

  <footer>
    <div class="tg-badge">📡 Built by <a href="https://t.me/MicroLab_SecZero" target="_blank" rel="noopener">@MicroLab_SecZero</a> on Telegram</div>
    <div>Signal Check runs entirely on this machine. It opens real sockets to the DNS servers and IPs you list — treat any server you don't already trust with the same caution you would with any network tool.</div>
    <details>
      <summary>How the scoring works</summary>
      <div class="method">
        <strong>Resolution (20 pts):</strong> a real DNS query sent directly to the server's IP (UDP, with an automatic TCP retry if the reply is truncated or UDP is filtered).<br>
        <strong>Ping (25 pts):</strong> real ICMP ping via your OS's <code>ping</code> command — actual packet loss, actual round-trip time.<br>
        <strong>Latency (15 pts):</strong> curve on the ping average — faster scores higher.<br>
        <strong>Content check (40 pts):</strong> connects to the resolved IP directly, but presents the real target hostname as the TLS SNI and HTTP Host header — the same thing curl's <code>--resolve</code> flag does. A valid certificate plus a 2xx/3xx response means this IP is genuinely serving that domain, not a block page or unrelated host.
      </div>
    </details>
  </footer>
</div>

<script>
(() => {
  'use strict';
  const canvas = document.getElementById('bgCanvas');
  const ctx = canvas.getContext('2d');
  let w = 0, h = 0, dpr = Math.min(2, window.devicePixelRatio || 1);
  let active = false;
  let t = 0;
  const bars = [];
  const MAX_BARS = 140;

  const VERDICT_COLOR = {
    excellent: '#4be3a0', good: '#b7d95a', poor: '#f2b03d', blocked: '#ef5b5b', unresolved: '#ef5b5b',
  };

  function resize() {
    w = window.innerWidth; h = window.innerHeight;
    canvas.width = w * dpr; canvas.height = h * dpr;
    canvas.style.width = w + 'px'; canvas.style.height = h + 'px';
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
  }
  window.addEventListener('resize', resize);
  resize();

  const waves = [
    { amp: 18, baseAmp: 18, speed: 0.010, freq: 0.006, phase: 0, y: 0.28, color: '77,227,160', width: 1.4 },
    { amp: 12, baseAmp: 12, speed: 0.016, freq: 0.010, phase: 2, y: 0.55, color: '111,208,255', width: 1.1 },
    { amp: 9,  baseAmp: 9,  speed: 0.007, freq: 0.014, phase: 4, y: 0.78, color: '242,176,61', width: 1 },
  ];

  function drawGrid() {
    const step = 64;
    ctx.strokeStyle = 'rgba(255,255,255,0.025)';
    ctx.lineWidth = 1;
    for (let x = 0; x < w; x += step) { ctx.beginPath(); ctx.moveTo(x, 0); ctx.lineTo(x, h); ctx.stroke(); }
    for (let y = 0; y < h; y += step) { ctx.beginPath(); ctx.moveTo(0, y); ctx.lineTo(w, y); ctx.stroke(); }
  }

  function drawWave(wv) {
    const targetAmp = active ? wv.baseAmp * 1.9 : wv.baseAmp;
    wv.amp += (targetAmp - wv.amp) * 0.02;
    const baseY = h * wv.y;
    ctx.beginPath();
    for (let x = 0; x <= w; x += 4) {
      const y = baseY + Math.sin(x * wv.freq + wv.phase) * wv.amp
              + Math.sin(x * wv.freq * 2.7 + wv.phase * 1.3) * (wv.amp * 0.25);
      if (x === 0) ctx.moveTo(x, y); else ctx.lineTo(x, y);
    }
    ctx.strokeStyle = `rgba(${wv.color}, ${active ? 0.28 : 0.14})`;
    ctx.lineWidth = wv.width;
    ctx.shadowColor = `rgba(${wv.color}, 0.5)`;
    ctx.shadowBlur = active ? 8 : 3;
    ctx.stroke();
    ctx.shadowBlur = 0;
    wv.phase += wv.speed * (active ? 1.6 : 1);
  }

  function drawBars() {
    if (bars.length === 0) return;
    const bandH = Math.min(120, h * 0.16);
    const bandBottom = h - 30;
    const gap = 3;
    const barW = Math.max(3, Math.min(7, w / MAX_BARS - gap));
    const totalW = bars.length * (barW + gap);
    let x = w - totalW;
    for (const b of bars) {
      const bh = Math.max(2, (b.score / 100) * bandH);
      const grad = ctx.createLinearGradient(0, bandBottom - bh, 0, bandBottom);
      grad.addColorStop(0, b.color);
      grad.addColorStop(1, 'rgba(0,0,0,0)');
      ctx.fillStyle = grad;
      ctx.globalAlpha = 0.55;
      ctx.fillRect(x, bandBottom - bh, barW, bh);
      ctx.globalAlpha = 1;
      x += barW + gap;
    }
  }

  function frame() {
    ctx.clearRect(0, 0, w, h);
    drawGrid();
    waves.forEach(drawWave);
    drawBars();
    t++;
    requestAnimationFrame(frame);
  }
  requestAnimationFrame(frame);

  window.SignalBG = {
    reset() { bars.length = 0; },
    setActive(v) { active = v; },
    pushResult(score, verdict) {
      bars.push({ score: score || 0, color: VERDICT_COLOR[verdict] || '#8ca0aa' });
      if (bars.length > MAX_BARS) bars.shift();
    },
  };
})();
</script>
<script>
(() => {
  'use strict';
  const el = (id) => document.getElementById(id);
  const runBtn = el('runBtn');
  const progressWrap = el('progressWrap');
  const progressFill = el('progressFill');
  const progressLabel = el('progressLabel');
  const resultsSection = el('resultsSection');
  const emptyState = el('emptyState');
  const resultsBody = el('resultsBody');
  const domainFilterEl = el('domainFilter');
  const statusFilterEl = el('statusFilter');

  let allResults = [];
  let aggMap = new Map();
  let sortState = { key: 'score', dir: -1 };
  let running = false;

  function parseList(text) {
    return text.split(/[\n,]/).map(s => s.trim()).filter(s => s && !s.startsWith('#'));
  }

  function escapeHtml(s) {
    return String(s).replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
  }

  function mean(arr) { return arr.length ? arr.reduce((a, b) => a + b, 0) / arr.length : null; }
  function stdev(arr) {
    if (arr.length < 2) return 0;
    const m = mean(arr);
    return Math.sqrt(mean(arr.map(v => (v - m) ** 2)));
  }

  function ingestResult(data) {
    const key = data.server + '|||' + data.domain;
    if (!aggMap.has(key)) aggMap.set(key, { server: data.server, domain: data.domain, stageResults: [] });
    aggMap.get(key).stageResults.push(data);
  }

  function aggregatedRow(entry) {
    const stages = entry.stageResults;
    const latest = stages[stages.length - 1];
    const scores = stages.map(s => s.score || 0);
    const resolvedCount = stages.filter(s => s.resolved).length;
    const losses = stages.filter(s => s.resolved && s.ping && s.ping.loss != null).map(s => s.ping.loss);
    const pings = stages.filter(s => s.resolved && s.ping && s.ping.avg_ms != null).map(s => s.ping.avg_ms);
    const resolveMs = stages.filter(s => s.resolve_ms != null).map(s => s.resolve_ms);
    const ips = [...new Set(stages.filter(s => s.ip).map(s => s.ip))];

    const avgScore = Math.round(mean(scores) ?? 0);
    const scoreStdev = stdev(scores);

    let verdict;
    if (avgScore >= 75) verdict = 'excellent';
    else if (avgScore >= 50) verdict = 'good';
    else if (avgScore >= 25) verdict = 'poor';
    else verdict = 'blocked';

    return {
      server: entry.server, domain: entry.domain,
      resolved: resolvedCount > 0, ip: latest.ip || null, error: latest.error,
      ipVaries: ips.length > 1, allIps: ips,
      resolve_ms: mean(resolveMs),
      ping: { avg_ms: mean(pings), loss: losses.length ? mean(losses) : (resolvedCount > 0 ? null : 1) },
      tls: latest.tls || {},
      score: avgScore, verdict,
      stageScores: scores, stageCount: stages.length,
      stability: scores.length > 1 ? Math.max(0, 100 - scoreStdev * 2) : null,
    };
  }

  function recomputeAggregated() {
    allResults = Array.from(aggMap.values()).map(aggregatedRow);
  }

  async function runTests() {
    if (running) return;
    const servers = parseList(el('dnsList').value);
    const domains = parseList(el('domainList').value);
    if (!servers.length || !domains.length) { alert('Add at least one DNS server and one target domain.'); return; }

    const rounds = Math.max(1, parseInt(el('rounds').value, 10) || 4);
    const timeout = Math.max(1, parseFloat(el('timeoutS').value) || 3);
    const concurrency = Math.max(1, parseInt(el('concurrency').value, 10) || 6);
    const stressOn = el('stressEnabled').checked;
    const stages = stressOn ? Math.max(2, parseInt(el('stages').value, 10) || 3) : 1;
    const stageInterval = stressOn ? Math.max(1, parseFloat(el('stageInterval').value) || 5) : 0;

    running = true;
    runBtn.disabled = true;
    runBtn.innerHTML = '<span class="spinner"></span>Testing…';
    progressWrap.classList.add('show');
    if (window.SignalBG) { window.SignalBG.reset(); window.SignalBG.setActive(true); }
    allResults = [];
    aggMap = new Map();
    resultsSection.style.display = 'none';
    emptyState.style.display = 'block';
    emptyState.textContent = 'Running tests…';
    progressFill.style.width = '0%';
    progressLabel.textContent = 'Starting…';

    const startResp = await fetch('/api/start', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ servers, domains, rounds, timeout, concurrency, stages, stage_interval: stageInterval }),
    });
    const { job_id, error } = await startResp.json();
    if (error) { alert(error); resetRunButton(); return; }

    const es = new EventSource('/api/stream/' + job_id);
    es.onmessage = (ev) => {
      const msg = JSON.parse(ev.data);
      if (msg.type === 'stage_start') {
        progressLabel.textContent = `Stage ${msg.stage} / ${msg.stages}…`;
      } else if (msg.type === 'result') {
        ingestResult(msg.data);
        recomputeAggregated();
        const pct = Math.round((msg.done / msg.total) * 100);
        progressFill.style.width = pct + '%';
        const stageTxt = msg.data.stages_total > 1 ? ` (stage ${msg.data.stage}/${msg.data.stages_total})` : '';
        progressLabel.textContent = `${msg.done} / ${msg.total} tests complete${stageTxt}`;
        populateDomainFilter(domains);
        renderResults();
        if (window.SignalBG) window.SignalBG.pushResult(msg.data.score, msg.data.verdict);
      } else if (msg.type === 'done') {
        es.close();
        resetRunButton();
        progressLabel.textContent = `Done — ${allResults.length} server/domain result(s)`;
      }
    };
    es.onerror = () => {
      es.close();
      resetRunButton();
    };
  }

  function resetRunButton() {
    running = false;
    runBtn.disabled = false;
    runBtn.textContent = 'Run signal check';
    if (window.SignalBG) window.SignalBG.setActive(false);
  }

  function populateDomainFilter(domains) {
    domainFilterEl.innerHTML = '<option value="__all__">All domains</option>' +
      domains.map(d => `<option value="${escapeHtml(d)}">${escapeHtml(d)}</option>`).join('');
  }

  function getFiltered() {
    let rows = allResults.slice();
    const domainF = domainFilterEl.value;
    if (domainF !== '__all__') rows = rows.filter(r => r.domain === domainF);
    const statusF = statusFilterEl.value;
    if (statusF === 'working') rows = rows.filter(r => r.resolved && (r.ping.loss ?? 1) < 1);
    if (statusF === 'excellent') rows = rows.filter(r => r.verdict === 'excellent');
    rows.sort((a, b) => sortValue(b, sortState.key) - sortValue(a, sortState.key));
    if (sortState.dir === 1) rows.reverse();
    if (statusF === 'top10') { rows.sort((a, b) => b.score - a.score); rows = rows.slice(0, 10); }
    return rows;
  }

  function strHash(s) { let h = 0; for (let i = 0; i < s.length; i++) h = (h * 31 + s.charCodeAt(i)) | 0; return h; }
  function sortValue(r, key) {
    switch (key) {
      case 'server': return strHash(r.server);
      case 'domain': return strHash(r.domain);
      case 'ip': return strHash(r.ip || '');
      case 'resolve_ms': return -(r.resolve_ms ?? 1e9);
      case 'ping': return r.ping.avg_ms == null ? -1e9 : -r.ping.avg_ms;
      case 'loss': return -(r.ping.loss ?? 1);
      case 'stability': return r.stability ?? -1;
      case 'verdict': return strHash(r.verdict);
      default: return r.score;
    }
  }

  function scoreColor(score) {
    if (score >= 75) return 'var(--signal)';
    if (score >= 50) return '#b7d95a';
    if (score >= 25) return 'var(--amber)';
    return 'var(--bad)';
  }
  function badgeClass(v) {
    if (v === 'excellent') return 'excellent';
    if (v === 'good') return 'good';
    if (v === 'poor') return 'poor';
    return 'bad';
  }

  function ipCell(ip, errorText) {
    if (!ip) return `<span class="muted">${escapeHtml(errorText || 'failed')}</span>`;
    return `<span class="ip-chip" data-ip="${escapeHtml(ip)}" title="Click to copy">${escapeHtml(ip)}<span class="copy-icon">⧉</span></span>`;
  }

  function serverCell(server) {
    return `<span class="server-chip" data-server="${escapeHtml(server)}" title="Click to copy">${escapeHtml(server)}<span class="copy-icon">⧉</span></span>`;
  }

  async function copyText(text) {
    try {
      await navigator.clipboard.writeText(text);
      return true;
    } catch (e) {
      const ta = document.createElement('textarea');
      ta.value = text;
      ta.style.position = 'fixed';
      ta.style.opacity = '0';
      document.body.appendChild(ta);
      ta.select();
      let ok = false;
      try { ok = document.execCommand('copy'); } catch (_) { ok = false; }
      ta.remove();
      return ok;
    }
  }

  resultsBody.addEventListener('click', (e) => {
    const chip = e.target.closest('.ip-chip, .server-chip');
    if (!chip) return;
    const text = chip.dataset.ip !== undefined ? chip.dataset.ip : chip.dataset.server;
    copyText(text).then((ok) => {
      if (!ok) return;
      chip.classList.add('copied');
      const icon = chip.querySelector('.copy-icon');
      const prev = icon.textContent;
      icon.textContent = '✓';
      setTimeout(() => { chip.classList.remove('copied'); icon.textContent = prev; }, 1100);
    });
  });

  function tlsSummary(tls) {
    if (!tls || Object.keys(tls).length === 0) return '<span class="muted">—</span>';
    if (!tls.tcp_connect) return '<span class="muted">no connection</span>';
    if (tls.cert_valid && tls.status) return `HTTP ${tls.status}, cert OK`;
    if (tls.cert_valid) return 'cert OK, no response';
    return '<span class="muted">cert/handshake failed</span>';
  }

  function stabilityCell(r) {
    if (!r.stageCount || r.stageCount <= 1) return '<span class="muted">—</span>';
    const seq = r.stageScores.map(s => Math.round(s)).join(' → ');
    const stab = r.stability != null ? Math.round(r.stability) : null;
    return `<span title="Stage scores: ${seq}">${stab != null ? stab + '%' : '—'} <span class="muted" style="font-size:11px;">(${r.stageCount} stages)</span></span>`;
  }

  function renderSummaryBar(rows) {
    const summaryBar = el('summaryBar');
    if (!rows.length) { summaryBar.innerHTML = ''; return; }
    const counts = { excellent: 0, good: 0, poor: 0, bad: 0 };
    rows.forEach((r) => { counts[badgeClass(r.verdict)]++; });
    const labels = { excellent: 'Excellent', good: 'Good', poor: 'Poor', bad: 'Blocked' };
    const dotColor = { excellent: 'var(--signal)', good: '#b7d95a', poor: 'var(--amber)', bad: 'var(--bad)' };
    summaryBar.innerHTML = `<span class="summary-chip">${rows.length} shown</span>` +
      Object.keys(counts).filter(k => counts[k] > 0).map(k =>
        `<span class="summary-chip"><span class="dot2" style="background:${dotColor[k]}"></span>${counts[k]} ${labels[k]}</span>`
      ).join('');
  }

  function renderResults() {
    const rows = getFiltered();
    if (allResults.length === 0) {
      resultsSection.style.display = 'none';
      emptyState.style.display = 'block';
      emptyState.textContent = 'No results yet — add your DNS list and run a check.';
      return;
    }
    resultsSection.style.display = 'block';
    emptyState.style.display = 'none';
    renderSummaryBar(rows);
    resultsBody.innerHTML = rows.map((r, i) => `
      <tr class="v-${badgeClass(r.verdict)}">
        <td class="rank">${i + 1}</td>
        <td>${serverCell(r.server)}</td>
        <td>${escapeHtml(r.domain)}</td>
        <td>${ipCell(r.ip, r.error)}</td>
        <td>${r.resolve_ms != null ? r.resolve_ms.toFixed(0) + ' ms' : '<span class="muted">—</span>'}</td>
        <td>${r.ping.avg_ms != null ? r.ping.avg_ms.toFixed(1) + ' ms' : '<span class="muted">—</span>'}</td>
        <td>${r.ping.loss != null ? (r.ping.loss * 100).toFixed(0) + '%' : '<span class="muted">—</span>'}</td>
        <td>${tlsSummary(r.tls)}</td>
        <td>${stabilityCell(r)}</td>
        <td><div class="score-bar-wrap"><span>${r.score}</span><div class="score-bar"><div class="score-bar-fill" style="width:${r.score}%; background:${scoreColor(r.score)}"></div></div></div></td>
        <td><span class="badge ${badgeClass(r.verdict)}">${r.verdict}</span></td>
      </tr>
    `).join('');
  }

  document.querySelectorAll('#resultsTable thead th').forEach(th => {
    th.addEventListener('click', () => {
      const key = th.dataset.sort;
      if (sortState.key === key) sortState.dir *= -1; else { sortState.key = key; sortState.dir = -1; }
      renderResults();
    });
  });
  domainFilterEl.addEventListener('change', renderResults);
  statusFilterEl.addEventListener('change', renderResults);

  function download(filename, content, mime) {
    const blob = new Blob([content], { type: mime });
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(a.href);
  }
  function downloadBlob(filename, blob) {
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(a.href);
  }
  function csvEscape(v) { const s = String(v); return /[",\n]/.test(s) ? '"' + s.replace(/"/g, '""') + '"' : s; }

  function scoreHex(score) {
    if (score >= 75) return '#4be3a0';
    if (score >= 50) return '#b7d95a';
    if (score >= 25) return '#f2b03d';
    return '#ef5b5b';
  }
  function uniqueDomains(rows) { return [...new Set(rows.map(r => r.domain))]; }

  function aggregateForSnapshot(rows) {
    const bestByServer = new Map();
    rows.forEach((r) => {
      const current = bestByServer.get(r.server);
      if (!current || r.score > current.score) bestByServer.set(r.server, r);
    });
    const list = [...bestByServer.values()].map((r) => ({
      server: r.server, domain: r.domain, ip: r.ip,
      score: r.score, avgPing: r.ping.avg_ms, avgLoss: r.ping.loss,
      verdict: r.verdict,
    }));
    list.sort((x, y) => y.score - x.score);
    return list.slice(0, 10);
  }

  function roundRectPath(ctx, x, y, w, h, r) {
    ctx.beginPath();
    ctx.moveTo(x + r, y);
    ctx.arcTo(x + w, y, x + w, y + h, r);
    ctx.arcTo(x + w, y + h, x, y + h, r);
    ctx.arcTo(x, y + h, x, y, r);
    ctx.arcTo(x, y, x + w, y, r);
    ctx.closePath();
  }

  async function buildSnapshotCanvas(top10, meta) {
    if (document.fonts && document.fonts.ready) { try { await document.fonts.ready; } catch (_) {} }

    const W = 1080;
    const PAD = 56;
    const headerH = 210;
    const rowH = 92;
    const footerH = 100;
    const H = headerH + top10.length * rowH + footerH;

    const canvas = document.createElement('canvas');
    canvas.width = W; canvas.height = H;
    const ctx = canvas.getContext('2d');

    const bgGrad = ctx.createLinearGradient(0, 0, 0, H);
    bgGrad.addColorStop(0, '#0d141a');
    bgGrad.addColorStop(1, '#0a0f14');
    ctx.fillStyle = bgGrad;
    ctx.fillRect(0, 0, W, H);

    const glow = ctx.createRadialGradient(140, 40, 0, 140, 40, 460);
    glow.addColorStop(0, 'rgba(75,227,160,0.10)');
    glow.addColorStop(1, 'rgba(75,227,160,0)');
    ctx.fillStyle = glow;
    ctx.fillRect(0, 0, W, H);

    ctx.strokeStyle = 'rgba(255,255,255,0.03)';
    ctx.lineWidth = 1;
    for (let x = 0; x < W; x += 48) { ctx.beginPath(); ctx.moveTo(x, 0); ctx.lineTo(x, H); ctx.stroke(); }
    for (let y = 0; y < H; y += 48) { ctx.beginPath(); ctx.moveTo(0, y); ctx.lineTo(W, y); ctx.stroke(); }

    ctx.fillStyle = '#4be3a0';
    ctx.font = '600 14px "IBM Plex Mono", monospace';
    ctx.fillText('SIGNAL CHECK · DNS RANKING', PAD, 52);

    ctx.fillStyle = '#e7eef1';
    ctx.font = '700 42px "IBM Plex Mono", monospace';
    ctx.fillText('Top ' + top10.length + ' DNS Servers', PAD, 100);

    ctx.fillStyle = '#8ca0aa';
    ctx.font = '400 15px "IBM Plex Sans", sans-serif';
    ctx.fillText(`Target: ${meta.domains}  ·  ${meta.timestamp}`, PAD, 128);

    const chartW = 280, chartH = 60, chartX = W - PAD - chartW, chartY = 46;
    top10.forEach((r, i) => {
      const bw = chartW / top10.length - 4;
      const bh = Math.max(3, (r.score / 100) * chartH);
      const bx = chartX + i * (chartW / top10.length);
      ctx.fillStyle = scoreHex(r.score);
      ctx.globalAlpha = 0.85;
      ctx.fillRect(bx, chartY + chartH - bh, bw, bh);
      ctx.globalAlpha = 1;
    });

    ctx.strokeStyle = 'rgba(255,255,255,0.08)';
    ctx.beginPath(); ctx.moveTo(PAD, headerH - 16); ctx.lineTo(W - PAD, headerH - 16); ctx.stroke();

    top10.forEach((r, i) => {
      const y = headerH + i * rowH;

      ctx.fillStyle = '#56656d';
      ctx.font = '600 13px "IBM Plex Mono", monospace';
      ctx.fillText(String(i + 1).padStart(2, '0'), PAD, y + 26);

      ctx.font = '700 21px "IBM Plex Mono", monospace';
      ctx.fillStyle = '#c298ff';
      ctx.fillText(r.server, PAD + 46, y + 30);

      ctx.font = '400 14px "IBM Plex Mono", monospace';
      ctx.fillStyle = '#6fd0ff';
      ctx.fillText(r.ip || 'unresolved', PAD + 46, y + 52);

      ctx.font = '400 13px "IBM Plex Sans", sans-serif';
      ctx.fillStyle = '#8ca0aa';
      const pingTxt = r.avgPing != null ? `${r.avgPing.toFixed(0)} ms` : '—';
      const lossTxt = r.avgLoss != null ? `${(r.avgLoss * 100).toFixed(0)}% loss` : '—';
      ctx.fillText(`ping ${pingTxt}  ·  ${lossTxt}  ·  ${r.domain}`, PAD + 46, y + 72);

      const barW = 220, barX = W - PAD - barW - 74, barY = y + 20, barH = 14;
      ctx.fillStyle = 'rgba(255,255,255,0.06)';
      roundRectPath(ctx, barX, barY, barW, barH, 7); ctx.fill();
      const sc = Math.max(0, Math.min(100, r.score));
      ctx.fillStyle = scoreHex(sc);
      roundRectPath(ctx, barX, barY, Math.max(6, barW * (sc / 100)), barH, 7); ctx.fill();

      ctx.font = '700 24px "IBM Plex Mono", monospace';
      ctx.fillStyle = '#e7eef1';
      ctx.textAlign = 'right';
      ctx.fillText(String(sc), W - PAD, barY + 44);
      ctx.font = '600 12px "IBM Plex Mono", monospace';
      ctx.fillStyle = scoreHex(sc);
      ctx.fillText(r.verdict.toUpperCase(), W - PAD, barY + 62);
      ctx.textAlign = 'left';

      if (i < top10.length - 1) {
        ctx.strokeStyle = 'rgba(255,255,255,0.05)';
        ctx.beginPath(); ctx.moveTo(PAD, y + rowH - 12); ctx.lineTo(W - PAD, y + rowH - 12); ctx.stroke();
      }
    });

    const footY = headerH + top10.length * rowH + 14;
    ctx.strokeStyle = 'rgba(75,227,160,0.25)';
    ctx.beginPath(); ctx.moveTo(PAD, footY); ctx.lineTo(W - PAD, footY); ctx.stroke();

    ctx.font = '600 13px "IBM Plex Mono", monospace';
    ctx.fillStyle = '#4be3a0';
    ctx.fillText('SIGNAL CHECK', PAD, footY + 36);
    ctx.font = '400 12px "IBM Plex Sans", sans-serif';
    ctx.fillStyle = '#56656d';
    ctx.fillText('DNS reachability, tested locally', PAD, footY + 56);

    ctx.font = '700 24px "IBM Plex Mono", monospace';
    ctx.fillStyle = '#e7eef1';
    ctx.textAlign = 'right';
    ctx.fillText('@MicroLab_SecZero', W - PAD, footY + 46);
    ctx.textAlign = 'left';

    return canvas;
  }

  function buildCsv(rows) {
    const header = ['rank','dns_server','domain','resolved_ip','resolve_ms','ping_avg_ms','loss_pct','content_check','stability_pct','stage_scores','score','verdict'];
    const lines = [header.join(',')];
    rows.forEach((r, i) => {
      lines.push([
        i + 1, csvEscape(r.server), csvEscape(r.domain), csvEscape(r.ip || ''),
        r.resolve_ms != null ? r.resolve_ms.toFixed(0) : '',
        r.ping.avg_ms != null ? r.ping.avg_ms.toFixed(1) : '',
        r.ping.loss != null ? (r.ping.loss * 100).toFixed(0) : '',
        csvEscape(tlsSummary(r.tls).replace(/<[^>]+>/g, '')),
        r.stability != null ? r.stability.toFixed(0) : '',
        csvEscape(r.stageScores && r.stageScores.length > 1 ? r.stageScores.join(';') : ''),
        r.score, r.verdict,
      ].join(','));
    });
    return lines.join('\n');
  }

  el('downloadCsv').addEventListener('click', () => {
    download('signal-check-results.csv', buildCsv(getFiltered()), 'text/csv');
  });
  el('downloadJson').addEventListener('click', () => {
    download('signal-check-results.json', JSON.stringify(getFiltered(), null, 2), 'application/json');
  });
  el('copyServers').addEventListener('click', async () => {
    const btn = el('copyServers');
    const rows = getFiltered();
    const seen = new Set();
    const servers = [];
    rows.forEach((r) => { if (!seen.has(r.server)) { seen.add(r.server); servers.push(r.server); } });
    const ok = await copyText(servers.join('\n'));
    const prev = btn.textContent;
    btn.textContent = ok ? 'Copied ✓' : 'Copy failed';
    setTimeout(() => { btn.textContent = prev; }, 1400);
  });
  el('copyResults').addEventListener('click', async () => {
    const btn = el('copyResults');
    const ok = await copyText(buildCsv(getFiltered()));
    const prev = btn.textContent;
    btn.textContent = ok ? 'Copied ✓' : 'Copy failed';
    setTimeout(() => { btn.textContent = prev; }, 1400);
  });

  el('snapshotBtn').addEventListener('click', async () => {
    const btn = el('snapshotBtn');
    const rows = getFiltered();
    if (!rows.length) { alert('No results yet — run a test first.'); return; }
    const top10 = aggregateForSnapshot(rows);
    const meta = { domains: uniqueDomains(rows).join(', ') || '—', timestamp: new Date().toLocaleString() };
    const prevText = btn.textContent;
    btn.textContent = 'Rendering…';
    btn.disabled = true;
    try {
      const canvas = await buildSnapshotCanvas(top10, meta);
      canvas.toBlob((blob) => {
        if (blob) downloadBlob(`signal-check-top10-${Date.now()}.png`, blob);
        btn.textContent = prevText;
        btn.disabled = false;
      }, 'image/png');
    } catch (e) {
      btn.textContent = 'Failed';
      setTimeout(() => { btn.textContent = prevText; btn.disabled = false; }, 1500);
    }
  });

  el('clearResults').addEventListener('click', () => {
    if (running) return;
    allResults = [];
    aggMap = new Map();
    resultsSection.style.display = 'none';
    emptyState.style.display = 'block';
    emptyState.textContent = 'No results yet — add your DNS list and run a check.';
    progressWrap.classList.remove('show');
    progressFill.style.width = '0%';
    progressLabel.textContent = 'Idle';
    if (window.SignalBG) window.SignalBG.reset();
  });

  runBtn.addEventListener('click', runTests);
})();
</script>
</body>
</html>
"""


def main():
    parser = argparse.ArgumentParser(description='Signal Check — local DNS reachability tester')
    parser.add_argument('--port', type=int, default=8765, help='local port to serve on (default 8765)')
    parser.add_argument('--no-browser', action='store_true', help="don't auto-open a browser tab")
    args = parser.parse_args()

    server = ThreadingHTTPServer(('127.0.0.1', args.port), Handler)
    url = f'http://127.0.0.1:{args.port}'

    print(f'Signal Check running at {url}')
    print(f'Telegram: {TELEGRAM_CHANNEL}')
    print('Press Ctrl+C to stop.')
    if not _PING_AVAILABLE:
        print('NOTE: no "ping" command found on this system — packet loss/latency will be unavailable.')

    if not args.no_browser:
        threading.Timer(0.6, lambda: webbrowser.open(url)).start()

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print('\nStopping…')
        server.shutdown()


if __name__ == '__main__':
    main()
