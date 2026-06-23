#!/usr/bin/env python3
"""
Simulate a 3-service APM + Zeek network flow:

  frontend (10.10.1.50)
    → DNS lookup api-gateway.internal
    → HTTPS conn to api-gateway (10.10.2.10:443)
      → HTTP GET /api/v1/fleet-status  [traceparent: frontend span]

  api-gateway (10.10.2.10)
    → DNS lookup sensor-service.internal
    → HTTPS conn to sensor-service (10.10.2.20:443)
      → HTTP GET /sensor/readings  [traceparent: api-gateway span]
        → JSON file extracted

  sensor-service (10.10.2.20)
    → returns 200 OK

Sends OTLP spans to Dynatrace kgu1516h and updates Zeek ConfigMap on paperback.
"""
import base64
import json
import os
import struct
import subprocess
import time
import urllib.error
import urllib.request
from typing import Optional

# ── Config ────────────────────────────────────────────────────────────────────
DT_ENDPOINT  = "https://<your-env>.live.dynatrace.com/api/v2/otlp/v1/traces"
API_TOKEN    = os.environ.get("DT_API_TOKEN", "<your-dt-api-token>")
PAPERBACK    = "ben@192.168.1.97"
SSH_KEY      = "/Users/benjamin.goulet/.ssh/id_ed25519"
KUBECTL      = "/home/linuxbrew/.linuxbrew/bin/kubectl"
NAMESPACE    = "bindplane-agent"

# ── Fixed IDs ─────────────────────────────────────────────────────────────────
TRACE_ID         = "c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8"
FRONTEND_SPAN    = "1a2b3c4d5e6f7a8b"
APIGATEWAY_SPAN  = "2b3c4d5e6f7a8b9c"
SENSOR_SPAN      = "3c4d5e6f7a8b9c0d"

# ── IPs ───────────────────────────────────────────────────────────────────────
CLIENT_IP   = "10.10.1.50"
GW_IP       = "10.10.2.10"
SENSOR_IP   = "10.10.2.20"
DNS_IP      = "10.10.1.1"

# Zeek connection UIDs
UID_GW     = "CfrontGW1aB2cD3eF4"   # client → api-gateway
UID_SENSOR = "CgwSensor5gH6iJ7kL8"  # api-gateway → sensor-service


# ── Raw protobuf helpers ──────────────────────────────────────────────────────

def _varint(v: int) -> bytes:
    r = b''
    while True:
        b = v & 0x7f; v >>= 7
        r += bytes([b | (0x80 if v else 0)])
        if not v: break
    return r

def _tag(fn: int, wt: int) -> bytes: return _varint((fn << 3) | wt)
def _ld(d: bytes) -> bytes:          return _varint(len(d)) + d
def _bf(fn: int, b: bytes) -> bytes: return _tag(fn, 2) + _ld(b)
def _vf(fn: int, v: int) -> bytes:   return _tag(fn, 0) + _varint(v)
def _f64(fn: int, v: int) -> bytes:  return _tag(fn, 1) + struct.pack('<Q', v)

def _kv(k: str, v: str) -> bytes:
    """Encode a KeyValue attribute: key=plain string, value=AnyValue{string_value}."""
    any_value = _tag(1,2) + _ld(v.encode())           # AnyValue.string_value (field 1)
    return _tag(1,2) + _ld(k.encode()) + _tag(2,2) + _ld(any_value)

def _span(trace_id: bytes, span_id: bytes, parent_id: Optional[bytes],
          name: str, kind: int, t0: int, t1: int, attrs: dict) -> bytes:
    s  = _bf(1, trace_id) + _bf(2, span_id)
    if parent_id: s += _bf(4, parent_id)
    s += _tag(5,2)+_ld(name.encode()) + _vf(6, kind) + _f64(7, t0) + _f64(8, t1)
    for k, v in attrs.items():
        s += _tag(9,2) + _ld(_kv(k, v))
    return s

def _resource_spans(service: str, version: str, ip: str, spans: list[bytes]) -> bytes:
    kvs = [
        _kv("service.name",       service),
        _kv("service.version",    version),
        _kv("k8s.namespace.name", "demo"),
        _kv("net.host.ip",        ip),
    ]
    resource    = _tag(1,2) + _ld(b''.join(_tag(1,2)+_ld(a) for a in kvs))
    scope_spans = _tag(2,2) + _ld(b''.join(_tag(2,2)+_ld(s) for s in spans))
    return _tag(1,2) + _ld(resource + scope_spans)


def send_otlp_spans(now_ns: int) -> None:
    tid  = bytes.fromhex(TRACE_ID)
    fe   = bytes.fromhex(FRONTEND_SPAN)
    gw   = bytes.fromhex(APIGATEWAY_SPAN)
    sens = bytes.fromhex(SENSOR_SPAN)
    s4   = bytes.fromhex("4d5e6f7a8b9c0d1e")

    payload = (
        _resource_spans("frontend", "1.0.0", CLIENT_IP, [
            _span(tid, fe, None, "GET /api/v1/fleet-status", 3,
                  now_ns, now_ns+250_000_000,
                  {"http.method":"GET","http.url":"https://api-gateway.internal/api/v1/fleet-status",
                   "http.status_code":"200","net.peer.name":"api-gateway.internal","net.peer.ip":GW_IP}),
        ]) +
        _resource_spans("api-gateway", "2.1.0", GW_IP, [
            _span(tid, gw, fe, "GET /api/v1/fleet-status", 2,
                  now_ns+12_000_000, now_ns+230_000_000,
                  {"http.method":"GET","http.status_code":"200","net.host.ip":GW_IP,"net.peer.ip":CLIENT_IP}),
            _span(tid, sens, gw, "GET /sensor/readings", 3,
                  now_ns+20_000_000, now_ns+200_000_000,
                  {"http.method":"GET","http.url":"https://sensor-service.internal/sensor/readings",
                   "http.status_code":"200","net.peer.name":"sensor-service.internal","net.peer.ip":SENSOR_IP}),
        ]) +
        _resource_spans("sensor-service", "1.3.0", SENSOR_IP, [
            _span(tid, s4, sens, "GET /sensor/readings", 2,
                  now_ns+25_000_000, now_ns+180_000_000,
                  {"http.method":"GET","http.status_code":"200","net.host.ip":SENSOR_IP,"net.peer.ip":GW_IP}),
        ])
    )

    req = urllib.request.Request(
        DT_ENDPOINT,
        data=payload,
        headers={
            "Authorization": f"Api-Token {API_TOKEN}",
            "Content-Type":  "application/x-protobuf",
        },
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=15) as resp:
        print(f"  OTLP → HTTP {resp.status}")
    print("  Spans sent to Dynatrace.")


def build_configmap(ts: str) -> dict:
    """Build the zeek-test-logs ConfigMap data with current timestamps."""
    tp_fe   = f"00-{TRACE_ID}-{FRONTEND_SPAN}-01"
    tp_gw   = f"00-{TRACE_ID}-{APIGATEWAY_SPAN}-01"

    tab = "\t"

    conn_header  = "#separator \\x09\n#set_separator\t,\n#empty_field\t(empty)\n#unset_field\t-\n#path\tconn\n#fields\t" + tab.join([
        "ts","uid","id.orig_h","id.orig_p","id.resp_h","id.resp_p","proto","service",
        "duration","orig_bytes","resp_bytes","conn_state","local_orig","local_resp",
        "missed_bytes","history","orig_pkts","orig_ip_bytes","resp_pkts","resp_ip_bytes","tunnel_parents"
    ])
    conn_rows = "\n".join([
        tab.join([ts, UID_GW,     CLIENT_IP, "54321", GW_IP,     "443", "tcp", "http,ssl", "0.312000", "1860", "6240", "SF", "T", "F", "0", "ShADadFf", "12", "2232", "18", "7032", "-"]),
        tab.join([ts, UID_SENSOR, GW_IP,     "43210", SENSOR_IP, "443", "tcp", "http,ssl", "0.187000",  "980", "4096", "SF", "T", "T", "0", "ShADadFf",  "8", "1480", "14", "4900", "-"]),
    ])
    conn_log = conn_header + "\n" + conn_rows + "\n"

    dns_header = "#separator \\x09\n#set_separator\t,\n#empty_field\t(empty)\n#unset_field\t-\n#path\tdns\n#fields\t" + tab.join([
        "ts","uid","id.orig_h","id.orig_p","id.resp_h","id.resp_p","proto","trans_id","rtt",
        "query","qclass","qclass_name","qtype","qtype_name","rcode","rcode_name",
        "AA","TC","RD","RA","Z","answers","TTLs","rejected"
    ])
    dns_rows = "\n".join([
        tab.join([ts, "CdnsGW1a2B3c4D5e6F",     CLIENT_IP, "51234", DNS_IP, "53", "udp", "11111", "0.001823", "api-gateway.internal",     "1", "C_INTERNET", "1", "A", "0", "NOERROR", "F", "F", "T", "T", "0", GW_IP,     "300.000000", "F"]),
        tab.join([ts, "CdnsSensor7g8H9i0J1k", GW_IP,     "51235", DNS_IP, "53", "udp", "22222", "0.002104", "sensor-service.internal", "1", "C_INTERNET", "1", "A", "0", "NOERROR", "F", "F", "T", "T", "0", SENSOR_IP, "300.000000", "F"]),
    ])
    dns_log = dns_header + "\n" + dns_rows + "\n"

    ssl_header = "#separator \\x09\n#set_separator\t,\n#empty_field\t(empty)\n#unset_field\t-\n#path\tssl\n#fields\t" + tab.join([
        "ts","uid","id.orig_h","id.orig_p","id.resp_h","id.resp_p","version","cipher","curve",
        "server_name","resumed","last_alert","next_protocol","established",
        "cert_chain_fuids","client_cert_chain_fuids","subject","issuer",
        "client_subject","client_issuer","ja3","ja3s","validation_status"
    ])
    ssl_rows = "\n".join([
        tab.join([ts, UID_GW,     CLIENT_IP, "54321", GW_IP,     "443", "TLSv13", "TLS_AES_256_GCM_SHA384", "x25519", "api-gateway.internal",     "F", "-", "h2", "T", "Fcert1aGW001,Fcert2aGW002",     "-", "CN=api-gateway.internal,O=Demo Corp,C=US",     "CN=DigiCert TLS RSA SHA256 2020 CA1", "-", "-", "e3c2a14b567890ab12cd34ef56789001", "cdef1234abcd56789012cdef34567801", "ok"]),
        tab.join([ts, UID_SENSOR, GW_IP,     "43210", SENSOR_IP, "443", "TLSv13", "TLS_AES_256_GCM_SHA384", "x25519", "sensor-service.internal", "F", "-", "h2", "T", "Fcert1aSN001,Fcert2aSN002", "-", "CN=sensor-service.internal,O=Demo Corp,C=US", "CN=DigiCert TLS RSA SHA256 2020 CA1", "-", "-", "e3c2a14b567890ab12cd34ef56789002", "cdef1234abcd56789012cdef34567802", "ok"]),
    ])
    ssl_log = ssl_header + "\n" + ssl_rows + "\n"

    http_header = "#separator \\x09\n#set_separator\t,\n#empty_field\t(empty)\n#unset_field\t-\n#path\thttp\n#fields\t" + tab.join([
        "ts","uid","id.orig_h","id.orig_p","id.resp_h","id.resp_p","trans_depth","method",
        "host","uri","referrer","version","user_agent","origin","request_body_len",
        "response_body_len","status_code","status_msg","info_code","info_msg","tags",
        "username","password","proxied","orig_fuids","orig_filenames","orig_mime_types",
        "resp_fuids","resp_filenames","resp_mime_types","traceparent","trace_id","span_id","tracestate"
    ])
    http_rows = "\n".join([
        tab.join([ts, UID_GW,     CLIENT_IP, "54321", GW_IP,     "443", "1", "GET", "api-gateway.internal",     "/api/v1/fleet-status",  "-", "1.1", "frontend/1.0",    "-", "0", "3840", "200", "OK", "-", "-", "(empty)", "-", "-", "-", "-", "-", "-", "FrespBody1GW001", "-", "application/json", tp_fe, TRACE_ID, FRONTEND_SPAN,   "-"]),
        tab.join([ts, UID_SENSOR, GW_IP,     "43210", SENSOR_IP, "443", "1", "GET", "sensor-service.internal", "/sensor/readings",       "-", "1.1", "api-gateway/2.1", "-", "0", "2048", "200", "OK", "-", "-", "(empty)", "-", "-", "-", "-", "-", "-", "FrespBody2SN001", "-", "application/json", tp_gw, TRACE_ID, APIGATEWAY_SPAN, "-"]),
    ])
    http_log = http_header + "\n" + http_rows + "\n"

    files_header = "#separator \\x09\n#set_separator\t,\n#empty_field\t(empty)\n#unset_field\t-\n#path\tfiles\n#fields\t" + tab.join([
        "ts","fuid","uid","id.orig_h","id.orig_p","id.resp_h","id.resp_p","source","depth",
        "analyzers","mime_type","filename","duration","local_orig","is_orig",
        "seen_bytes","total_bytes","missing_bytes","overflow_bytes","timedout",
        "parent_fuid","md5","sha1","sha256","extracted","extracted_cutoff","extracted_size"
    ])
    files_rows = "\n".join([
        tab.join([ts, "FrespBody1GW001", UID_GW,     CLIENT_IP, "54321", GW_IP,     "443", "HTTP", "0", "MD5,SHA1", "application/json", "-", "0.312000", "F", "F", "3840", "3840", "0", "0", "F", "-", "a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6", "b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7", "-", "F", "0", "0"]),
        tab.join([ts, "FrespBody2SN001", UID_SENSOR, GW_IP,     "43210", SENSOR_IP, "443", "HTTP", "0", "MD5,SHA1", "application/json", "-", "0.187000", "F", "F", "2048", "2048", "0", "0", "F", "-", "c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8", "d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9", "-", "F", "0", "0"]),
    ])
    files_log = files_header + "\n" + files_rows + "\n"

    ssh_header = "#separator \\x09\n#set_separator\t,\n#empty_field\t(empty)\n#unset_field\t-\n#path\tssh\n#fields\t" + tab.join([
        "ts","uid","id.orig_h","id.orig_p","id.resp_h","id.resp_p","version","auth_success",
        "auth_attempts","direction","client","server","cipher_alg","mac_alg","compression_alg",
        "kex_alg","host_key_alg","host_key","hasshVersion","hassh","hasshServer","cshka",
        "hasshAlgorithms","sshka","hasshServerAlgorithms"
    ])
    ssh_rows = tab.join([ts, "CsshAdminX1y2Z3a4b5", CLIENT_IP, "55001", GW_IP, "22", "2", "T", "1", "INBOUND",
        "OpenSSH_8.9p1 Ubuntu", "OpenSSH_8.9p1", "aes256-ctr", "hmac-sha2-256", "none",
        "curve25519-sha256", "ssh-ed25519", "SHA256:abcDEF1234ghiJKL5678",
        "2", "a7b3c9d2e1f4g5h6", "z8y7x6w5v4u3t2s1",
        "curve25519-sha256,ecdh-sha2-nistp256", "aes256-ctr,aes128-ctr",
        "diffie-hellman-group14-sha256", "aes256-ctr,aes192-ctr"])
    ssh_log = ssh_header + "\n" + ssh_rows + "\n"

    notice_header = "#separator \\x09\n#set_separator\t,\n#empty_field\t(empty)\n#unset_field\t-\n#path\tnotice\n#fields\t" + tab.join([
        "ts","uid","id.orig_h","id.orig_p","id.resp_h","id.resp_p","fuid","file_mime_type",
        "file_desc","proto","note","msg","sub","src","dst","p","n","peer_descr",
        "actions","email_dest","suppress_for","remote_location.country_code",
        "remote_location.region","remote_location.city","remote_location.latitude","remote_location.longitude"
    ])
    notice_rows = tab.join([ts, "-", CLIENT_IP, "-", SENSOR_IP, "-", "-", "-", "-", "-",
        "Policy::Conn_To_Sensitive_Service",
        f"{CLIENT_IP} connected to sensitive sensor-service endpoint /sensor/readings",
        "sensor data access", CLIENT_IP, SENSOR_IP, "443", "-", "-",
        "Notice::ACTION_LOG", "(empty)", "3600.000000", "-", "-", "-", "-", "-"])
    notice_log = notice_header + "\n" + notice_rows + "\n"

    weird_header = "#separator \\x09\n#set_separator\t,\n#empty_field\t(empty)\n#unset_field\t-\n#path\tweird\n#fields\t" + tab.join([
        "ts","uid","id.orig_h","id.orig_p","id.resp_h","id.resp_p","name","addl","notice","peer","source"
    ])
    weird_rows = tab.join([ts, UID_SENSOR, GW_IP, "43210", SENSOR_IP, "443",
        "large_resp_header", "resp header 4KB above threshold", "F", "zeek", "HTTP"])
    weird_log = weird_header + "\n" + weird_rows + "\n"

    return {
        "conn.log":   conn_log,
        "dns.log":    dns_log,
        "ssl.log":    ssl_log,
        "http.log":   http_log,
        "files.log":  files_log,
        "ssh.log":    ssh_log,
        "notice.log": notice_log,
        "weird.log":  weird_log,
    }


def update_configmap(data: dict) -> None:
    cm = {
        "apiVersion": "v1",
        "kind": "ConfigMap",
        "metadata": {"name": "zeek-test-logs", "namespace": NAMESPACE},
        "data": data,
    }
    cm_yaml = json.dumps(cm)
    cmd = f"echo '{cm_yaml}' | {KUBECTL} apply -f -"
    result = subprocess.run(
        ["ssh", "-i", SSH_KEY, "-o", "StrictHostKeyChecking=no", PAPERBACK, cmd],
        capture_output=True, text=True
    )
    if result.returncode != 0:
        raise RuntimeError(f"kubectl apply failed:\n{result.stderr}")
    print(f"  ConfigMap → {result.stdout.strip()}")


def restart_agent() -> None:
    cmd = f"{KUBECTL} rollout restart deployment/zeekflow-agent -n {NAMESPACE} && {KUBECTL} rollout status deployment/zeekflow-agent -n {NAMESPACE} --timeout=60s"
    result = subprocess.run(
        ["ssh", "-i", SSH_KEY, "-o", "StrictHostKeyChecking=no", PAPERBACK, cmd],
        capture_output=True, text=True
    )
    print(f"  Agent restart → {result.stdout.strip()}")
    if result.returncode != 0:
        print(f"  stderr: {result.stderr.strip()}")


if __name__ == "__main__":
    now = time.time()
    ts  = f"{now:.6f}"
    now_ns = int(now * 1e9)

    print(f"\nTrace ID  : {TRACE_ID}")
    print(f"frontend  span: {FRONTEND_SPAN}   traceparent: 00-{TRACE_ID}-{FRONTEND_SPAN}-01")
    print(f"api-gw    span: {APIGATEWAY_SPAN}   traceparent: 00-{TRACE_ID}-{APIGATEWAY_SPAN}-01")
    print(f"sensor    span: {SENSOR_SPAN}   traceparent: 00-{TRACE_ID}-{SENSOR_SPAN}-01")
    print(f"Timestamp : {ts}\n")

    print("1/3  Sending OTLP spans to Dynatrace...")
    send_otlp_spans(now_ns)

    print("2/3  Updating Zeek ConfigMap on paperback...")
    data = build_configmap(ts)
    update_configmap(data)

    print("3/3  Restarting zeekflow-agent...")
    restart_agent()

    print("\nDone. Wait ~30s then verify in Grail:")
    print(f'  fetch logs | filter zeek_log_type == "http" and trace_id == "{TRACE_ID}" | fields uid, host, uri, span_id')
    print(f'  fetch spans | filter trace.id == "{TRACE_ID}" | fields dt.service.name, span.id, span.name')
