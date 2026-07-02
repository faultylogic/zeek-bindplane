#!/usr/bin/env python3
"""
E-commerce checkout flow simulation — 8 microservices + 11 network hops.

  External Client (203.0.113.50)           [Internet]
    └─HTTPS──> Edge LB (10.0.1.10)         [DMZ]
                └─HTTPS──> API Gateway (10.0.2.10)   [App Tier]
                            ├─HTTPS──> Auth Service (10.0.2.20)
                            │           └─TCP──> Redis Cache (10.0.3.10)    [Data Tier]
                            └─HTTPS──> Order Service (10.0.2.30)
                                        ├─HTTPS──> Product Service (10.0.2.40)
                                        │           └─TCP──> PostgreSQL (10.0.3.20)
                                        ├─HTTPS──> Inventory Service (10.0.2.50)
                                        │           └─TCP──> PostgreSQL (10.0.3.20)
                                        └─HTTPS──> Notification Svc (10.0.2.60)
                                                    └─TCP──> SMTP Relay (10.0.3.30)

Re-runnable: Zeek log timestamps always reflect the time the script is launched.
Fixed trace/span IDs so Dynatrace DQL can always correlate APM ↔ Zeek.

Usage:
    DT_API_TOKEN=dt0c01.xxx... python3 simulate_complex_flow.py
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

# ── Config ───────────────────────────────────────────────────────────────────────
DT_ENDPOINT = os.environ.get("DT_ENDPOINT", "https://kgu1516h.sprint.dynatracelabs.com/api/v2/otlp/v1/traces")
API_TOKEN   = os.environ.get("DT_API_TOKEN", "<your-dt-api-token>")
ZEEK_HOST   = os.environ.get("ZEEK_HOST", "")          # leave blank to run kubectl locally
SSH_KEY     = os.environ.get("ZEEK_SSH_KEY", "")
KUBECTL     = os.environ.get("KUBECTL_PATH", "/home/linuxbrew/.linuxbrew/bin/kubectl")
NAMESPACE   = os.environ.get("ZEEK_NAMESPACE", "bindplane-agent")

# ── Trace ────────────────────────────────────────────────────────────────────────
TRACE_ID = "d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9"

# Span IDs — 16 hex chars (8 bytes) each, fixed for stable DQL correlation
S_BROWSER       = "0100000000000001"  # frontend-browser → edge-lb  (root)
S_EDGELB_SRV    = "0200000000000002"  # edge-lb SERVER
S_EDGELB_CLIENT = "0300000000000003"  # edge-lb → api-gateway
S_APIGW_SRV     = "0400000000000004"  # api-gateway SERVER
S_APIGW_AUTH    = "0500000000000005"  # api-gateway → auth-service
S_AUTH_SRV      = "0600000000000006"  # auth-service SERVER
S_AUTH_REDIS    = "0700000000000007"  # auth-service → redis
S_APIGW_ORDER   = "0800000000000008"  # api-gateway → order-service
S_ORDER_SRV     = "0900000000000009"  # order-service SERVER
S_ORDER_PROD    = "0a0000000000000a"  # order-service → product-service
S_PROD_SRV      = "0b0000000000000b"  # product-service SERVER
S_PROD_PG       = "0c0000000000000c"  # product-service → postgres
S_ORDER_INV     = "0d0000000000000d"  # order-service → inventory-service
S_INV_SRV       = "0e0000000000000e"  # inventory-service SERVER
S_INV_PG        = "0f0000000000000f"  # inventory-service → postgres
S_ORDER_NOTIFY  = "1000000000000010"  # order-service → notification-service
S_NOTIFY_SRV    = "1100000000000011"  # notification-service SERVER
S_NOTIFY_SMTP   = "1200000000000012"  # notification-service → smtp-relay

# ── IPs ──────────────────────────────────────────────────────────────────────────
EXT_IP      = "203.0.113.50"   # External client     [Internet]
EDGE_LB_IP  = "10.0.1.10"     # Edge Load Balancer  [DMZ]
APIGW_IP    = "10.0.2.10"     # API Gateway         [App Tier]
AUTH_IP     = "10.0.2.20"     # Auth Service
ORDER_IP    = "10.0.2.30"     # Order Service
PRODUCT_IP  = "10.0.2.40"     # Product Service
INV_IP      = "10.0.2.50"     # Inventory Service
NOTIFY_IP   = "10.0.2.60"     # Notification Service
REDIS_IP    = "10.0.3.10"     # Redis Cache         [Data Tier]
POSTGRES_IP = "10.0.3.20"     # PostgreSQL
SMTP_IP     = "10.0.3.30"     # SMTP Relay
DNS_IP      = "10.0.0.1"      # Internal DNS

# ── Zeek UIDs — one per TCP connection ───────────────────────────────────────────
UID_EXT_LB       = "Cext2LBaB1cD2eF3gH"
UID_LB_GW        = "ClbToGW4iJ5kL6mN7oP"
UID_GW_AUTH      = "CgwToAuth8qR9sT0uV1w"
UID_AUTH_REDIS   = "CauthRedisX2yZ3aB4cD"
UID_GW_ORDER     = "CgwToOrder5eF6gH7iJ8k"
UID_ORDER_PROD   = "CordToProdL9mN0oP1qR"
UID_PROD_PG      = "CprodToPg2sT3uV4wX5y"
UID_ORDER_INV    = "CordToInvZ6aB7cD8eF9g"
UID_INV_PG       = "CinvToPgH0iJ1kL2mN3o"
UID_ORDER_NOTIFY = "CordToNotP4qR5sT6uV7w"
UID_NOTIFY_SMTP  = "CnotToSMTP8xY9zA0bC1d"


# ── Protobuf helpers ─────────────────────────────────────────────────────────────

def _varint(v: int) -> bytes:
    r = b""
    while True:
        b = v & 0x7F; v >>= 7
        r += bytes([b | (0x80 if v else 0)])
        if not v:
            break
    return r

def _tag(fn: int, wt: int) -> bytes: return _varint((fn << 3) | wt)
def _ld(d: bytes) -> bytes:          return _varint(len(d)) + d
def _bf(fn: int, b: bytes) -> bytes: return _tag(fn, 2) + _ld(b)
def _vf(fn: int, v: int) -> bytes:   return _tag(fn, 0) + _varint(v)
def _f64(fn: int, v: int) -> bytes:  return _tag(fn, 1) + struct.pack("<Q", v)

def _kv(k: str, v: str) -> bytes:
    any_val = _tag(1, 2) + _ld(v.encode())
    return _tag(1, 2) + _ld(k.encode()) + _tag(2, 2) + _ld(any_val)

def _span(tid: bytes, sid: bytes, parent: Optional[bytes],
          name: str, kind: int, t0: int, t1: int, attrs: dict) -> bytes:
    s = _bf(1, tid) + _bf(2, sid)
    if parent:
        s += _bf(4, parent)
    s += _tag(5, 2) + _ld(name.encode()) + _vf(6, kind) + _f64(7, t0) + _f64(8, t1)
    for k, v in attrs.items():
        s += _tag(9, 2) + _ld(_kv(k, v))
    return s

def _resource_spans(service: str, version: str, ip: str, spans: list) -> bytes:
    kvs = [
        _kv("service.name",       service),
        _kv("service.version",    version),
        _kv("k8s.namespace.name", "ecommerce"),
        _kv("net.host.ip",        ip),
    ]
    resource    = _tag(1, 2) + _ld(b"".join(_tag(1, 2) + _ld(a) for a in kvs))
    scope_spans = _tag(2, 2) + _ld(b"".join(_tag(2, 2) + _ld(s) for s in spans))
    return _tag(1, 2) + _ld(resource + scope_spans)


# ── OTLP span sender ─────────────────────────────────────────────────────────────

def send_otlp_spans(now_ns: int) -> None:
    tid = bytes.fromhex(TRACE_ID)
    def s(x): return bytes.fromhex(x)
    T = now_ns

    payload = (
        # frontend-browser — root CLIENT span
        _resource_spans("frontend-browser", "1.0.0", EXT_IP, [
            _span(tid, s(S_BROWSER), None,
                  "POST /api/checkout", 3, T, T + 855_000_000,
                  {"http.method": "POST",
                   "http.url": "https://shop.example.com/api/checkout",
                   "http.status_code": "200",
                   "net.peer.name": "edge-lb.example.com",
                   "net.peer.ip": EDGE_LB_IP}),
        ]) +
        # edge-lb — reverse proxy in DMZ
        _resource_spans("edge-lb", "2.1.0", EDGE_LB_IP, [
            _span(tid, s(S_EDGELB_SRV), s(S_BROWSER),
                  "POST /api/checkout", 2, T + 5_000_000, T + 850_000_000,
                  {"http.method": "POST", "http.status_code": "200",
                   "net.host.ip": EDGE_LB_IP}),
            _span(tid, s(S_EDGELB_CLIENT), s(S_EDGELB_SRV),
                  "POST /api/checkout", 3, T + 8_000_000, T + 847_000_000,
                  {"http.method": "POST",
                   "http.url": "https://api-gateway.internal/api/checkout",
                   "net.peer.name": "api-gateway.internal",
                   "net.peer.ip": APIGW_IP}),
        ]) +
        # api-gateway — fan-out to auth + order
        _resource_spans("api-gateway", "3.2.1", APIGW_IP, [
            _span(tid, s(S_APIGW_SRV), s(S_EDGELB_CLIENT),
                  "POST /api/checkout", 2, T + 12_000_000, T + 843_000_000,
                  {"http.method": "POST", "http.status_code": "200",
                   "net.host.ip": APIGW_IP}),
            _span(tid, s(S_APIGW_AUTH), s(S_APIGW_SRV),
                  "POST /auth/validate", 3, T + 15_000_000, T + 118_000_000,
                  {"http.method": "POST",
                   "http.url": "https://auth-service.internal/auth/validate",
                   "net.peer.name": "auth-service.internal",
                   "net.peer.ip": AUTH_IP}),
            _span(tid, s(S_APIGW_ORDER), s(S_APIGW_SRV),
                  "POST /orders", 3, T + 122_000_000, T + 838_000_000,
                  {"http.method": "POST",
                   "http.url": "https://order-service.internal/orders",
                   "net.peer.name": "order-service.internal",
                   "net.peer.ip": ORDER_IP}),
        ]) +
        # auth-service — validates JWT + checks Redis session cache
        _resource_spans("auth-service", "1.5.0", AUTH_IP, [
            _span(tid, s(S_AUTH_SRV), s(S_APIGW_AUTH),
                  "POST /auth/validate", 2, T + 18_000_000, T + 115_000_000,
                  {"http.method": "POST", "http.status_code": "200",
                   "net.host.ip": AUTH_IP}),
            _span(tid, s(S_AUTH_REDIS), s(S_AUTH_SRV),
                  "GET session:{user_id}", 3, T + 22_000_000, T + 88_000_000,
                  {"db.system": "redis",
                   "db.statement": "GET session:usr_8f2a9c1d",
                   "net.peer.ip": REDIS_IP, "net.peer.port": "6379",
                   "db.row_count": "1"}),
        ]) +
        # order-service — orchestrates product + inventory + notification
        _resource_spans("order-service", "2.4.0", ORDER_IP, [
            _span(tid, s(S_ORDER_SRV), s(S_APIGW_ORDER),
                  "POST /orders", 2, T + 125_000_000, T + 835_000_000,
                  {"http.method": "POST", "http.status_code": "201",
                   "net.host.ip": ORDER_IP}),
            _span(tid, s(S_ORDER_PROD), s(S_ORDER_SRV),
                  "GET /products/SKU-98421", 3, T + 128_000_000, T + 455_000_000,
                  {"http.method": "GET",
                   "http.url": "https://product-service.internal/products/SKU-98421",
                   "net.peer.ip": PRODUCT_IP}),
            _span(tid, s(S_ORDER_INV), s(S_ORDER_SRV),
                  "PUT /inventory/reserve", 3, T + 462_000_000, T + 625_000_000,
                  {"http.method": "PUT",
                   "http.url": "https://inventory-service.internal/inventory/reserve",
                   "net.peer.ip": INV_IP}),
            _span(tid, s(S_ORDER_NOTIFY), s(S_ORDER_SRV),
                  "POST /notifications/send", 3, T + 632_000_000, T + 782_000_000,
                  {"http.method": "POST",
                   "http.url": "https://notification-service.internal/notifications/send",
                   "net.peer.ip": NOTIFY_IP}),
        ]) +
        # product-service — catalog DB lookup
        _resource_spans("product-service", "1.9.1", PRODUCT_IP, [
            _span(tid, s(S_PROD_SRV), s(S_ORDER_PROD),
                  "GET /products/{sku}", 2, T + 131_000_000, T + 452_000_000,
                  {"http.method": "GET", "http.status_code": "200",
                   "net.host.ip": PRODUCT_IP}),
            _span(tid, s(S_PROD_PG), s(S_PROD_SRV),
                  "SELECT products WHERE sku=$1", 3, T + 134_000_000, T + 446_000_000,
                  {"db.system": "postgresql", "db.name": "catalog",
                   "db.statement": "SELECT id,name,price,description,image_url FROM products WHERE sku=$1 AND active=true",
                   "net.peer.ip": POSTGRES_IP, "net.peer.port": "5432",
                   "db.row_count": "1"}),
        ]) +
        # inventory-service — reserve stock in DB
        _resource_spans("inventory-service", "1.3.2", INV_IP, [
            _span(tid, s(S_INV_SRV), s(S_ORDER_INV),
                  "PUT /inventory/reserve", 2, T + 465_000_000, T + 622_000_000,
                  {"http.method": "PUT", "http.status_code": "200",
                   "net.host.ip": INV_IP}),
            _span(tid, s(S_INV_PG), s(S_INV_SRV),
                  "UPDATE inventory SET reserved=reserved+1 WHERE sku=$1", 3,
                  T + 468_000_000, T + 615_000_000,
                  {"db.system": "postgresql", "db.name": "inventory",
                   "db.statement": "UPDATE inventory SET reserved=reserved+1, updated_at=NOW() WHERE sku=$1 AND (total-reserved)>0 RETURNING id",
                   "net.peer.ip": POSTGRES_IP, "net.peer.port": "5432",
                   "db.rows_affected": "1"}),
        ]) +
        # notification-service — send order confirmation via SMTP
        _resource_spans("notification-service", "1.2.0", NOTIFY_IP, [
            _span(tid, s(S_NOTIFY_SRV), s(S_ORDER_NOTIFY),
                  "POST /notifications/send", 2, T + 635_000_000, T + 779_000_000,
                  {"http.method": "POST", "http.status_code": "202",
                   "net.host.ip": NOTIFY_IP}),
            _span(tid, s(S_NOTIFY_SMTP), s(S_NOTIFY_SRV),
                  "SMTP send order-confirmation", 3, T + 638_000_000, T + 772_000_000,
                  {"net.peer.ip": SMTP_IP, "net.peer.port": "587",
                   "messaging.system": "smtp",
                   "messaging.destination": "customer@example.com",
                   "messaging.operation": "send"}),
        ])
    )

    req = urllib.request.Request(
        DT_ENDPOINT, data=payload,
        headers={"Authorization": f"Api-Token {API_TOKEN}",
                 "Content-Type": "application/x-protobuf"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=15) as resp:
        print(f"  OTLP → HTTP {resp.status} ({len(payload)} bytes, 18 spans)")


# ── Zeek log builder ─────────────────────────────────────────────────────────────

def tp(span_id: str) -> str:
    return f"00-{TRACE_ID}-{span_id}-01"


def build_configmap(ts: str) -> dict:
    """Return ConfigMap data dict with all Zeek logs timestamped at ts (Unix float string)."""
    tab = "\t"

    def conn_row(uid, orig, orig_p, resp, resp_p, proto, service, dur, ob, rb, po, pr):
        return tab.join([
            ts, uid, orig, orig_p, resp, resp_p, proto, service,
            dur, ob, rb, "SF", "T", "T", "0", "ShADadFf",
            po, str(int(ob) + int(po) * 60),
            pr, str(int(rb) + int(pr) * 60), "-",
        ])

    def ssl_row(uid, orig, orig_p, resp, resp_p, sni, ja3):
        return tab.join([
            ts, uid, orig, orig_p, resp, resp_p,
            "TLSv13", "TLS_AES_256_GCM_SHA384", "x25519", sni,
            "F", "-", "h2", "T",
            f"Fcert{uid[:8]}001", "-",
            f"CN={sni},O=Example Corp", "CN=internal-ca", "-", "-",
            ja3, f"s{ja3[1:]}", "ok",
        ])

    def http_row(uid, orig, orig_p, resp, resp_p, method, host, uri, ua,
                 req_b, resp_b, status, fuid, span_id):
        status_msg = {"200": "OK", "201": "Created", "202": "Accepted"}.get(status, "OK")
        return tab.join([
            ts, uid, orig, orig_p, resp, resp_p,
            "1", method, host, uri, "-", "1.1", ua, "-",
            req_b, resp_b, status, status_msg, "-", "-", "(empty)",
            "-", "-", "-", "-", "-", "-",
            fuid, "-", "application/json",
            tp(span_id), TRACE_ID, span_id, "-",
        ])

    def dns_row(uid, orig, query, answer):
        return tab.join([
            ts, uid, orig, "53421", DNS_IP, "53", "udp",
            str(abs(hash(uid)) % 60000), "0.001823",
            query, "1", "C_INTERNET", "1", "A", "0", "NOERROR",
            "F", "F", "T", "T", "0", answer, "30.000000", "F",
        ])

    # ── conn.log — all 11 TCP connections ─────────────────────────────────────
    conn_hdr = (
        "#separator \\x09\n#set_separator\t,\n#empty_field\t(empty)\n"
        "#unset_field\t-\n#path\tconn\n#fields\t" + tab.join([
            "ts", "uid", "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p",
            "proto", "service", "duration", "orig_bytes", "resp_bytes",
            "conn_state", "local_orig", "local_resp", "missed_bytes", "history",
            "orig_pkts", "orig_ip_bytes", "resp_pkts", "resp_ip_bytes", "tunnel_parents",
        ])
    )
    conn_rows = [
        conn_row(UID_EXT_LB,       EXT_IP,     "58432", EDGE_LB_IP,  "443",  "tcp", "http,ssl",   "0.855000", "4320",  "28160", "18", "42"),
        conn_row(UID_LB_GW,        EDGE_LB_IP, "47123", APIGW_IP,    "443",  "tcp", "http,ssl",   "0.839000", "3840",  "24576", "16", "38"),
        conn_row(UID_GW_AUTH,      APIGW_IP,   "51234", AUTH_IP,     "443",  "tcp", "http,ssl",   "0.097000", "1024",   "2048",  "6",  "8"),
        conn_row(UID_AUTH_REDIS,   AUTH_IP,    "42567", REDIS_IP,    "6379", "tcp", "redis",      "0.066000",  "128",    "256",   "3",  "4"),
        conn_row(UID_GW_ORDER,     APIGW_IP,   "51235", ORDER_IP,    "443",  "tcp", "http,ssl",   "0.716000", "2048",  "12288", "12", "22"),
        conn_row(UID_ORDER_PROD,   ORDER_IP,   "43210", PRODUCT_IP,  "443",  "tcp", "http,ssl",   "0.327000",  "512",   "8192",  "8", "16"),
        conn_row(UID_PROD_PG,      PRODUCT_IP, "45678", POSTGRES_IP, "5432", "tcp", "postgresql", "0.312000", "2048",   "4096",  "8", "12"),
        conn_row(UID_ORDER_INV,    ORDER_IP,   "43211", INV_IP,      "443",  "tcp", "http,ssl",   "0.163000",  "512",   "2048",  "6", "10"),
        conn_row(UID_INV_PG,       INV_IP,     "46789", POSTGRES_IP, "5432", "tcp", "postgresql", "0.147000", "1024",   "2048",  "6",  "8"),
        conn_row(UID_ORDER_NOTIFY, ORDER_IP,   "43212", NOTIFY_IP,   "443",  "tcp", "http,ssl",   "0.150000", "1024",    "512",  "6",  "8"),
        conn_row(UID_NOTIFY_SMTP,  NOTIFY_IP,  "47890", SMTP_IP,     "587",  "tcp", "smtp",       "0.134000", "4096",   "1024", "10",  "6"),
    ]
    conn_log = conn_hdr + "\n" + "\n".join(conn_rows) + "\n"

    # ── ssl.log — 7 HTTPS connections (not Redis/PG/SMTP which are raw TCP) ──
    ssl_hdr = (
        "#separator \\x09\n#set_separator\t,\n#empty_field\t(empty)\n"
        "#unset_field\t-\n#path\tssl\n#fields\t" + tab.join([
            "ts", "uid", "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p",
            "version", "cipher", "curve", "server_name", "resumed", "last_alert",
            "next_protocol", "established", "cert_chain_fuids",
            "client_cert_chain_fuids", "subject", "issuer",
            "client_subject", "client_issuer", "ja3", "ja3s", "validation_status",
        ])
    )
    ssl_rows = [
        ssl_row(UID_EXT_LB,       EXT_IP,    "58432", EDGE_LB_IP, "443", "edge-lb.example.com",            "a1b2c3d4e5f60001"),
        ssl_row(UID_LB_GW,        EDGE_LB_IP,"47123", APIGW_IP,   "443", "api-gateway.internal",           "b2c3d4e5f6a70002"),
        ssl_row(UID_GW_AUTH,      APIGW_IP,  "51234", AUTH_IP,    "443", "auth-service.internal",          "c3d4e5f6a7b80003"),
        ssl_row(UID_GW_ORDER,     APIGW_IP,  "51235", ORDER_IP,   "443", "order-service.internal",         "d4e5f6a7b8c90004"),
        ssl_row(UID_ORDER_PROD,   ORDER_IP,  "43210", PRODUCT_IP, "443", "product-service.internal",       "e5f6a7b8c9d00005"),
        ssl_row(UID_ORDER_INV,    ORDER_IP,  "43211", INV_IP,     "443", "inventory-service.internal",     "f6a7b8c9d0e10006"),
        ssl_row(UID_ORDER_NOTIFY, ORDER_IP,  "43212", NOTIFY_IP,  "443", "notification-service.internal",  "a7b8c9d0e1f20007"),
    ]
    ssl_log = ssl_hdr + "\n" + "\n".join(ssl_rows) + "\n"

    # ── http.log — 7 HTTP connections with W3C traceparent headers ────────────
    http_hdr = (
        "#separator \\x09\n#set_separator\t,\n#empty_field\t(empty)\n"
        "#unset_field\t-\n#path\thttp\n#fields\t" + tab.join([
            "ts", "uid", "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p",
            "trans_depth", "method", "host", "uri", "referrer", "version",
            "user_agent", "origin", "request_body_len", "response_body_len",
            "status_code", "status_msg", "info_code", "info_msg", "tags",
            "username", "password", "proxied", "orig_fuids", "orig_filenames",
            "orig_mime_types", "resp_fuids", "resp_filenames", "resp_mime_types",
            "traceparent", "trace_id", "span_id", "tracestate",
        ])
    )
    http_rows = [
        http_row(UID_EXT_LB,       EXT_IP,    "58432", EDGE_LB_IP, "443", "POST", "edge-lb.example.com",            "/api/checkout",        "Mozilla/5.0 CheckoutApp/3.0", "1024", "8192", "200", "FrespBodyLB001",     S_BROWSER),
        http_row(UID_LB_GW,        EDGE_LB_IP,"47123", APIGW_IP,   "443", "POST", "api-gateway.internal",           "/api/checkout",        "edge-lb/2.1.0",               "1024", "8192", "200", "FrespBodyGW001",     S_EDGELB_CLIENT),
        http_row(UID_GW_AUTH,      APIGW_IP,  "51234", AUTH_IP,    "443", "POST", "auth-service.internal",          "/auth/validate",       "api-gateway/3.2.1",            "256",  "512", "200", "FrespBodyAuth001",   S_APIGW_AUTH),
        http_row(UID_GW_ORDER,     APIGW_IP,  "51235", ORDER_IP,   "443", "POST", "order-service.internal",         "/orders",              "api-gateway/3.2.1",           "2048", "4096", "201", "FrespBodyOrder001",  S_APIGW_ORDER),
        http_row(UID_ORDER_PROD,   ORDER_IP,  "43210", PRODUCT_IP, "443", "GET",  "product-service.internal",       "/products/SKU-98421",  "order-service/2.4.0",            "0", "6144", "200", "FrespBodyProd001",   S_ORDER_PROD),
        http_row(UID_ORDER_INV,    ORDER_IP,  "43211", INV_IP,     "443", "PUT",  "inventory-service.internal",     "/inventory/reserve",   "order-service/2.4.0",          "256",  "512", "200", "FrespBodyInv001",    S_ORDER_INV),
        http_row(UID_ORDER_NOTIFY, ORDER_IP,  "43212", NOTIFY_IP,  "443", "POST", "notification-service.internal",  "/notifications/send",  "order-service/2.4.0",          "512",  "256", "202", "FrespBodyNotify001", S_ORDER_NOTIFY),
    ]
    http_log = http_hdr + "\n" + "\n".join(http_rows) + "\n"

    # ── dns.log — 6 DNS lookups (internal service discovery) ─────────────────
    dns_hdr = (
        "#separator \\x09\n#set_separator\t,\n#empty_field\t(empty)\n"
        "#unset_field\t-\n#path\tdns\n#fields\t" + tab.join([
            "ts", "uid", "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p",
            "proto", "trans_id", "rtt", "query", "qclass", "qclass_name",
            "qtype", "qtype_name", "rcode", "rcode_name",
            "AA", "TC", "RD", "RA", "Z", "answers", "TTLs", "rejected",
        ])
    )
    dns_rows = [
        dns_row("CdnsExt001",  EXT_IP,   "edge-lb.example.com",            EDGE_LB_IP),
        dns_row("CdnsGWAuth",  APIGW_IP, "auth-service.internal",          AUTH_IP),
        dns_row("CdnsGWOrder", APIGW_IP, "order-service.internal",         ORDER_IP),
        dns_row("CdnsOrdProd", ORDER_IP, "product-service.internal",       PRODUCT_IP),
        dns_row("CdnsOrdInv",  ORDER_IP, "inventory-service.internal",     INV_IP),
        dns_row("CdnsOrdNoti", ORDER_IP, "notification-service.internal",  NOTIFY_IP),
    ]
    dns_log = dns_hdr + "\n" + "\n".join(dns_rows) + "\n"

    # ── files.log — HTTP response bodies extracted by Zeek ───────────────────
    files_hdr = (
        "#separator \\x09\n#set_separator\t,\n#empty_field\t(empty)\n"
        "#unset_field\t-\n#path\tfiles\n#fields\t" + tab.join([
            "ts", "fuid", "uid", "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p",
            "source", "depth", "analyzers", "mime_type", "filename", "duration",
            "local_orig", "is_orig", "seen_bytes", "total_bytes", "missing_bytes",
            "overflow_bytes", "timedout", "parent_fuid",
            "md5", "sha1", "sha256", "extracted", "extracted_cutoff", "extracted_size",
        ])
    )
    files_rows = [
        tab.join([ts, "FrespBodyLB001",     UID_EXT_LB,     EXT_IP,    "58432", EDGE_LB_IP, "443", "HTTP", "0", "MD5,SHA1", "application/json", "-", "0.001", "F", "F", "8192", "8192", "0", "0", "F", "-", "a1b2c3d4e5f6a7b801", "sha1lb001ecd", "sha256lb001ecd", "-", "F", "0"]),
        tab.join([ts, "FrespBodyGW001",     UID_LB_GW,      EDGE_LB_IP,"47123", APIGW_IP,   "443", "HTTP", "0", "MD5,SHA1", "application/json", "-", "0.001", "F", "F", "8192", "8192", "0", "0", "F", "-", "b2c3d4e5f6a7b8c802", "sha1gw001ecd", "sha256gw001ecd", "-", "F", "0"]),
        tab.join([ts, "FrespBodyProd001",   UID_ORDER_PROD, ORDER_IP,  "43210", PRODUCT_IP, "443", "HTTP", "0", "MD5,SHA1", "application/json", "-", "0.001", "F", "F", "6144", "6144", "0", "0", "F", "-", "c3d4e5f6a7b8c9d803", "sha1pr001ecd", "sha256pr001ecd", "-", "F", "0"]),
    ]
    files_log = files_hdr + "\n" + "\n".join(files_rows) + "\n"

    # ── notice.log — security policy alerts ──────────────────────────────────
    notice_hdr = (
        "#separator \\x09\n#set_separator\t,\n#empty_field\t(empty)\n"
        "#unset_field\t-\n#path\tnotice\n#fields\t" + tab.join([
            "ts", "uid", "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p",
            "fuid", "file_mime_type", "file_desc", "proto", "note", "msg", "sub",
            "src", "dst", "p", "n", "peer_descr", "actions", "email_dest",
            "suppress_for", "remote_location.country_code", "remote_location.region",
            "remote_location.city", "remote_location.latitude", "remote_location.longitude",
        ])
    )
    notice_rows = [
        tab.join([
            ts, UID_EXT_LB, EXT_IP, "58432", EDGE_LB_IP, "443",
            "-", "-", "-", "tcp",
            "Policy::External_Connection",
            f"External client {EXT_IP} initiated checkout flow to edge-lb.example.com ({EDGE_LB_IP}:443)",
            "Internet to DMZ",
            EXT_IP, EDGE_LB_IP, "443", "-", "-",
            "Notice::ACTION_LOG", "(empty)", "3600.000000",
            "US", "CA", "San Francisco", "37.7749", "-122.4194",
        ]),
        tab.join([
            ts, UID_PROD_PG, PRODUCT_IP, "45678", POSTGRES_IP, "5432",
            "-", "-", "-", "tcp",
            "Policy::Slow_DB_Query",
            f"product-service ({PRODUCT_IP}) slow catalog query on {POSTGRES_IP}:5432 — 312ms (threshold 200ms)",
            "SELECT on products table",
            PRODUCT_IP, POSTGRES_IP, "5432", "-", "-",
            "Notice::ACTION_LOG", "(empty)", "3600.000000",
            "-", "-", "-", "-", "-",
        ]),
    ]
    notice_log = notice_hdr + "\n" + "\n".join(notice_rows) + "\n"

    # ── weird.log — protocol anomalies ────────────────────────────────────────
    weird_hdr = (
        "#separator \\x09\n#set_separator\t,\n#empty_field\t(empty)\n"
        "#unset_field\t-\n#path\tweird\n#fields\t" + tab.join([
            "ts", "uid", "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p",
            "name", "addl", "notice", "peer", "source",
        ])
    )
    weird_rows = [
        tab.join([
            ts, UID_GW_AUTH, APIGW_IP, "51234", AUTH_IP, "443",
            "HTTP_oversized_header_value",
            "Authorization header 8KB above normal threshold on /auth/validate",
            "F", "zeek", "HTTP",
        ]),
    ]
    weird_log = weird_hdr + "\n" + "\n".join(weird_rows) + "\n"

    return {
        "conn.log":   conn_log,
        "ssl.log":    ssl_log,
        "http.log":   http_log,
        "dns.log":    dns_log,
        "files.log":  files_log,
        "notice.log": notice_log,
        "weird.log":  weird_log,
    }


# ── Infrastructure helpers ───────────────────────────────────────────────────────

def _run(cmd: str) -> subprocess.CompletedProcess:
    """Run a shell command locally or via SSH depending on ZEEK_HOST."""
    if ZEEK_HOST:
        ssh = ["ssh", "-o", "StrictHostKeyChecking=no"]
        if SSH_KEY:
            ssh += ["-i", SSH_KEY]
        ssh.append(ZEEK_HOST)
        return subprocess.run(ssh + [cmd], capture_output=True, text=True)
    else:
        return subprocess.run(cmd, shell=True, capture_output=True, text=True)


def update_configmap(data: dict) -> None:
    cm = {
        "apiVersion": "v1",
        "kind": "ConfigMap",
        "metadata": {"name": "zeek-test-logs", "namespace": NAMESPACE},
        "data": data,
    }
    cm_b64 = base64.b64encode(json.dumps(cm).encode()).decode()
    result = _run(f"echo {cm_b64} | base64 -d | {KUBECTL} apply -f -")
    if result.returncode != 0:
        raise RuntimeError(f"kubectl apply failed:\n{result.stderr}")
    print(f"  ConfigMap → {result.stdout.strip()}")


def restart_agent() -> None:
    result = _run(
        f"{KUBECTL} rollout restart deployment/zeekflow-agent -n {NAMESPACE} && "
        f"{KUBECTL} rollout status deployment/zeekflow-agent -n {NAMESPACE} --timeout=60s"
    )
    print(f"  Agent restart → {result.stdout.strip()}")
    if result.returncode != 0:
        print(f"  stderr: {result.stderr.strip()}")


# ── Entry point ──────────────────────────────────────────────────────────────────

if __name__ == "__main__":
    now    = time.time()
    ts     = f"{now:.6f}"
    now_ns = int(now * 1e9)
    ts_fmt = time.strftime("%Y-%m-%d %H:%M:%S %Z", time.localtime(now))

    print("\n╔══════════════════════════════════════════════════════════════════╗")
    print("║  E-Commerce Checkout — Complex Multi-Hop Simulation              ║")
    print("╚══════════════════════════════════════════════════════════════════╝")
    print(f"\n  Trace ID   : {TRACE_ID}")
    print(f"  Root span  : {S_BROWSER}   ({tp(S_BROWSER)})")
    print(f"  Timestamp  : {ts}  ({ts_fmt})")
    print(f"\n  Services   : frontend-browser → edge-lb → api-gateway")
    print(f"                                           ├─ auth-service → redis:6379")
    print(f"                                           └─ order-service")
    print(f"                                               ├─ product-service → postgres:5432")
    print(f"                                               ├─ inventory-service → postgres:5432")
    print(f"                                               └─ notification-service → smtp:587")
    print(f"\n  Zeek UIDs  : {UID_EXT_LB} (ext→lb)")
    print(f"               {UID_LB_GW} (lb→gw)")
    print(f"               {UID_GW_AUTH} (gw→auth)")
    print(f"               ... + 8 more connections")

    print("\n1/3  Sending 18 OTLP spans to Dynatrace...")
    send_otlp_spans(now_ns)

    print("\n2/3  Updating Zeek ConfigMap on paperback (11 conns, 7 log types)...")
    data = build_configmap(ts)
    update_configmap(data)

    print("\n3/3  Restarting zeekflow-agent...")
    restart_agent()

    print("\n✓ Done. Wait ~30s then verify in Grail:\n")
    print(f"  Zeek HTTP logs:")
    print(f'    fetch logs | filter zeek_log_type == "http" and trace_id == "{TRACE_ID}"')
    print(f'    | fields uid, host, uri, span_id | sort timestamp asc\n')
    print(f"  APM spans:")
    print(f'    fetch spans | filter trace.id == "{TRACE_ID}"')
    print(f'    | fields dt.service.name, span.id, span.name | sort start_time asc\n')
    print(f"  In Traces Flow app:")
    print(f'    Select "frontend-browser" → click a Sankey path → expand any trace row')
