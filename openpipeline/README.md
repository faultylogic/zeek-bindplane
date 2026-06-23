# Zeek OpenPipeline Configuration

## How to apply

### 1. Route logs into the `zeek_logs` member pipeline

In your **parent Logs pipeline** (the default pipeline or a custom one), add a routing processor:

```
Matcher:  isNotNull(zeek_log_type)
Pipeline: zeek_logs
```

### 2. Paste the Processing stage JSON

In the `zeek_logs` pipeline UI → toggle **JSON** → paste the contents of each stage section.

#### Processing stage — `processing.processors[]`
Copy the `processing.processors` array from `zeek_logs_pipeline.json`.

Key processors:
| ID | Matcher | What it does |
|----|---------|-------------|
| `proc_zeek_event_category` | `isNotNull(zeek_log_type)` | Maps log type → ECS event.category / event.type |
| `proc_zeek_conn_bytes` | `zeek_log_type == "conn"` | Computes network.bytes, network.direction |
| `proc_zeek_http_trace` | `zeek_log_type == "http" and trace_id != "-"` | Sets `dt.trace.id` / `dt.span.id` for APM linkage |
| `proc_zeek_http_status` | `zeek_log_type == "http"` | Derives loglevel from HTTP status code |
| `proc_zeek_dns_enrich` | `zeek_log_type == "dns"` | Sets dns.question.name, dns.response_code |
| `proc_zeek_ssl_enrich` | `zeek_log_type == "ssl"` | Sets tls.version, tls.cipher, zeek.tls.ja3 |
| `proc_zeek_ssh_direction` | `zeek_log_type == "ssh"` | Sets lateral movement flag |
| `proc_zeek_notice_severity` | `zeek_log_type == "notice" or "weird"` | Promotes to WARN severity |
| `proc_zeek_files_hashes` | `zeek_log_type == "files"` | Sets file.hash.* fields |

#### Smartscape Node stage — `smartscapeNodes.processors[]`

| ID | Matcher | Entity type | Identifier |
|----|---------|-------------|------------|
| `node_source_host` | `isNotNull(source.address)` | `custom:zeek_host` | source.address |
| `node_destination_host` | `isNotNull(destination.address)` | `custom:zeek_host` | destination.address |
| `node_dns_server` | `zeek_log_type == "dns"` | `custom:zeek_host` | destination.address |
| `node_http_service` | `zeek_log_type == "http" and isNotNull(host)` | `custom:zeek_service` | host header |

#### Smartscape Edge stage — `smartscapeEdges.processors[]`

| ID | Matcher | From → To | Relationship |
|----|---------|-----------|-------------|
| `edge_network_connection` | `zeek_log_type == "conn"` | zeek_host → zeek_host | CALLS |
| `edge_http_call` | `zeek_log_type == "http"` | zeek_host → zeek_service | CALLS |
| `edge_dns_query` | `zeek_log_type == "dns"` | zeek_host → zeek_host | CALLS |
| `edge_ssh_lateral` | `zeek_log_type == "ssh"` | zeek_host → zeek_host | CALLS |
| `edge_file_transfer` | `zeek_log_type == "files"` | zeek_host → zeek_host | CALLS |

### 3. Verify in Grail

After logs flow through the enriched pipeline:

```dql
// Verify event categories set
fetch logs
| filter isNotNull(zeek_log_type)
| summarize count(), by: {zeek_log_type, event.category, event.type}

// Verify trace correlation
fetch logs
| filter zeek_log_type == "http" and isNotNull(dt.trace.id)
| fields timestamp, uid, host, uri, dt.trace.id, dt.span.id

// Verify Smartscape nodes created
fetch dt.entity.custom:zeek_host
| fields entity.name, ip_address, is_local

// Verify Smartscape edges
fetch dt.topology.relationship
| filter relationship == "CALLS" and sourceEntityType == "custom:zeek_host"
| limit 20
```

### 4. Required Smartscape scopes in app.config.json

The traces-flow app already has `storage:smartscape:read`. Add:

```json
{ "name": "storage:logs:read",      "comment": "Read Zeek enriched logs" },
{ "name": "topology:read",          "comment": "Read Zeek topology nodes/edges" }
```

---

## traces-flow Zeek Integration

Files in `traces-flow-zeek/`:

| File | Purpose |
|------|---------|
| `components/ZeekNetworkHops.tsx` | Main visualization — DNS→TCP→TLS→HTTP→File timeline |
| `components/ZeekTracePanel.tsx` | Wrapper panel with close button, drop into TracesFlow.tsx |
| `PATCH_TracesFlow.md` | Step-by-step diff to apply to the existing traces-flow pages |

### How correlation works

```
APM Trace (traces-flow Sankey)
    └─ User clicks a trace
    └─ traceId + root spanId extracted
    └─ ZeekNetworkHops queries:
         1. fetch logs | filter zeek_log_type=="http" and span_id == "${spanId}"
            → gets Zeek uid (connection ID)
         2. fetch logs | filter isNotNull(zeek_log_type) and uid == "${uid}"
            → gets conn + ssl + http + files for that TCP connection
         3. fetch logs | filter zeek_log_type=="dns" and source.address == "${srcIp}"
            → gets DNS lookup that preceded the connection
         4. fetch logs | filter zeek_log_type in ("notice","weird") and source.address == "${srcIp}"
            → gets any security alerts during the session
    └─ Renders: [DNS] → [TCP/conn] → [TLS/ssl] → [HTTP*] → [File]
                                                      ↑ highlighted — carries the traceparent
```
