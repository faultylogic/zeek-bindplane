# zeek-bindplane

OpenTelemetry / BindPlane pipeline for ingesting Zeek NSM logs into Dynatrace via BindPlane OP.

## Log types covered

| Log | Description |
|-----|-------------|
| `conn.log` | Network connections (5-tuple, bytes, state) |
| `dns.log` | DNS queries and responses |
| `http.log` | HTTP transactions |
| `ssl.log` | TLS sessions + JA3/JA3S fingerprints |
| `x509.log` | Certificate details |
| `files.log` | Extracted files + hashes |
| `ssh.log` | SSH sessions + HASSH fingerprints |
| `ftp.log` | FTP commands |
| `smtp.log` | Email transactions |
| `dhcp.log` | DHCP leases |
| `ntp.log` | NTP packets |
| `rdp.log` | RDP sessions |
| `tunnel.log` | Encapsulation tunnels |
| `weird.log` | Protocol anomalies (→ WARN severity) |
| `notice.log` | Zeek policy alerts (→ WARN severity) |
| `pe.log` | Windows PE executables |
| `kerberos.log` | Kerberos AS/TGS requests |
| `ntlm.log` | NTLM authentication |
| `dce_rpc.log` | DCE/RPC calls |
| `ldap.log` | LDAP operations |
| `quic.log` | QUIC connections |
| `capture_loss.log` | Packet capture health |

## Architecture

```
Zeek sensor
  └─ /opt/zeek/logs/current/*.log  (TSV, tab-separated)
        │
        ▼
  otelcol-contrib  (otelcol/config.yaml)
    ├─ filelog receivers — one per log type
    │    ├─ filter: drop '#' header/comment lines
    │    ├─ csv_parser (tab delimiter) — maps columns to attributes
    │    └─ time_parser — parses Zeek epoch timestamps
    ├─ transform/zeek_semantic — maps to OTel semantic conventions
    │    source.address / destination.address / network.transport / etc.
    ├─ transform/zeek_*_enrich — per-log-type enrichment
    └─ batch + memory_limiter
        │
        ▼
  BindPlane OP  (http://192.168.1.190:4317)  ← same instance as drone-simulator
        │
        ▼
  Dynatrace
```

## JSON format

Enable JSON output on the Zeek sensor by adding to `/opt/zeek/share/zeek/site/local.zeek`:

```zeek
@load policy/tuning/json-logs
redef LogAscii::use_json = T;
```

By default Zeek writes JSON logs to the same path as TSV. To keep them separate (recommended so both formats can run simultaneously), configure Zeek to write JSON logs to a subdirectory:

```zeek
redef Log::default_rotation_dir = "/opt/zeek/logs/current/json";
```

The `filelog/zeek_json` receiver in `otelcol/config.yaml` reads from `/opt/zeek/logs/current/json/*.log`. It uses a single `json_parser` that picks up all fields automatically, then a `regex_parser` extracts the log type from the filename (`conn.log` → `zeek_log_type = conn`). All the same conditional OTTL enrichment transforms run — each only fires on its matching `zeek_log_type`.

## Key design decisions

**One receiver per log type** — Zeek TSV headers are fixed per file so we hardcode `csv_parser` headers. Avoids runtime header detection complexity and is much faster than regex-based parsing.

**Filter before parse** — The `filter` operator drops `#`-prefixed metadata lines before they hit the CSV parser. Zeek rotates logs and rewrites the header on each new file; the filter handles this transparently.

**Zeek unset sentinel** — Zeek uses `-` to represent null/unset fields. `replace_all_patterns(attributes, "value", "^-$", "")` normalizes these to empty strings so downstream queries don't accidentally treat `-` as a real value.

**Severity promotion** — `notice.log` and `weird.log` are set to `SEVERITY_NUMBER_WARN` so they surface in Dynatrace log anomaly detection without custom parsing rules.

## Usage

### Standalone OTel collector

```bash
# Install otelcol-contrib
# https://opentelemetry.io/docs/collector/installation/

# Validate config
./scripts/validate_config.sh

# Generate test logs
./scripts/generate_test_logs.sh
# Then update include paths in otelcol/config.yaml to /tmp/zeek-test-logs/

# Run
otelcol-contrib --config=otelcol/config.yaml
```

### BindPlane OP

```bash
bindplanectl apply -f bindplane/configuration.yaml
bindplanectl get configuration zeek-logs
```

## Tuning

| Parameter | Location | Default | Notes |
|-----------|----------|---------|-------|
| `send_batch_size` | `processors.batch` | 1000 | Increase for high-throughput sensors |
| `timeout` | `processors.batch` | 5s | Lower for lower latency |
| `limit_percentage` | `memory_limiter` | 75% | Protects collector from OOM |
| `queue_size` | `exporters.otlp.sending_queue` | 1000 | Increase if BindPlane is intermittently unreachable |
| Log path | `receivers.filelog.include` | `/opt/zeek/logs/current/*.log` | Update to match your Zeek install |

## Rotating logs

Zeek rotates logs hourly by default, archiving to `/opt/zeek/logs/YYYY-MM-DD/`. The `filelog` receiver's checkpoint mechanism tracks offsets per file, so rotated files are consumed to completion before being abandoned. No additional configuration needed.
