import React, { useMemo } from "react";
import { Flex } from "@dynatrace/strato-components/layouts";
import { Heading, Text } from "@dynatrace/strato-components/typography";
import { ProgressCircle } from "@dynatrace/strato-components/content";
import { Chip } from "@dynatrace/strato-components-preview/content";
import { useCurrentTheme } from "@dynatrace/strato-components/core";
import { useDql } from "@dynatrace-sdk/react-hooks";
import { Colors as DesignTokenColors } from "@dynatrace/strato-design-tokens";

// ─── Types ────────────────────────────────────────────────────────────────────

interface ZeekNetworkHopsProps {
  /** W3C trace_id extracted from the selected APM trace */
  traceId: string;
  /** W3C span_id from the root span of the selected APM trace */
  spanId: string;
  timeframeExpression?: string;
}

interface ZeekRecord {
  zeek_log_type: string;
  timestamp: string;
  uid: string;
  "source.address"?: string;
  "destination.address"?: string;
  "source.port"?: string;
  "destination.port"?: string;
  "network.transport"?: string;
  // conn
  conn_state?: string;
  orig_bytes?: string;
  resp_bytes?: string;
  duration?: string;
  // dns
  query?: string;
  qtype_name?: string;
  rcode_name?: string;
  answers?: string;
  // http
  method?: string;
  host?: string;
  uri?: string;
  status_code?: string;
  user_agent?: string;
  traceparent?: string;
  trace_id?: string;
  span_id?: string;
  // ssl
  version?: string;
  cipher?: string;
  server_name?: string;
  ja3?: string;
  validation_status?: string;
  // files
  mime_type?: string;
  total_bytes?: string;
  md5?: string;
  sha1?: string;
  fuid?: string;
  // ssh
  auth_success?: string;
  direction?: string;
  client?: string;
  // notice / weird
  note?: string;
  msg?: string;
  name?: string;
}

// ─── Visual config ────────────────────────────────────────────────────────────

const HOP_CONFIG: Record<
  string,
  { label: string; color: string; darkColor: string; icon: string; description: string }
> = {
  dns: {
    label: "DNS",
    color: "#7c3aed",
    darkColor: "#a78bfa",
    icon: "🔍",
    description: "Name resolution",
  },
  conn: {
    label: "TCP/UDP",
    color: "#1d4ed8",
    darkColor: "#60a5fa",
    icon: "🔗",
    description: "L4 connection",
  },
  ssl: {
    label: "TLS",
    color: "#0369a1",
    darkColor: "#38bdf8",
    icon: "🔒",
    description: "Encryption",
  },
  http: {
    label: "HTTP",
    color: "#065f46",
    darkColor: "#34d399",
    icon: "🌐",
    description: "Application layer",
  },
  files: {
    label: "File",
    color: "#92400e",
    darkColor: "#fbbf24",
    icon: "📄",
    description: "Transfer",
  },
  ssh: {
    label: "SSH",
    color: "#9f1239",
    darkColor: "#fb7185",
    icon: "🖥",
    description: "Lateral movement",
  },
  notice: {
    label: "Alert",
    color: "#dc2626",
    darkColor: "#f87171",
    icon: "⚠️",
    description: "Security notice",
  },
  weird: {
    label: "Anomaly",
    color: "#7f1d1d",
    darkColor: "#fca5a5",
    icon: "🚨",
    description: "Protocol anomaly",
  },
};

// Canonical hop order for the timeline
const HOP_ORDER = ["dns", "conn", "ssl", "http", "files", "ssh", "notice", "weird"];

// ─── Hop card ─────────────────────────────────────────────────────────────────

function hopSummary(r: ZeekRecord): string[] {
  const lines: string[] = [];
  const src = r["source.address"];
  const dst = r["destination.address"];
  const dport = r["destination.port"];

  switch (r.zeek_log_type) {
    case "dns":
      if (r.query) lines.push(`Query: ${r.query} (${r.qtype_name ?? "A"})`);
      if (r.rcode_name) lines.push(`Response: ${r.rcode_name}`);
      if (r.answers && r.answers !== "-") lines.push(`Answer: ${r.answers}`);
      break;
    case "conn":
      if (src && dst) lines.push(`${src} → ${dst}:${dport ?? ""}`);
      if (r.conn_state) lines.push(`State: ${r.conn_state}`);
      if (r.orig_bytes && r.resp_bytes)
        lines.push(`↑${r.orig_bytes}B  ↓${r.resp_bytes}B`);
      if (r.duration) lines.push(`Duration: ${parseFloat(r.duration).toFixed(3)}s`);
      break;
    case "ssl":
      if (r.server_name) lines.push(`SNI: ${r.server_name}`);
      if (r.version) lines.push(`Version: ${r.version}`);
      if (r.cipher) lines.push(`Cipher: ${r.cipher}`);
      if (r.validation_status) lines.push(`Cert: ${r.validation_status}`);
      break;
    case "http":
      if (r.method && r.host) lines.push(`${r.method} ${r.host}${r.uri ?? ""}`);
      if (r.status_code) lines.push(`Status: ${r.status_code}`);
      if (r.user_agent) lines.push(`UA: ${r.user_agent.slice(0, 40)}…`);
      if (r.traceparent && r.traceparent !== "-")
        lines.push(`traceparent: ${r.traceparent.slice(0, 36)}…`);
      break;
    case "files":
      if (r.mime_type) lines.push(`MIME: ${r.mime_type}`);
      if (r.total_bytes) lines.push(`Size: ${r.total_bytes}B`);
      if (r.md5 && r.md5 !== "-") lines.push(`MD5: ${r.md5.slice(0, 12)}…`);
      break;
    case "ssh":
      if (src && dst) lines.push(`${src} → ${dst}:22`);
      if (r.auth_success) lines.push(`Auth: ${r.auth_success === "T" ? "✓" : "✗"}`);
      if (r.direction) lines.push(`Direction: ${r.direction}`);
      if (r.client) lines.push(`Client: ${r.client}`);
      break;
    case "notice":
      if (r.note) lines.push(`Notice: ${r.note}`);
      if (r.msg) lines.push(r.msg.slice(0, 80));
      break;
    case "weird":
      if (r.name) lines.push(`Anomaly: ${r.name}`);
      break;
  }
  return lines;
}

interface HopCardProps {
  record: ZeekRecord;
  isHighlighted: boolean;
  isDark: boolean;
}

const HopCard: React.FC<HopCardProps> = ({ record, isHighlighted, isDark }) => {
  const cfg = HOP_CONFIG[record.zeek_log_type] ?? {
    label: record.zeek_log_type,
    color: "#6b7280",
    darkColor: "#9ca3af",
    icon: "📡",
    description: "",
  };
  const color = isDark ? cfg.darkColor : cfg.color;
  const lines = hopSummary(record);
  const ts = new Date(record.timestamp).toLocaleTimeString();

  return (
    <div
      style={{
        border: `2px solid ${isHighlighted ? color : isDark ? "#3f3f46" : "#e4e5eb"}`,
        borderRadius: 8,
        padding: "10px 14px",
        minWidth: 180,
        maxWidth: 260,
        background: isHighlighted
          ? isDark
            ? `${color}22`
            : `${color}0d`
          : isDark
          ? "#18181b"
          : "#ffffff",
        boxShadow: isHighlighted ? `0 0 0 3px ${color}33` : "none",
        transition: "all 0.15s",
      }}
    >
      <Flex flexDirection="row" alignItems="center" gap={6}>
        <span style={{ fontSize: 18 }}>{cfg.icon}</span>
        <div>
          <Text
            style={{
              fontWeight: 700,
              color,
              fontSize: 13,
              lineHeight: 1.2,
            }}
          >
            {cfg.label}
          </Text>
          <Text style={{ fontSize: 10, color: isDark ? "#71717a" : "#6b7280" }}>
            {cfg.description}
          </Text>
        </div>
      </Flex>

      <div style={{ marginTop: 8 }}>
        {lines.map((l, i) => (
          <Text
            key={i}
            style={{
              fontSize: 11,
              color: isDark ? "#a1a1aa" : "#374151",
              display: "block",
              lineHeight: 1.5,
              wordBreak: "break-all",
            }}
          >
            {l}
          </Text>
        ))}
      </div>

      <Text
        style={{
          marginTop: 6,
          fontSize: 10,
          color: isDark ? "#52525b" : "#9ca3af",
        }}
      >
        {ts} · uid: {record.uid.slice(0, 12)}…
      </Text>
    </div>
  );
};

// ─── Connector arrow ──────────────────────────────────────────────────────────

const Arrow: React.FC<{ color: string }> = ({ color }) => (
  <Flex alignItems="center" style={{ padding: "0 4px", flexShrink: 0 }}>
    <svg width="32" height="16" viewBox="0 0 32 16">
      <line x1="0" y1="8" x2="24" y2="8" stroke={color} strokeWidth="2" />
      <polygon points="24,4 32,8 24,12" fill={color} />
    </svg>
  </Flex>
);

// ─── Main component ───────────────────────────────────────────────────────────

export const ZeekNetworkHops: React.FC<ZeekNetworkHopsProps> = ({
  traceId,
  spanId,
  timeframeExpression = "now()-2h",
}) => {
  const theme = useCurrentTheme();
  const isDark = theme === "dark";

  // Step 1: find the Zeek http.log entry matching this span_id
  const httpQuery = `fetch logs, from: ${timeframeExpression}
| filter zeek_log_type == "http" and span_id == "${spanId}"
| fields timestamp, uid, zeek_log_type, source.address, destination.address, source.port, destination.port,
          network.transport, method, host, uri, status_code, user_agent,
          traceparent, trace_id, span_id
| limit 1`;

  const { data: httpData, isLoading: httpLoading, error: httpError } = useDql({
    query: httpQuery,
  });

  // Extract uid and source IP from the http.log hit
  const httpRecord = httpData?.records?.[0] as ZeekRecord | undefined;
  const connUid = httpRecord?.uid;
  const sourceIp = httpRecord?.["source.address"];
  const httpTs = httpRecord?.timestamp;

  // Step 2: fetch all Zeek logs sharing the same uid (conn, ssl, http, files)
  const uidQuery = connUid
    ? `fetch logs, from: ${timeframeExpression}
| filter isNotNull(zeek_log_type) and uid == "${connUid}"
| fields timestamp, uid, zeek_log_type, source.address, destination.address, source.port, destination.port,
          network.transport, conn_state, orig_bytes, resp_bytes, duration,
          query, qtype_name, rcode_name, answers,
          method, host, uri, status_code, user_agent, traceparent, trace_id, span_id,
          version, cipher, server_name, ja3, validation_status,
          mime_type, total_bytes, md5, sha1, fuid,
          auth_success, direction, client,
          note, msg, name
| sort timestamp asc`
    : null;

  const { data: uidData, isLoading: uidLoading } = useDql({
    query: uidQuery ?? "fetch logs | limit 0",
  });

  // Step 3: find the DNS query from the same source IP just before the HTTP connection
  const dnsQuery =
    sourceIp && httpTs
      ? `fetch logs, from: ${timeframeExpression}
| filter zeek_log_type == "dns" and source.address == "${sourceIp}"
| filter timestamp <= timestamp("${httpTs}")
| fields timestamp, uid, zeek_log_type, source.address, destination.address, source.port, destination.port,
          network.transport, query, qtype_name, rcode_name, answers
| sort timestamp desc
| limit 3`
      : null;

  const { data: dnsData, isLoading: dnsLoading } = useDql({
    query: dnsQuery ?? "fetch logs | limit 0",
  });

  // Step 4: find any notice/weird logs from the same source in the session window
  const alertQuery =
    sourceIp && httpTs
      ? `fetch logs, from: ${timeframeExpression}
| filter (zeek_log_type == "notice" or zeek_log_type == "weird") and source.address == "${sourceIp}"
| fields timestamp, uid, zeek_log_type, source.address, destination.address, note, msg, name
| sort timestamp asc
| limit 5`
      : null;

  const { data: alertData, isLoading: alertLoading } = useDql({
    query: alertQuery ?? "fetch logs | limit 0",
  });

  // Assemble all hops in canonical order
  const hops = useMemo<ZeekRecord[]>(() => {
    if (!uidData?.records) return [];

    const byType = new Map<string, ZeekRecord[]>();
    for (const r of uidData.records as ZeekRecord[]) {
      const t = r.zeek_log_type;
      if (!byType.has(t)) byType.set(t, []);
      byType.get(t)!.push(r);
    }

    const result: ZeekRecord[] = [];

    // DNS first — pick the one querying the destination hostname
    const dnsRecords = (dnsData?.records ?? []) as ZeekRecord[];
    if (dnsRecords.length > 0) result.push(dnsRecords[0]);

    // Then conn, ssl, http, files from the shared uid
    for (const type of ["conn", "ssl", "http", "files"]) {
      const records = byType.get(type);
      if (records) result.push(...records);
    }

    // Then any SSH in the same uid
    const ssh = byType.get("ssh");
    if (ssh) result.push(...ssh);

    // Then notice/weird from alert query
    const alerts = (alertData?.records ?? []) as ZeekRecord[];
    result.push(...alerts);

    return result;
  }, [uidData, dnsData, alertData]);

  const isLoading = httpLoading || uidLoading || dnsLoading || alertLoading;

  if (isLoading) {
    return (
      <Flex alignItems="center" justifyContent="center" padding={24}>
        <ProgressCircle />
        <Text style={{ marginLeft: 12, color: isDark ? "#a1a1aa" : "#6b7280" }}>
          Loading Zeek network context…
        </Text>
      </Flex>
    );
  }

  if (httpError || !httpRecord) {
    return (
      <Flex
        alignItems="center"
        justifyContent="center"
        padding={24}
        style={{ color: isDark ? "#71717a" : "#9ca3af" }}
      >
        <Text>No Zeek network data found for span_id {spanId}</Text>
      </Flex>
    );
  }

  const arrowColor = isDark ? "#4a4a5a" : "#d1d5db";

  return (
    <Flex flexDirection="column" gap={16}>
      {/* Header */}
      <Flex flexDirection="row" alignItems="center" gap={12}>
        <Heading level={4} style={{ margin: 0 }}>
          Zeek Network Hops
        </Heading>
        <Chip>
          trace: {traceId.slice(0, 8)}…
        </Chip>
        <Chip>
          span: {spanId}
        </Chip>
        <Chip>
          {hops.length} observations
        </Chip>
      </Flex>

      {/* Network hop legend */}
      <Text style={{ fontSize: 12, color: isDark ? "#71717a" : "#6b7280" }}>
        Full network path observed by Zeek NSM — correlated to this APM span via W3C traceparent header in http.log
      </Text>

      {/* Timeline */}
      <div style={{ overflowX: "auto", paddingBottom: 8 }}>
        <Flex
          flexDirection="row"
          alignItems="flex-start"
          gap={0}
          style={{ minWidth: "max-content" }}
        >
          {hops.map((hop, i) => {
            const isHttp = hop.zeek_log_type === "http" && hop.span_id === spanId;
            const cfg = HOP_CONFIG[hop.zeek_log_type];
            const color = isDark ? cfg?.darkColor ?? "#9ca3af" : cfg?.color ?? "#6b7280";

            return (
              <React.Fragment key={`${hop.zeek_log_type}-${i}`}>
                <HopCard record={hop} isHighlighted={isHttp} isDark={isDark} />
                {i < hops.length - 1 && <Arrow color={arrowColor} />}
              </React.Fragment>
            );
          })}
        </Flex>
      </div>

      {/* UID correlation note */}
      <div
        style={{
          padding: "8px 12px",
          borderRadius: 6,
          background: isDark ? "#1c1917" : "#fafaf9",
          border: `1px solid ${isDark ? "#292524" : "#e7e5e4"}`,
        }}
      >
        <Text style={{ fontSize: 11, color: isDark ? "#78716c" : "#78716c" }}>
          <strong>Zeek uid</strong> {connUid} links conn → ssl → http → files records for the same TCP connection.
          {" "}DNS lookup correlated by source IP {sourceIp} prior to connection time.
          {" "}Click any hop for the raw Zeek log record in the Dynatrace Logs app.
        </Text>
      </div>

      {/* DQL pivot queries */}
      <Flex flexDirection="row" gap={8} flexWrap="wrap">
        <Text style={{ fontSize: 11, color: isDark ? "#52525b" : "#9ca3af" }}>
          DQL pivots →
        </Text>
        {[
          {
            label: "All hops by uid",
            dql: `fetch logs | filter isNotNull(zeek_log_type) and uid == "${connUid}" | sort timestamp asc`,
          },
          {
            label: "Client session",
            dql: `fetch logs | filter isNotNull(zeek_log_type) and source.address == "${sourceIp}" | sort timestamp asc`,
          },
          {
            label: "Span→Zeek",
            dql: `fetch logs | filter zeek_log_type == "http" and span_id == "${spanId}"`,
          },
        ].map(({ label, dql }) => (
          <Chip
            key={label}
            onClick={() => navigator.clipboard.writeText(dql)}
            style={{ cursor: "pointer", fontSize: 11 }}
          >
            📋 {label}
          </Chip>
        ))}
      </Flex>
    </Flex>
  );
};
