#!/usr/bin/env bash
# Generate synthetic Zeek TSV log files for local testing.
# Output goes to /tmp/zeek-test-logs/ — point the collector at that dir.

set -euo pipefail

OUT="/tmp/zeek-test-logs"
mkdir -p "$OUT"

NOW=$(date +%s)

# ── conn.log ──────────────────────────────────────────────────────────────
cat > "$OUT/conn.log" <<EOF
#separator \x09
#set_separator	,
#empty_field	(empty)
#unset_field	-
#path	conn
#open	$(date -u +%Y-%m-%d-%H-%M-%S)
#fields	ts	uid	id.orig_h	id.orig_p	id.resp_h	id.resp_p	proto	service	duration	orig_bytes	resp_bytes	conn_state	local_orig	local_resp	missed_bytes	history	orig_pkts	orig_ip_bytes	resp_pkts	resp_ip_bytes	tunnel_parents
#types	time	string	addr	port	addr	port	enum	string	interval	count	count	string	bool	bool	count	string	count	count	count	count	set[string]
${NOW}.000000	CmXA7H2p8TkSmQ3JE	10.0.0.1	52341	8.8.8.8	53	udp	dns	0.001234	45	120	SF	T	F	0	Dd	1	73	1	148	-
${NOW}.001000	CxQf1z3RkTyUvW2pN	192.168.1.50	443	203.0.113.5	8080	tcp	http	2.345678	1024	4096	SF	T	F	0	ShADadFf	8	1320	12	4700	-
EOF

# ── dns.log ───────────────────────────────────────────────────────────────
cat > "$OUT/dns.log" <<EOF
#separator \x09
#set_separator	,
#empty_field	(empty)
#unset_field	-
#path	dns
#open	$(date -u +%Y-%m-%d-%H-%M-%S)
#fields	ts	uid	id.orig_h	id.orig_p	id.resp_h	id.resp_p	proto	trans_id	rtt	query	qclass	qclass_name	qtype	qtype_name	rcode	rcode_name	AA	TC	RD	RA	Z	answers	TTLs	rejected
#types	time	string	addr	port	addr	port	enum	count	interval	string	count	string	count	string	count	string	bool	bool	bool	bool	count	vector[string]	vector[interval]	bool
${NOW}.000000	CmXA7H2p8TkSmQ3JE	10.0.0.1	52341	8.8.8.8	53	udp	12345	0.001234	example.com	1	C_INTERNET	1	A	0	NOERROR	F	F	T	T	0	93.184.216.34	300.000000	F
EOF

# ── http.log ──────────────────────────────────────────────────────────────
cat > "$OUT/http.log" <<EOF
#separator \x09
#set_separator	,
#empty_field	(empty)
#unset_field	-
#path	http
#open	$(date -u +%Y-%m-%d-%H-%M-%S)
#fields	ts	uid	id.orig_h	id.orig_p	id.resp_h	id.resp_p	trans_depth	method	host	uri	referrer	version	user_agent	origin	request_body_len	response_body_len	status_code	status_msg	info_code	info_msg	tags	username	password	proxied	orig_fuids	orig_filenames	orig_mime_types	resp_fuids	resp_filenames	resp_mime_types	traceparent	trace_id	span_id	tracestate
#types	time	string	addr	port	addr	port	count	string	string	string	string	string	string	string	count	count	count	string	count	string	set[enum]	string	string	set[string]	vector[string]	vector[string]	vector[string]	vector[string]	vector[string]	vector[string]	string	string	string	string
${NOW}.001000	CxQf1z3RkTyUvW2pN	192.168.1.50	443	203.0.113.5	80	1	GET	example.com	/index.html	-	1.1	Mozilla/5.0	-	0	1256	200	OK	-	-	(empty)	-	-	-	-	-	-	FzxnDm2pLvRqSt1wY	-	text/html	00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01	4bf92f3577b34da6a3ce929d0e0e4736	00f067aa0ba902b7	-
EOF

# ── ssl.log ───────────────────────────────────────────────────────────────
cat > "$OUT/ssl.log" <<EOF
#separator \x09
#set_separator	,
#empty_field	(empty)
#unset_field	-
#path	ssl
#open	$(date -u +%Y-%m-%d-%H-%M-%S)
#fields	ts	uid	id.orig_h	id.orig_p	id.resp_h	id.resp_p	version	cipher	curve	server_name	resumed	last_alert	next_protocol	established	cert_chain_fuids	client_cert_chain_fuids	subject	issuer	client_subject	client_issuer	ja3	ja3s	validation_status
#types	time	string	addr	port	addr	port	string	string	string	string	bool	string	string	bool	vector[string]	vector[string]	string	string	string	string	string	string	string
${NOW}.002000	CsAbX8kWqPnLmR3vZ	192.168.1.50	54321	93.184.216.34	443	TLSv13	TLS_AES_256_GCM_SHA384	x25519	example.com	F	-	h2	T	FzxnDm2p,FabcDef3	-	CN=example.com	CN=DigiCert TLS RSA SHA256 2020 CA1	-	-	abc123def456	789ghi012jkl	ok
EOF

# ── notice.log ────────────────────────────────────────────────────────────
cat > "$OUT/notice.log" <<EOF
#separator \x09
#set_separator	,
#empty_field	(empty)
#unset_field	-
#path	notice
#open	$(date -u +%Y-%m-%d-%H-%M-%S)
#fields	ts	uid	id.orig_h	id.orig_p	id.resp_h	id.resp_p	fuid	file_mime_type	file_desc	proto	note	msg	sub	src	dst	p	n	peer_descr	actions	email_dest	suppress_for	remote_location.country_code	remote_location.region	remote_location.city	remote_location.latitude	remote_location.longitude
#types	time	string	addr	port	addr	port	string	string	string	enum	enum	string	string	addr	addr	port	count	string	set[enum]	set[string]	interval	string	string	string	double	double
${NOW}.003000	-	10.0.0.5	-	-	-	-	-	-	-	Scan::Port_Scan	10.0.0.5 scanned at least 15 unique ports	-	10.0.0.5	-	-	15	-	Notice::ACTION_LOG	(empty)	3600.000000	-	-	-	-	-
EOF

# ── JSON format fixtures ──────────────────────────────────────────────────
JOUT="$OUT/json"
mkdir -p "$JOUT"

cat > "$JOUT/conn.log" <<EOF
{"ts":${NOW}.000000,"uid":"CmXA7H2p8TkSmQ3JE","id.orig_h":"10.0.0.1","id.orig_p":52341,"id.resp_h":"8.8.8.8","id.resp_p":53,"proto":"udp","service":"dns","duration":0.001234,"orig_bytes":45,"resp_bytes":120,"conn_state":"SF","local_orig":true,"local_resp":false,"missed_bytes":0,"history":"Dd","orig_pkts":1,"orig_ip_bytes":73,"resp_pkts":1,"resp_ip_bytes":148}
{"ts":${NOW}.001000,"uid":"CxQf1z3RkTyUvW2pN","id.orig_h":"192.168.1.50","id.orig_p":443,"id.resp_h":"203.0.113.5","id.resp_p":8080,"proto":"tcp","service":"http","duration":2.345678,"orig_bytes":1024,"resp_bytes":4096,"conn_state":"SF","local_orig":true,"local_resp":false,"missed_bytes":0,"history":"ShADadFf","orig_pkts":8,"orig_ip_bytes":1320,"resp_pkts":12,"resp_ip_bytes":4700}
EOF

cat > "$JOUT/dns.log" <<EOF
{"ts":${NOW}.000000,"uid":"CmXA7H2p8TkSmQ3JE","id.orig_h":"10.0.0.1","id.orig_p":52341,"id.resp_h":"8.8.8.8","id.resp_p":53,"proto":"udp","trans_id":12345,"rtt":0.001234,"query":"example.com","qclass":1,"qclass_name":"C_INTERNET","qtype":1,"qtype_name":"A","rcode":0,"rcode_name":"NOERROR","AA":false,"TC":false,"RD":true,"RA":true,"Z":0,"answers":["93.184.216.34"],"TTLs":[300.0],"rejected":false}
EOF

cat > "$JOUT/http.log" <<EOF
{"ts":${NOW}.001000,"uid":"CxQf1z3RkTyUvW2pN","id.orig_h":"192.168.1.50","id.orig_p":443,"id.resp_h":"203.0.113.5","id.resp_p":80,"trans_depth":1,"method":"GET","host":"example.com","uri":"/index.html","version":"1.1","user_agent":"Mozilla/5.0","request_body_len":0,"response_body_len":1256,"status_code":200,"status_msg":"OK","tags":[],"resp_fuids":["FzxnDm2pLvRqSt1wY"],"resp_mime_types":["text/html"],"traceparent":"00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01","trace_id":"4bf92f3577b34da6a3ce929d0e0e4736","span_id":"00f067aa0ba902b7"}
EOF

cat > "$JOUT/notice.log" <<EOF
{"ts":${NOW}.003000,"note":"Scan::Port_Scan","msg":"10.0.0.5 scanned at least 15 unique ports","src":"10.0.0.5","n":15,"actions":["Notice::ACTION_LOG"],"suppress_for":3600.0}
EOF

cat > "$JOUT/weird.log" <<EOF
{"ts":${NOW}.004000,"uid":"CwEabc1XyZpQrSt2vU","id.orig_h":"10.0.0.99","id.orig_p":12345,"id.resp_h":"10.0.0.1","id.resp_p":80,"name":"bad_TCP_checksum","source":"TCP"}
EOF

echo "TSV test logs written to $OUT"
echo "JSON test logs written to $JOUT"
echo ""
echo "To test TSV:  update receivers include paths in otelcol/config.yaml to $OUT/*.log"
echo "To test JSON: update filelog/zeek_json include path to $JOUT/*.log"
