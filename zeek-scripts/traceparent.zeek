# Capture the W3C traceparent header from HTTP requests and responses
# so span_id / trace_id can be correlated with OTel traces downstream.
#
# traceparent format: 00-{32hex trace_id}-{16hex span_id}-{2hex flags}
#
# Deploy: copy to /opt/zeek/share/zeek/site/ and add to local.zeek:
#   @load traceparent

module TraceparentHTTP;

export {
    redef record HTTP::Info += {
        traceparent:  string &log &optional;
        trace_id:     string &log &optional;
        span_id:      string &log &optional;
        tracestate:   string &log &optional;
    };
}

event http_header(c: connection, is_orig: bool, name: string, value: string)
    {
    if ( name == "TRACEPARENT" )
        {
        c$http$traceparent = value;

        # traceparent: 00-{32hex}-{16hex}-{2hex}
        local parts = split_string(value, /-/);
        if ( |parts| == 4 )
            {
            c$http$trace_id = parts[1];
            c$http$span_id  = parts[2];
            }
        }

    if ( name == "TRACESTATE" )
        c$http$tracestate = value;
    }
