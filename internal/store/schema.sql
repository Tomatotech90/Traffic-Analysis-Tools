-- tat case database, schema version 3.
-- Timestamps are unix nanoseconds (UTC). IPs and MACs are text.
-- Packet bytes are not stored: (offset, caplen) point into the original pcap.

CREATE TABLE meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE packets (
    idx       INTEGER PRIMARY KEY,   -- 1-based, equals Wireshark frame.number
    ts        INTEGER NOT NULL,
    file_off  INTEGER NOT NULL,
    caplen    INTEGER NOT NULL,
    origlen   INTEGER NOT NULL,
    linktype  INTEGER NOT NULL,
    flow_id   INTEGER NOT NULL,      -- 0 = not part of an IP flow
    dir       INTEGER NOT NULL,      -- 1 client->server, 0 server->client
    proto     INTEGER NOT NULL,
    tcp_flags INTEGER NOT NULL,
    truncated INTEGER NOT NULL
);

CREATE TABLE flows (
    id          INTEGER PRIMARY KEY,
    proto       INTEGER NOT NULL,
    vlan        INTEGER NOT NULL,
    client      TEXT NOT NULL,
    cport       INTEGER NOT NULL,
    server      TEXT NOT NULL,
    sport       INTEGER NOT NULL,
    first_ts    INTEGER NOT NULL,
    last_ts     INTEGER NOT NULL,
    pkts_out    INTEGER NOT NULL,
    pkts_in     INTEGER NOT NULL,
    bytes_out   INTEGER NOT NULL,
    bytes_in    INTEGER NOT NULL,
    payload_out INTEGER NOT NULL,
    payload_in  INTEGER NOT NULL,
    flags_out   INTEGER NOT NULL,
    flags_in    INTEGER NOT NULL,
    syn         INTEGER NOT NULL,
    synack      INTEGER NOT NULL,
    rst         INTEGER NOT NULL,
    fin         INTEGER NOT NULL,
    retrans_out INTEGER NOT NULL,
    retrans_in  INTEGER NOT NULL,
    state       TEXT NOT NULL
);

CREATE TABLE hosts (
    ip         TEXT PRIMARY KEY,
    pkts_sent  INTEGER NOT NULL,
    pkts_recv  INTEGER NOT NULL,
    bytes_sent INTEGER NOT NULL,
    bytes_recv INTEGER NOT NULL,
    flows_out  INTEGER NOT NULL,
    flows_in   INTEGER NOT NULL,
    first_ts   INTEGER NOT NULL,
    last_ts    INTEGER NOT NULL
);

CREATE TABLE host_macs (
    ip  TEXT NOT NULL,
    mac TEXT NOT NULL,
    PRIMARY KEY (ip, mac)
);

CREATE TABLE dns (
    pkt_idx INTEGER PRIMARY KEY,
    ts      INTEGER NOT NULL,
    flow_id INTEGER NOT NULL,
    src     TEXT NOT NULL,
    dst     TEXT NOT NULL,
    txid    INTEGER NOT NULL,
    qr      INTEGER NOT NULL,        -- 1 = response
    rcode   INTEGER NOT NULL,
    qname   TEXT NOT NULL,
    qtype   INTEGER NOT NULL,
    answers TEXT NOT NULL,           -- "TYPE data; TYPE data"
    error   TEXT NOT NULL
);

CREATE TABLE proto_stats (
    layer   TEXT NOT NULL,
    name    TEXT NOT NULL,
    packets INTEGER NOT NULL,
    bytes   INTEGER NOT NULL,
    PRIMARY KEY (layer, name)
);

-- HTTP/1.x transactions (request with its response).
CREATE TABLE http (
    id          INTEGER PRIMARY KEY,
    flow_id     INTEGER NOT NULL,
    frame       INTEGER NOT NULL,    -- first frame of the request
    ts          INTEGER NOT NULL,
    client      TEXT NOT NULL,
    server      TEXT NOT NULL,
    sport       INTEGER NOT NULL,
    method      TEXT NOT NULL,       -- empty when only the response was seen
    host        TEXT NOT NULL,
    uri         TEXT NOT NULL,
    version     TEXT NOT NULL,
    user_agent  TEXT NOT NULL,
    referer     TEXT NOT NULL,
    req_type    TEXT NOT NULL,
    auth        TEXT NOT NULL,       -- Authorization scheme
    basic_user  TEXT NOT NULL,       -- Basic auth user name; passwords are never stored
    cookie      INTEGER NOT NULL,
    req_len     INTEGER NOT NULL,
    req_sha256  TEXT NOT NULL,
    status      INTEGER NOT NULL,    -- 0 = no response seen
    resp_frame  INTEGER NOT NULL,
    resp_ts     INTEGER NOT NULL,
    resp_type   TEXT NOT NULL,
    encoding    TEXT NOT NULL,
    server_sw   TEXT NOT NULL,
    location    TEXT NOT NULL,
    filename    TEXT NOT NULL,
    resp_len    INTEGER NOT NULL,
    resp_sha256 TEXT NOT NULL,
    resp_kind   TEXT NOT NULL,       -- type from the first bytes: pe, elf, zip, html, ...
    incomplete  INTEGER NOT NULL
);

-- TLS handshakes.
CREATE TABLE tls (
    id               INTEGER PRIMARY KEY,
    flow_id          INTEGER NOT NULL,
    frame            INTEGER NOT NULL,   -- ClientHello frame
    ts               INTEGER NOT NULL,
    client           TEXT NOT NULL,
    server           TEXT NOT NULL,
    sport            INTEGER NOT NULL,
    version          TEXT NOT NULL,      -- negotiated
    client_version   TEXT NOT NULL,      -- highest offered
    sni              TEXT NOT NULL,
    alpn             TEXT NOT NULL,      -- offered, comma separated
    alpn_chosen      TEXT NOT NULL,
    cipher           TEXT NOT NULL,
    ja3              TEXT NOT NULL,
    ja3_hash         TEXT NOT NULL,
    ja4              TEXT NOT NULL,
    ja3s             TEXT NOT NULL,
    ja3s_hash        TEXT NOT NULL,
    cert_subject     TEXT NOT NULL,
    cert_issuer      TEXT NOT NULL,
    cert_sans        TEXT NOT NULL,
    cert_not_before  INTEGER NOT NULL,
    cert_not_after   INTEGER NOT NULL,
    cert_self_signed INTEGER NOT NULL,
    cert_sha256      TEXT NOT NULL,
    incomplete       INTEGER NOT NULL
);

-- Detections, written after the load.
CREATE TABLE findings (
    id        INTEGER PRIMARY KEY,
    rule      TEXT NOT NULL,
    severity  TEXT NOT NULL,         -- high, medium, low, info
    title     TEXT NOT NULL,
    detail    TEXT NOT NULL,
    first_ts  INTEGER NOT NULL,
    last_ts   INTEGER NOT NULL,
    host      TEXT NOT NULL,         -- main address involved
    peer      TEXT NOT NULL,         -- second address, if one
    tab       TEXT NOT NULL,         -- where the evidence is
    filter    TEXT NOT NULL,         -- tat filter for that tab
    ws_filter TEXT NOT NULL,
    search    TEXT NOT NULL,         -- plain text that finds the evidence (offline report)
    count     INTEGER NOT NULL       -- events behind the finding
);

-- tat-ai: distinct names, paths, user agents and server names with their
-- embedding, how unusual each is next to the others, and its group.
CREATE TABLE ai_items (
    id       INTEGER PRIMARY KEY,
    kind     TEXT NOT NULL,          -- dns, http, ua, sni
    text     TEXT NOT NULL,
    count    INTEGER NOT NULL,       -- times seen
    first_ts INTEGER NOT NULL,
    score    REAL NOT NULL,          -- 0 = like the others; higher = more unusual
    unusual  INTEGER NOT NULL,       -- stands out from its kind
    grp      INTEGER NOT NULL,       -- group id (items with similar meaning)
    grp_size INTEGER NOT NULL,
    tab      TEXT NOT NULL,          -- where the rows are
    filter   TEXT NOT NULL,          -- tat filter for them
    vec      BLOB NOT NULL           -- float32 scale + int8 vector
);

CREATE TABLE notes (
    id      INTEGER PRIMARY KEY,
    ts      INTEGER NOT NULL,
    target  TEXT NOT NULL,           -- e.g. "flow:12", "host:10.0.0.5"
    body    TEXT NOT NULL
);

CREATE TABLE tags (
    target TEXT NOT NULL,
    tag    TEXT NOT NULL,
    PRIMARY KEY (target, tag)
);

CREATE TABLE audit_log (
    id     INTEGER PRIMARY KEY,
    ts     INTEGER NOT NULL,
    action TEXT NOT NULL,
    detail TEXT NOT NULL
);
