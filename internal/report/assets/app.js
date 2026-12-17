"use strict";
// tat front end. Shared by the exported report (data embedded in the page)
// and the live dashboard. Captured data is only ever written with
// textContent, never as HTML.
(function () {
  var DATA = JSON.parse(document.getElementById("tat-data").textContent || "null");
  if (!DATA) {
    document.getElementById("main").textContent = "No data in this page.";
    return;
  }
  var S = DATA.summary, META = S.meta || {};
  // In the live dashboard (tat gui) rows come from the server; in a report
  // they are embedded in the page.
  var LIVE = DATA.mode === "live";
  var PAGE = 100;

  // ---------- helpers ----------
  function el(tag, attrs, kids) {
    var e = document.createElement(tag);
    if (attrs) for (var k in attrs) {
      if (k === "text") e.textContent = attrs[k];
      else if (k === "cls") e.className = attrs[k];
      else if (k.slice(0, 2) === "on") e.addEventListener(k.slice(2), attrs[k]);
      else if (attrs[k] != null) e.setAttribute(k, attrs[k]);
    }
    (kids || []).forEach(function (c) {
      if (c == null) return;
      e.appendChild(typeof c === "string" ? document.createTextNode(c) : c);
    });
    return e;
  }
  var SVGNS = "http://www.w3.org/2000/svg";
  function svg(tag, attrs) {
    var e = document.createElementNS(SVGNS, tag);
    for (var k in attrs) e.setAttribute(k, attrs[k]);
    return e;
  }
  function num(n) { return n == null ? "" : Number(n).toLocaleString("en-US"); }
  function bytes(n) {
    n = Number(n) || 0;
    if (n < 1024) return n + " B";
    var u = "KMGTPE", i = -1;
    do { n /= 1024; i++; } while (n >= 1024 && i < 5);
    return n.toFixed(1) + " " + u[i] + "iB";
  }
  function pad(n, w) { n = String(n); while (n.length < w) n = "0" + n; return n; }
  // Times arrive as unix microseconds (exact in a JS number).
  function time(us) {
    if (!us) return "";
    var ms = Math.floor(Number(us) / 1000), d = new Date(ms);
    return d.getUTCFullYear() + "-" + pad(d.getUTCMonth() + 1, 2) + "-" + pad(d.getUTCDate(), 2) + " " +
      pad(d.getUTCHours(), 2) + ":" + pad(d.getUTCMinutes(), 2) + ":" + pad(d.getUTCSeconds(), 2) + "." + pad(ms % 1000, 3);
  }
  function dur(ns) {
    ns = Number(ns) || 0;
    if (ns < 1e6) return ns === 0 ? "0s" : "<1ms";
    if (ns < 1e9) return Math.round(ns / 1e6) + "ms";
    if (ns < 60e9) return (ns / 1e9).toFixed(3).replace(/\.?0+$/, "") + "s";
    var s = Math.round(ns / 1e9), h = Math.floor(s / 3600), m = Math.floor(s % 3600 / 60);
    return (h ? h + "h" : "") + m + "m" + (s % 60) + "s";
  }
  var PROTO = { 1: "ICMP", 2: "IGMP", 6: "TCP", 17: "UDP", 47: "GRE", 50: "ESP", 51: "AH", 58: "ICMPv6", 132: "SCTP" };
  function proto(p) { return PROTO[p] || ("IP-" + p); }
  function flags(f) {
    f = Number(f) || 0;
    if (!f) return "";
    var s = "", m = [[2, "S"], [1, "F"], [4, "R"], [8, "P"], [32, "U"], [64, "E"], [128, "W"]];
    m.forEach(function (x) { if (f & x[0]) s += x[1]; });
    return (f & 16) ? s + "." : s;
  }
  var QTYPE = { 1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR", 15: "MX", 16: "TXT", 28: "AAAA", 33: "SRV", 65: "HTTPS", 255: "ANY" };
  var RCODE = { 0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN", 4: "NOTIMP", 5: "REFUSED" };
  function qtype(t) { return QTYPE[t] || ("TYPE" + t); }
  function rcode(r) { return RCODE[r] !== undefined ? RCODE[r] : ("RCODE" + r); }
  function endpoint(ip, port, p) {
    if (!ip) return "-";
    if (p !== 6 && p !== 17) return ip;
    return (ip.indexOf(":") >= 0 ? "[" + ip + "]" : ip) + ":" + port;
  }

  var SEV = { high: 0, medium: 1, low: 2, info: 3 };
  function sevBadge(v) { return el("span", { cls: "sev " + v, text: v }); }
  var EXE = { pe: 1, elf: 1, macho: 1, script: 1 };
  var OLD_TLS = { "TLS 1.0": 1, "TLS 1.1": 1, "SSL 3.0": 1 };
  function certBad(r) { return !!r.self_signed || (r.cert_expires && r.time && r.cert_expires < r.time); }
  function flagged(ip) { return !!(DATA.flagged && DATA.flagged[ip]); }

  // ---------- state (kept in the URL hash) ----------
  var st = { tab: "overview", host: "", peer: "", flow: 0, from: 0, to: 0, layout: "force", q: {}, sort: {}, page: {} };
  function readHash() {
    var h = location.hash.replace(/^#/, ""), o = {};
    h.split("&").forEach(function (kv) {
      if (!kv) return;
      var i = kv.indexOf("=");
      o[decodeURIComponent(kv.slice(0, i))] = decodeURIComponent(kv.slice(i + 1));
    });
    st.tab = TABS[o.tab] ? o.tab : "overview";
    st.host = o.host || "";
    st.peer = st.host && o.peer ? o.peer : "";
    st.layout = o.layout === "split" ? "split" : "force";
    st.flow = Number(o.flow) || 0;
    st.from = Number(o.from) || 0;
    st.to = Number(o.to) || 0;
    st.q = {}; st.sort = {}; st.page = {};
    if (o.q) st.q[st.tab] = o.q;
    if (o.sort) { var p = o.sort.split(":"); st.sort[st.tab] = { key: p[0], desc: p[1] === "d" }; }
    if (o.page) st.page[st.tab] = Number(o.page) || 0;
  }
  function writeHash(replace) {
    var o = [["tab", st.tab]];
    if (st.host) o.push(["host", st.host]);
    if (st.host && st.peer) o.push(["peer", st.peer]);
    if (st.tab === "map" && st.layout !== "force") o.push(["layout", st.layout]);
    if (st.flow) o.push(["flow", st.flow]);
    if (st.from) o.push(["from", st.from]);
    if (st.to) o.push(["to", st.to]);
    if (st.q[st.tab]) o.push(["q", st.q[st.tab]]);
    var s = st.sort[st.tab];
    if (s) o.push(["sort", s.key + ":" + (s.desc ? "d" : "a")]);
    if (st.page[st.tab]) o.push(["page", st.page[st.tab]]);
    var h = "#" + o.map(function (kv) { return encodeURIComponent(kv[0]) + "=" + encodeURIComponent(kv[1]); }).join("&");
    if (h !== location.hash) {
      if (replace) history.replaceState(null, "", h); else history.pushState(null, "", h);
    }
  }
  function go(change, replace) {
    for (var k in change) st[k] = change[k];
    writeHash(replace);
    render();
  }

  // ---------- tables ----------
  function stateBadge(name) {
    return el("span", { cls: "state " + (BAD_STATE[name] ? "bad" : "ok"), text: name });
  }
  // markText writes text with every match of q wrapped in <mark>.
  function markText(td, text, q) {
    if (!q) { td.textContent = text; return; }
    var lower = text.toLowerCase(), i = 0, j;
    while ((j = lower.indexOf(q, i)) >= 0) {
      if (j > i) td.appendChild(document.createTextNode(text.slice(i, j)));
      td.appendChild(el("mark", { text: text.slice(j, j + q.length) }));
      i = j + q.length;
    }
    if (i < text.length) td.appendChild(document.createTextNode(text.slice(i)));
  }
  // markNode applies markText to every text node under n.
  function markNode(n, q) {
    if (!q) return;
    var walk = document.createTreeWalker(n, NodeFilter.SHOW_TEXT), texts = [], t;
    while ((t = walk.nextNode())) texts.push(t);
    texts.forEach(function (tn) {
      if (tn.nodeValue.toLowerCase().indexOf(q) < 0) return;
      var span = document.createElement("span");
      markText(span, tn.nodeValue, q);
      while (span.firstChild) tn.parentNode.insertBefore(span.firstChild, tn);
      tn.parentNode.removeChild(tn);
    });
  }
  function ipLink(ip, label) {
    if (!ip) return document.createTextNode(label || "-");
    return el("a", { cls: "ip", title: "Filter everything to " + ip, text: label || ip,
      onclick: function (e) { e.stopPropagation(); go({ host: ip, peer: "", page: {} }); } });
  }
  // Anomalies are marked red; highlights (search matches, the pivot host,
  // the selected row, the time range) yellow; ordinary traffic blue.
  var BAD_STATE = { reset: 1, rejected: 1, "no-reply": 1 };
  function c(h, key, fmt, o) { o = o || {}; o.h = h; o.key = key; o.fmt = fmt; return o; }
  var TABS = {
    overview: { title: "Overview" },
    map: { title: "Map" },
    hosts: {
      title: "Hosts", def: { key: "bytes", desc: true }, ip: ["ip"], tlo: "first", thi: "last",
      cols: [
        c("IP", "ip", null, { node: function (r) { return ipLink(r.ip); }, bad: function (r) { return flagged(r.ip); } }),
        c("Sent", "bytes_sent", bytes, { num: 1 }), c("Received", "bytes_recv", bytes, { num: 1 }),
        c("Pkts out", "pkts_sent", num, { num: 1 }), c("Pkts in", "pkts_recv", num, { num: 1 }),
        c("Flows out", "flows_out", num, { num: 1 }), c("Flows in", "flows_in", num, { num: 1 }),
        c("First seen", "first", time), c("MAC", "macs", null, { cls: "mono" })
      ],
      extra: { bytes: function (r) { return r.bytes_sent + r.bytes_recv; } },
      anom: function (r) { return flagged(r.ip); }
    },
    findings: {
      title: "Findings", def: { key: "severity", desc: false }, ip: ["host", "peer"], tlo: "first", thi: "last",
      cols: [
        c("Severity", "severity", null, { node: function (r) { return sevBadge(r.severity); } }),
        c("Finding", "title", null, { cls: "wrap" }),
        c("Host", "host", null, { node: function (r) { return ipLink(r.host); } }),
        c("Peer", "peer", null, { node: function (r) { return r.peer ? ipLink(r.peer) : document.createTextNode(""); } }),
        c("Count", "count", num, { num: 1 }), c("First", "first", time)
      ],
      sortv: { severity: function (r) { return SEV[r.severity] * 1e12 - r.count; } },
      anom: function (r) { return r.severity === "high" || r.severity === "medium"; }
    },
    flows: {
      title: "Flows", def: { key: "bytes", desc: true }, ip: ["client", "server"], tlo: "start", thi: "end",
      cols: [
        c("ID", "id", null, { num: 1 }), c("Proto", "proto", proto),
        c("Client", "client", null, { node: function (r) { return ipLink(r.client, endpoint(r.client, r.cport, r.proto)); } }),
        c("Server", "server", null, { node: function (r) { return ipLink(r.server, endpoint(r.server, r.sport, r.proto)); } }),
        c("Pkts", "pkts", num, { num: 1 }), c("Out", "bytes_out", bytes, { num: 1 }), c("In", "bytes_in", bytes, { num: 1 }),
        c("Retx", "retrans", num, { num: 1, bad: function (r) { return r.retrans > 0; } }),
        c("State", "state", null, { node: function (r) { return stateBadge(r.state); } }),
        c("Start", "start", time), c("Duration", "duration", dur, { num: 1 })
      ],
      extra: { bytes: function (r) { return r.bytes_out + r.bytes_in; }, end: function (r) { return r.start + Math.floor(r.duration / 1000); } },
      anom: function (r) { return BAD_STATE[r.state] || r.retrans > 0; }
    },
    ports: {
      title: "Ports", def: { key: "flows", desc: true }, ip: null,
      cols: [
        c("Port", "port", null, { num: 1, text: function (r) { return r.port + "/" + proto(r.proto).toLowerCase(); } }),
        c("Flows", "flows", num, { num: 1 }), c("Clients", "clients", num, { num: 1 }), c("Servers", "servers", num, { num: 1 }),
        c("Bytes", "bytes", bytes, { num: 1 }), c("Answered", "answered", num, { num: 1 }),
        c("Rejected", "rejected", num, { num: 1, bad: function (r) { return r.rejected > 0; } })
      ],
      anom: function (r) { return r.rejected > 0; }
    },
    dns: {
      title: "DNS", def: { key: "frame", desc: false }, ip: ["src", "dst"], tlo: "time", thi: "time",
      cols: [
        c("Frame", "frame", null, { num: 1 }), c("Time", "time", time),
        c("Source", "src", null, { node: function (r) { return ipLink(r.src); } }),
        c("Destination", "dst", null, { node: function (r) { return ipLink(r.dst); } }),
        c("Q/R", "response", function (v) { return v ? "response" : "query"; }),
        c("Type", "qtype", qtype), c("Name", "qname"),
        c("Rcode", "rcode", null, { text: function (r) { return r.response ? rcode(r.rcode) : ""; },
          bad: function (r) { return r.response && r.rcode !== 0; } }),
        c("Answers", "answers")
      ],
      anom: function (r) { return r.response && r.rcode !== 0; }
    },
    ai: {
      title: "AI", def: { key: "score", desc: true }, ip: null, tlo: "first", thi: "first",
      cols: [
        c("Kind", "kind", null, { text: function (r) { return AIKIND[r.kind] || r.kind; } }),
        c("Item", "text", null, { cls: "wrap" }),
        c("Score", "score", function (v) { return Number(v).toFixed(2); }, { num: 1, bad: function (r) { return !!r.unusual; } }),
        c("Seen", "count", num, { num: 1 }),
        c("Unusual", "unusual", function (v) { return v ? "yes" : ""; }, { bad: function (r) { return !!r.unusual; } }),
        c("Group", "group_size", num, { num: 1 }), c("First seen", "first", time)
      ],
      anom: function (r) { return !!r.unusual; }
    },
    http: {
      title: "HTTP", def: { key: "time", desc: false }, ip: ["client", "server"], tlo: "time", thi: "time",
      cols: [
        c("Time", "time", time), c("Client", "client", null, { node: function (r) { return ipLink(r.client); } }),
        c("Server", "server", null, { node: function (r) { return ipLink(r.server, endpoint(r.server, r.port, 6)); } }),
        c("Method", "method"), c("Host", "host"), c("URI", "uri"),
        c("Status", "status", null, { num: 1, text: function (r) { return r.status ? String(r.status) : "-"; } }),
        c("Type", "kind", null, { bad: function (r) { return !!EXE[r.kind]; } }),
        c("Size", "resp_len", bytes, { num: 1 }), c("User agent", "user_agent")
      ],
      anom: function (r) { return !!EXE[r.kind] || String(r.auth).toLowerCase() === "basic"; }
    },
    tls: {
      title: "TLS", def: { key: "time", desc: false }, ip: ["client", "server"], tlo: "time", thi: "time",
      cols: [
        c("Time", "time", time), c("Client", "client", null, { node: function (r) { return ipLink(r.client); } }),
        c("Server", "server", null, { node: function (r) { return ipLink(r.server, endpoint(r.server, r.port, 6)); } }),
        c("SNI", "sni"), c("Version", "version", null, { bad: function (r) { return !!OLD_TLS[r.version]; } }),
        c("Cipher", "cipher"), c("JA4", "ja4", null, { cls: "mono" }),
        c("Certificate", "cert_subject", null, { text: function (r) { return r.cert_subject + (r.self_signed ? " (self-signed)" : ""); },
          bad: certBad }),
        c("Expires", "cert_expires", time)
      ],
      anom: function (r) { return !!OLD_TLS[r.version] || certBad(r); }
    },
    packets: {
      title: "Packets", def: { key: "frame", desc: false }, ip: ["src", "dst"], tlo: "time", thi: "time",
      cols: [
        c("Frame", "frame", null, { num: 1 }), c("Time", "time", time),
        c("Source", "src", null, { node: function (r) { return ipLink(r.src, endpoint(r.src, r.sport, r.proto)); } }),
        c("Destination", "dst", null, { node: function (r) { return ipLink(r.dst, endpoint(r.dst, r.dport, r.proto)); } }),
        c("Proto", "proto", null, { text: function (r) { return r.flow ? proto(r.proto) : "non-IP"; } }),
        c("Length", "len", num, { num: 1, bad: function (r) { return !!r.truncated; } }),
        c("Flags", "flags", flags, { cls: "mono", bad: function (r) { return !!(r.flags & 4); } }), c("Flow", "flow", null, { num: 1 })
      ],
      anom: function (r) { return r.truncated || (r.flags & 4); }
    }
  };
  var ORDER = ["overview", "findings"].concat(DATA.ai ? ["ai"] : []).concat(["map", "hosts", "flows", "ports", "dns", "http", "tls", "packets"]);
  var AIKIND = { dns: "DNS name", http: "HTTP request", ua: "User agent", sni: "TLS server name" };
  // One line under each tab title: what it shows and how to narrow it.
  var HELP = {
    findings: "Detections, most serious first. Each one is a lead, not a verdict: click it for the reason and the traffic behind it.",
    hosts: "Every address seen, with traffic totals. Click an address to limit every tab to it.",
    flows: "Conversations: one row per connection (TCP) or exchange (UDP, ICMP). Click a row for its packets and a Wireshark filter.",
    ports: "Server ports, with how many clients used them and how many connections were refused.",
    dns: "DNS queries and answers. NXDOMAIN means the name does not exist.",
    http: "Plain HTTP requests with their responses (HTTPS is in the TLS tab). Type is read from the body itself, not the server's claim.",
    tls: "TLS handshakes: the server name asked for (SNI), version, and the JA4 and JA3 client fingerprints.",
    packets: "Single packets, numbered like Wireshark frames.",
    ai: "Distinct DNS names, HTTP requests, user agents and TLS server names, scored by a language model for how unlike the rest of this capture they are. Unusual is not the same as bad: check the traffic."
  };

  // Rows as objects, built once per table.
  var cache = {};
  function rows(tab) {
    if (cache[tab]) return cache[tab];
    var t = DATA.tables[tab], out = [];
    if (!t) return (cache[tab] = []);
    t.rows.forEach(function (a) { out.push(toRow(tab, t.cols, a)); });
    return (cache[tab] = out);
  }
  function toRow(tab, cols, a) {
    var r = {};
    cols.forEach(function (k, i) { r[k] = a[i]; });
    var ex = TABS[tab].extra || {};
    for (var k in ex) r[k] = ex[k](r);
    return r;
  }
  // getPage returns one page of rows: filtered here from the embedded data,
  // or by the server in the live dashboard.
  function getPage(tab, page) {
    var s = st.sort[tab] || TABS[tab].def;
    if (!LIVE) {
      var all = list(tab);
      return Promise.resolve({ rows: all.slice(page * PAGE, page * PAGE + PAGE), total: all.length, filter: false });
    }
    var p = new URLSearchParams({ tab: tab, page: page, size: PAGE, sort: s.key, desc: s.desc ? "1" : "0" });
    if (st.q[tab]) p.set("q", st.q[tab]);
    if (st.host) p.set("host", st.host);
    if (st.peer) p.set("peer", st.peer);
    if (st.flow) p.set("flow", st.flow);
    if (st.from) p.set("from", st.from);
    if (st.to) p.set("to", st.to);
    return fetch("api/list?" + p.toString(), { credentials: "same-origin" }).then(function (res) {
      return res.json().then(function (j) {
        if (!res.ok) throw new Error(j.error || res.statusText);
        return { rows: j.rows.map(function (a) { return toRow(tab, j.cols, a); }), total: j.total, filter: j.filter };
      });
    });
  }
  function cellText(col, r) {
    if (col.text) return col.text(r);
    var v = r[col.key];
    if (col.fmt) return col.fmt(v);
    return v == null ? "" : String(v);
  }
  function rowText(tab, r) {
    if (r._t == null) r._t = TABS[tab].cols.map(function (col) { return cellText(col, r); }).join(" \u0000 ").toLowerCase();
    return r._t;
  }
  function hostMatch(tab, r, ip) {
    var T = TABS[tab];
    for (var i = 0; i < T.ip.length; i++) if (r[T.ip[i]] === ip) return true;
    if (tab === "dns" && r.answers) {
      return (" " + r.answers + ";").indexOf(" " + ip + ";") >= 0;
    }
    return false;
  }
  function pairMatch(tab, r, a, b) {
    var T = TABS[tab];
    if (tab === "hosts") return r.ip === a || r.ip === b;
    var x = r[T.ip[0]], y = r[T.ip[1]];
    return (x === a && y === b) || (x === b && y === a);
  }
  // The local data source. The live dashboard swaps in one that asks tat.
  function list(tab) {
    var T = TABS[tab], all = rows(tab), q = (st.q[tab] || "").toLowerCase().trim();
    var out = all.filter(function (r) {
      if (st.host && T.ip && !st.peer && !hostMatch(tab, r, st.host)) return false;
      if (st.peer && T.ip && !pairMatch(tab, r, st.host, st.peer)) return false;
      if (st.flow && tab === "packets" && r.flow !== st.flow) return false;
      if (st.flow && tab === "flows" && r.id !== st.flow) return false;
      if ((st.from || st.to) && T.tlo) {
        if (st.from && r[T.thi] < st.from) return false;
        if (st.to && r[T.tlo] > st.to) return false;
      }
      if (q && rowText(tab, r).indexOf(q) < 0) return false;
      return true;
    });
    var s = st.sort[tab] || T.def, sv = T.sortv && T.sortv[s.key];
    out.sort(function (a, b) {
      var x = sv ? sv(a) : a[s.key], y = sv ? sv(b) : b[s.key], d;
      if (typeof x === "number" && typeof y === "number") d = x - y;
      else d = String(x == null ? "" : x).localeCompare(String(y == null ? "" : y));
      if (!d) d = (a.id || a.frame || 0) - (b.id || b.frame || 0);
      return s.desc ? -d : d;
    });
    return out;
  }

  // ---------- server calls (live dashboard) ----------
  function getJSON(url) {
    return fetch(url, { credentials: "same-origin" }).then(function (res) {
      return res.json().then(function (j) { if (!res.ok) throw new Error(j.error || res.statusText); return j; });
    });
  }
  function postJSON(url, body) {
    return fetch(url, { method: "POST", credentials: "same-origin",
      headers: { "Content-Type": "application/json", "X-Tat-Request": "1" }, body: JSON.stringify(body) })
      .then(function (res) {
        return res.json().then(function (j) { if (!res.ok) throw new Error(j.error || res.statusText); return j; });
      });
  }
  // download fetches a file and saves it, reporting errors in errBox.
  function download(url, errBox, btn) {
    var label = btn ? btn.textContent : "";
    if (btn) { btn.disabled = true; btn.textContent = "Preparing\u2026"; }
    fetch(url, { credentials: "same-origin" }).then(function (res) {
      if (!res.ok) return res.json().then(function (j) { throw new Error(j.error || res.statusText); });
      var cd = res.headers.get("Content-Disposition") || "", m = /filename="([^"]+)"/.exec(cd);
      return res.blob().then(function (b) {
        var u = URL.createObjectURL(b), a = el("a", { href: u, download: m ? m[1] : "download" });
        document.body.appendChild(a); a.click(); a.remove();
        setTimeout(function () { URL.revokeObjectURL(u); }, 2000);
      });
    }).catch(function (e) { if (errBox) { errBox.textContent = e.message; } })
      .then(function () { if (btn) { btn.disabled = false; btn.textContent = label; } });
  }
  // listParams are the current tab's selection as API parameters.
  function listParams(tab) {
    var s = st.sort[tab] || TABS[tab].def;
    var p = new URLSearchParams({ tab: tab, sort: s.key, desc: s.desc ? "1" : "0" });
    if (st.q[tab]) p.set("q", st.q[tab]);
    if (st.host) p.set("host", st.host);
    if (st.peer) p.set("peer", st.peer);
    if (st.flow) p.set("flow", st.flow);
    if (st.from) p.set("from", st.from);
    if (st.to) p.set("to", st.to);
    return p;
  }

  // goEvidence opens the tab and rows behind a finding. The dashboard uses
  // the finding's exact filter; the offline report narrows by address and
  // a search word.
  function goEvidence(f) {
    var tab = TABS[f.tab] ? f.tab : "flows", T = TABS[tab];
    closeDrawer();
    st.q = {}; st.sort = {};
    var ch = { tab: tab, flow: 0, from: 0, to: 0, page: {}, host: "", peer: "" };
    if (LIVE) st.q[tab] = f.filter;
    else {
      if (T.ip && f.host) { ch.host = f.host; ch.peer = f.peer || ""; }
      if (f.search) st.q[tab] = f.search;
    }
    go(ch);
  }

  // goAI opens the rows behind an AI item.
  function goAI(it) {
    var tab = TABS[it.tab] ? it.tab : "dns";
    closeDrawer();
    st.q = {}; st.sort = {};
    if (LIVE) st.q[tab] = it.filter;
    else {
      var t = it.text;
      if (it.kind === "http") { var i = t.indexOf("/"); t = i >= 0 ? t.slice(i) : t; }
      st.q[tab] = t;
    }
    go({ tab: tab, flow: 0, from: 0, to: 0, page: {}, host: "", peer: "" });
  }

  // Notes and tags. Targets look like flow:12, host:10.0.0.5, frame:7.
  function noteTarget(tab, r) {
    switch (tab) {
      case "flows": return "flow:" + r.id;
      case "hosts": return "host:" + r.ip;
      case "packets": case "dns": return "frame:" + r.frame;
      case "findings": return "finding:" + r.id;
      case "http": return "http:" + r.id;
      case "tls": return "tls:" + r.id;
    }
    return "";
  }
  function noteList(list, box, refresh) {
    box.textContent = "";
    if (!list.length) { box.appendChild(el("div", { cls: "note", text: "No notes yet." })); return; }
    var tags = list.filter(function (n) { return n.tag; }), notes = list.filter(function (n) { return !n.tag; });
    if (tags.length) {
      var tl = el("div", { cls: "tags" });
      tags.forEach(function (t) {
        tl.appendChild(el("span", { cls: "chip" }, ["#" + t.body, LIVE && refresh ? el("button", { title: "Remove tag", text: "\u00d7",
          onclick: function () { postJSON("api/tag", { target: t.target, tag: t.body, remove: true }).then(refresh, function (e) { alert(e.message); }); } }) : null]));
      });
      box.appendChild(tl);
    }
    notes.forEach(function (n) {
      var row = el("div", { cls: "notebox" }, [el("div", { cls: "meta", text: time(n.ts) + "  \u00b7  " + n.target }), el("div", { text: n.body })]);
      if (LIVE && refresh) row.appendChild(el("button", { cls: "btn small", text: "Delete",
        onclick: function () { postJSON("api/note/delete", { id: n.id }).then(refresh, function (e) { alert(e.message); }); } }));
      box.appendChild(row);
    });
  }
  function notesSection(target) {
    var wrap = el("div", { cls: "notes" }, [el("h3", { text: "Notes and tags" })]), box = el("div");
    wrap.appendChild(box);
    if (!LIVE) {
      noteList((DATA.notes || []).filter(function (n) { return n.target === target; }), box, null);
      return wrap;
    }
    function refresh() {
      getJSON("api/notes?target=" + encodeURIComponent(target)).then(function (j) { noteList(j.notes, box, refresh); },
        function (e) { box.textContent = e.message; });
    }
    refresh();
    var ta = el("textarea", { rows: "3", placeholder: "Add a note about " + target, "aria-label": "New note" });
    var tag = el("input", { type: "text", placeholder: "tag, e.g. victim", "aria-label": "New tag", size: "16" });
    var err = el("div", { cls: "err" });
    wrap.appendChild(ta);
    wrap.appendChild(el("div", { cls: "actions" }, [
      el("button", { cls: "btn blue", text: "Add note", onclick: function () {
        if (!ta.value.trim()) return;
        postJSON("api/note", { target: target, body: ta.value }).then(function () { ta.value = ""; err.textContent = ""; refresh(); },
          function (e) { err.textContent = e.message; });
      } }),
      tag,
      el("button", { cls: "btn", text: "Add tag", onclick: function () {
        if (!tag.value.trim()) return;
        postJSON("api/tag", { target: target, tag: tag.value.trim() }).then(function () { tag.value = ""; err.textContent = ""; refresh(); },
          function (e) { err.textContent = e.message; });
      } })]));
    wrap.appendChild(err);
    return wrap;
  }

  // ---------- drawer ----------
  var drawer = document.getElementById("drawer");
  document.getElementById("drawer-close").addEventListener("click", closeDrawer);
  document.addEventListener("keydown", function (e) { if (e.key === "Escape") closeDrawer(); });
  function closeDrawer() {
    drawer.hidden = true;
    var s = document.querySelector("tr.sel");
    if (s) s.classList.remove("sel");
  }
  function copy(input, btn) {
    function done() { btn.textContent = "Copied"; setTimeout(function () { btn.textContent = "Copy"; }, 1200); }
    input.select();
    if (navigator.clipboard && window.isSecureContext) {
      navigator.clipboard.writeText(input.value).then(done, function () { document.execCommand("copy"); done(); });
    } else { document.execCommand("copy"); done(); }
  }
  function openDrawer(tab, r) {
    var T = TABS[tab], body = document.getElementById("drawer-body");
    document.getElementById("drawer-title").textContent = T.title.replace(/s$/, "") + " details";
    body.textContent = "";
    var actions = el("div", { cls: "actions" });
    (T.ip || []).forEach(function (k) {
      if (r[k]) actions.appendChild(el("button", { cls: "btn", text: "Filter to " + r[k],
        onclick: function () { closeDrawer(); go({ host: r[k], page: {} }); } }));
    });
    var dlErr = el("div", { cls: "err" });
    if (tab === "ai") {
      body.appendChild(el("p", { cls: "detail", text: (AIKIND[r.kind] || r.kind) + ", seen " + num(r.count) + " times. Score " +
        Number(r.score).toFixed(2) + (r.unusual ? ": among the least typical tenth of its kind." : ".") +
        (r.group_size > 1 ? " It has " + num(r.group_size - 1) + " similar items (group " + r.group + ")." : "") }));
      actions.appendChild(el("button", { cls: "btn blue", text: "Show the traffic", onclick: function () { goAI(r); } }));
      if (LIVE && r.group_size > 1) actions.appendChild(el("button", { cls: "btn", text: "Similar items",
        onclick: function () { closeDrawer(); st.q = {}; st.q.ai = LIVE ? "ai.group == " + r.group : ""; go({ tab: "ai", page: {} }); } }));
    }
    if (tab === "findings") {
      body.appendChild(el("p", { cls: "detail", text: r.detail }));
      actions.insertBefore(el("button", { cls: "btn blue", text: "Show the evidence", onclick: function () { goEvidence(r); } }), actions.firstChild);
    }
    if (tab === "flows") actions.appendChild(el("button", { cls: "btn blue", text: "Packets of this flow",
      onclick: function () { closeDrawer(); go({ tab: "packets", flow: r.id, page: {} }); } }));
    if ((tab === "dns" || tab === "packets" || tab === "http" || tab === "tls") && r.flow) {
      actions.appendChild(el("button", { cls: "btn", text: "Packets of this flow",
        onclick: function () { closeDrawer(); go({ tab: "packets", flow: r.flow, page: {} }); } }));
      actions.appendChild(el("button", { cls: "btn", text: "Show flow " + r.flow,
        onclick: function () { closeDrawer(); go({ tab: "flows", flow: r.flow, page: {} }); } }));
    }
    if (LIVE && (tab === "flows" || ((tab === "http" || tab === "tls" || tab === "dns") && r.flow))) {
      var fid = tab === "flows" ? r.id : r.flow, pb = el("button", { cls: "btn", text: "Download packets (pcap)" });
      pb.addEventListener("click", function () { download("api/export?tab=flows&flow=" + fid, dlErr, pb); });
      actions.appendChild(pb);
    }
    if (LIVE && tab === "http") {
      if (r.resp_len > 0) {
        var rb = el("button", { cls: "btn", text: "Save response body" });
        rb.addEventListener("click", function () { download("api/file?http=" + r.id, dlErr, rb); });
        actions.appendChild(rb);
      }
      if (r.req_len > 0) {
        var qb = el("button", { cls: "btn", text: "Save request body" });
        qb.addEventListener("click", function () { download("api/file?http=" + r.id + "&side=request", dlErr, qb); });
        actions.appendChild(qb);
      }
    }
    body.appendChild(actions);
    body.appendChild(dlErr);
    if (LIVE && tab === "http" && (r.resp_len > 0 || r.req_len > 0)) body.appendChild(el("div", { cls: "note",
      text: "Saved bodies are files from the network and may be malware. They are saved, never opened." }));
    var ws = el("textarea", { readonly: "readonly", rows: "2", "aria-label": "Wireshark filter" });
    ws.value = r.ws || "";
    var cb = el("button", { cls: "btn", text: "Copy" });
    cb.addEventListener("click", function () { copy(ws, cb); });
    body.appendChild(el("div", { cls: "note", text: "Wireshark display filter" }));
    body.appendChild(el("div", { cls: "ws" }, [ws, cb]));
    if (tab === "findings" && r.filter) {
      var tf = el("textarea", { readonly: "readonly", rows: "2", "aria-label": "tat filter" });
      tf.value = r.filter;
      var tb2 = el("button", { cls: "btn", text: "Copy" });
      tb2.addEventListener("click", function () { copy(tf, tb2); });
      body.appendChild(el("div", { cls: "note", text: "tat filter (paste into the " + (TABS[r.tab] ? TABS[r.tab].title : r.tab) + " search box, or tat search)" }));
      body.appendChild(el("div", { cls: "ws" }, [tf, tb2]));
    }
    var kv = el("table", { cls: "kv" }), tb = el("tbody");
    var t = DATA.tables[tab];
    var help = (DATA.help || {})[tab] || {};
    t.cols.forEach(function (k) {
      if (tab === "ai" && k === "ws") return;
      if (k === "ws" || k === "search" || (tab === "findings" && (k === "detail" || k === "filter" || k === "ws_filter"))) return;
      var col = T.cols.filter(function (x) { return x.key === k; })[0];
      var v = r[k];
      var shown = col && (col.fmt || col.text) ? cellText(col, r) : (v == null ? "" : String(v));
      if ((k === "start" || k === "time" || k === "first" || k === "last" || k === "cert_expires") && v) shown = time(v);
      if (k.indexOf("bytes") === 0 && typeof v === "number") shown = bytes(v) + "  (" + num(v) + ")";
      if (k === "duration") shown = dur(v);
      if (k === "tcp_flags" || k === "flags") shown = flags(v) || "none";
      if (k.indexOf("len") >= 0 && typeof v === "number" && tab === "http") shown = bytes(v) + "  (" + num(v) + ")";
      tb.appendChild(el("tr", null, [el("td", { cls: "k", text: k, title: help[k] || "" }), el("td", { cls: "v", text: shown })]));
    });
    kv.appendChild(tb);
    body.appendChild(kv);
    if (LIVE && (tab === "packets" || tab === "dns") && r.frame) {
      var box = el("div", { cls: "note", text: "Loading packet bytes\u2026" });
      body.appendChild(box);
      fetch("api/packet?frame=" + encodeURIComponent(r.frame), { credentials: "same-origin" }).then(function (res) {
        return res.json().then(function (j) { if (!res.ok) throw new Error(j.error || res.statusText); return j; });
      }).then(function (j) {
        box.className = "";
        box.textContent = "";
        box.appendChild(el("div", { cls: "note", text: "Frame " + j.frame + " decoded from the capture file" }));
        box.appendChild(el("pre", { cls: "pkt", text: j.lines.join("\n") }));
        box.appendChild(el("pre", { cls: "hex", text: j.hex + (j.more ? "... " + num(j.more) + " more bytes (tat show)" : "") }));
        if (j.warning) box.appendChild(el("div", { cls: "warn", text: j.warning }));
      }).catch(function (e) { box.className = "err"; box.textContent = e.message; });
    }
    var nt = noteTarget(tab, r);
    if (nt) body.appendChild(notesSection(nt));
    drawer.hidden = false;
  }

  // ---------- rendering ----------
  var main = document.getElementById("main");
  function renderTabs() {
    var nav = document.getElementById("tabs");
    nav.textContent = "";
    ORDER.forEach(function (id) {
      var b = el("button", { cls: id === st.tab ? "on" : "", "data-tab": id, text: TABS[id].title,
        onclick: function () { closeDrawer(); go({ tab: id }); } });
      if (DATA.tables[id]) b.appendChild(el("span", { cls: "count", text: num(DATA.tables[id].total) }));
      nav.appendChild(b);
    });
  }
  function chip(label, value, clear) {
    return el("span", { cls: "chip" }, [label + " ", el("b", { text: value }),
      el("button", { title: "Remove", "aria-label": "Remove " + label, text: "\u00d7", onclick: clear })]);
  }
  function renderChips() {
    var c = document.getElementById("chips");
    c.textContent = "";
    if (st.host) c.appendChild(chip("Host", st.host, function () { go({ host: "", peer: "" }); }));
    if (st.peer) c.appendChild(chip("Peer", st.peer, function () { go({ peer: "" }); }));
    if (st.flow) c.appendChild(chip("Flow", String(st.flow), function () { go({ flow: 0 }); }));
    if (st.from || st.to) c.appendChild(chip("Time", time(st.from) + " \u2192 " + time(st.to).slice(11),
      function () { go({ from: 0, to: 0 }); }));
  }
  function tile(v, k, color) {
    return el("div", { cls: "tile " + (color || "") }, [el("div", { cls: "v", text: v }), el("div", { cls: "k", text: k })]);
  }
  function panel(title, body) {
    return el("div", { cls: "panel" }, [el("h2", { text: title }), el("div", { cls: "body" }, [body])]);
  }
  function smallTable(head, rowsArr, numCols) {
    var t = el("table", { cls: "t" }), th = el("tr");
    head.forEach(function (h, i) { th.appendChild(el("th", { cls: numCols && numCols[i] ? "num" : "", text: h })); });
    t.appendChild(el("thead", null, [th]));
    var tb = el("tbody");
    rowsArr.forEach(function (r) {
      var tr = el("tr");
      r.forEach(function (v, i) {
        var td = el("td", { cls: numCols && numCols[i] ? "num" : "" });
        td.appendChild(typeof v === "string" || typeof v === "number" ? document.createTextNode(String(v)) : v);
        tr.appendChild(td);
      });
      tb.appendChild(tr);
    });
    t.appendChild(tb);
    return t;
  }

  function renderTimeline() {
    var T = DATA.timeline, n = T.pkts.length, W = 1000, H = 120;
    var wrap = el("div", { cls: "timeline" });
    if (!n) { wrap.appendChild(el("div", { cls: "note", text: "No timestamps in this capture." })); return wrap; }
    var max = Math.max.apply(null, T.pkts.concat([1]));
    var s = svg("svg", { viewBox: "0 0 " + W + " " + (H + 20), preserveAspectRatio: "none", role: "img",
      "aria-label": "Packets over time. Drag to select a time range." });
    var bw = W / n;
    for (var i = 0; i < n; i++) {
      var h = T.pkts[i] ? Math.max(2, T.pkts[i] / max * H) : 0;
      var lo = T.start + i * T.bucket, hi = lo + T.bucket;
      var inRange = (st.from || st.to) && (!st.to || lo <= st.to) && (!st.from || hi >= st.from);
      var r = svg("rect", { x: i * bw, y: H - h, width: Math.max(bw - 0.6, 0.6), height: h, "class": "bar" + (inRange ? " in" : "") });
      var tt = svg("title", {});
      tt.textContent = time(lo) + "  " + num(T.pkts[i]) + " packets, " + bytes(T.bytes[i]);
      r.appendChild(tt);
      s.appendChild(r);
    }
    s.appendChild(svg("line", { x1: 0, y1: H + 0.5, x2: W, y2: H + 0.5, stroke: "#bdc3c7" }));
    var brush = svg("rect", { "class": "brush", y: 0, height: H, x: 0, width: 0, visibility: "hidden" });
    s.appendChild(brush);
    var startX = null;
    function frac(e) {
      var b = s.getBoundingClientRect();
      return Math.min(1, Math.max(0, (e.clientX - b.left) / b.width));
    }
    s.addEventListener("mousedown", function (e) { startX = frac(e); brush.setAttribute("visibility", "visible"); e.preventDefault(); });
    window.addEventListener("mousemove", function (e) {
      if (startX === null) return;
      var x = frac(e), a = Math.min(x, startX), b = Math.max(x, startX);
      brush.setAttribute("x", a * W); brush.setAttribute("width", Math.max((b - a) * W, 1));
    });
    window.addEventListener("mouseup", function (e) {
      if (startX === null) return;
      var x = frac(e), a = Math.min(x, startX), b = Math.max(x, startX);
      startX = null;
      brush.setAttribute("visibility", "hidden");
      if (b - a < 0.004) return; // a click, not a drag
      // Snap to whole bars so the selection matches what is highlighted.
      var i0 = Math.floor(a * n), i1 = Math.min(n - 1, Math.ceil(b * n) - 1);
      go({ from: T.start + i0 * T.bucket, to: T.start + (i1 + 1) * T.bucket - 1, page: {} });
    });
    wrap.appendChild(s);
    var axis = el("div", { cls: "toolbar" }, [
      el("span", { cls: "info", text: time(T.start) }), el("span", { cls: "info", text: "\u2192" }),
      el("span", { cls: "info", text: time(T.start + n * T.bucket) }),
      el("span", { cls: "info", text: "  (" + dur(T.bucket * 1000) + " per bar, peak " + num(max) + " packets)" })]);
    wrap.appendChild(axis);
    wrap.appendChild(el("div", { cls: "hint", text: "Drag across the chart to limit every tab to that time range." }));
    return wrap;
  }

  // renderLookFirst is the starting point: the most serious findings, each
  // one click from the traffic behind it.
  function renderLookFirst() {
    var list = S.findings || [], sv = S.severity || {}, body = el("div");
    if (!list.length) {
      body.appendChild(el("div", { cls: "note", text: "No detection fired on this capture. Start with the timeline and the busiest hosts below, " +
        "or search any tab. (Detections: tat rules.)" }));
      return panel("Look here first", body);
    }
    var t = el("table", { cls: "t look" }), tb = el("tbody");
    list.forEach(function (f) {
      var tr = el("tr", { cls: f.severity === "high" || f.severity === "medium" ? "anom" : "" }, [
        el("td", null, [sevBadge(f.severity)]),
        el("td", { cls: "wrap" }, [el("a", { cls: "ip", text: f.title, title: "Show the traffic behind this finding",
          onclick: function () { goEvidence(f); } })]),
        el("td", { cls: "num", text: num(f.count) })]);
      tb.appendChild(tr);
    });
    t.appendChild(tb);
    body.appendChild(t);
    var all = (sv.high || 0) + (sv.medium || 0) + (sv.low || 0) + (sv.info || 0);
    body.appendChild(el("div", { cls: "actions" }, [
      el("span", { cls: "info", text: num(sv.high || 0) + " high, " + num(sv.medium || 0) + " medium, " + num(sv.low || 0) + " low, " + num(sv.info || 0) + " info" }),
      el("button", { cls: "btn", text: all > list.length ? "All " + num(all) + " findings" : "Findings tab",
        onclick: function () { go({ tab: "findings", page: {} }); } })]));
    body.appendChild(el("div", { cls: "hint", text: "Findings are leads, not verdicts: each says why it may matter and what else it could be. Click one to see its traffic." }));
    return panel("Look here first", body);
  }
  function renderUnusual() {
    var A = DATA.ai, body = el("div");
    if (!A.unusual.length) {
      body.appendChild(el("div", { cls: "note", text: "Nothing stands out: no name, request, user agent or server name is clearly unlike the others." }));
    } else {
      var t = el("table", { cls: "t look" }), tb = el("tbody");
      A.unusual.forEach(function (u) {
        tb.appendChild(el("tr", null, [el("td", { text: AIKIND[u.kind] || u.kind }),
          el("td", { cls: "wrap" }, [el("a", { cls: "ip", text: u.text, title: "Show the traffic", onclick: function () { goAI(u); } })]),
          el("td", { cls: "num", text: Number(u.score).toFixed(2) }), el("td", { cls: "num", text: num(u.count) + "x" })]));
      });
      t.appendChild(tb);
      body.appendChild(t);
    }
    body.appendChild(el("div", { cls: "actions" }, [el("button", { cls: "btn", text: "AI tab", onclick: function () { go({ tab: "ai", page: {} }); } })]));
    body.appendChild(el("div", { cls: "hint", text: "Found by " + A.model + ". Unusual means unlike the rest of this capture, not proven bad." }));
    return panel("Unusual (AI)", body);
  }
  function renderNotesPanel() {
    var box = el("div");
    function show(list) {
      box.textContent = "";
      if (!list.length) { box.appendChild(el("div", { cls: "note", text: "None yet. Open any row and add a note or tag in its panel." })); return; }
      var t = el("table", { cls: "t" }), tb = el("tbody");
      list.forEach(function (n) {
        tb.appendChild(el("tr", null, [el("td", { cls: "mono", text: n.target }), el("td", { text: n.tag ? "#" + n.body : n.body }),
          el("td", { text: n.tag ? "" : time(n.ts) })]));
      });
      t.appendChild(tb);
      box.appendChild(t);
    }
    if (LIVE) getJSON("api/notes").then(function (j) { show(j.notes); }, function (e) { box.textContent = e.message; });
    else show(DATA.notes || []);
    return panel("Notes and tags", box);
  }

  function renderOverview() {
    var m = META, frag = document.createDocumentFragment();
    if (m.read_error) frag.appendChild(el("div", { cls: "warn", text: "Warning: " + m.read_error }));
    if (st.from || st.to || st.host || st.flow) frag.appendChild(el("div", { cls: "note",
      text: "The overview always covers the whole capture. The filters above apply to the other tabs." }));
    if (Number(m.truncated_pkts)) frag.appendChild(el("div", { cls: "warn",
      text: num(m.truncated_pkts) + " packets are truncated (snap length or a cut capture); their payload is incomplete." }));
    var span = 0;
    try { span = Number(BigInt(m.last_ts || 0) - BigInt(m.first_ts || 0)); } catch (e) { span = 0; }
    var sv = S.severity || {}, serious = (sv.high || 0) + (sv.medium || 0);
    frag.appendChild(el("div", { cls: "tiles" }, [
      tile(num(serious), "High and medium findings", serious ? "red" : "gray"),
      tile(num(m.packets), "Packets"), tile(bytes(m.bytes), "Bytes on wire"), tile(dur(span), "Duration", "gray"),
      tile(num(m.flows), "Flows", "green"), tile(num(m.hosts), "Hosts", "green"), tile(num(m.dns), "DNS messages", "green"),
      tile(num(m.http || 0), "HTTP requests", "green"), tile(num(m.tls || 0), "TLS handshakes", "green"),
      tile(num(S.tcp_retransmissions), "TCP retransmissions", S.tcp_retransmissions ? "orange" : "gray")
    ]));
    frag.appendChild(renderLookFirst());
    if (DATA.ai) frag.appendChild(renderUnusual());
    frag.appendChild(panel("Traffic over time", renderTimeline()));
    var g = el("div", { cls: "grid2" });
    g.appendChild(panel("Top hosts by bytes", smallTable(["IP", "Sent", "Received", "Flows out", "Flows in"],
      (S.top_hosts || []).map(function (h) { return [ipLink(h.ip), bytes(h.bytes_sent), bytes(h.bytes_recv), num(h.flows_out), num(h.flows_in)]; }),
      [0, 1, 1, 1, 1])));
    g.appendChild(panel("Protocols", smallTable(["Layer", "Name", "Packets", "Bytes"],
      (S.protocols || []).map(function (p) { return [p.layer, p.name, num(p.packets), bytes(p.bytes)]; }), [0, 0, 1, 1])));
    var tf = panel("Top flows by bytes", smallTable(["Client", "Server", "Proto", "Bytes", "State"],
      (S.top_flows || []).map(function (f) {
        return [ipLink(f.client, endpoint(f.client, f.cport, f.proto)), ipLink(f.server, endpoint(f.server, f.sport, f.proto)),
          proto(f.proto), bytes(f.bytes_out + f.bytes_in), stateBadge(f.state)];
      }), [0, 0, 0, 1, 0]));
    tf.classList.add("wide");
    g.appendChild(tf);
    g.appendChild(panel("Top server ports", smallTable(["Port", "Flows", "Bytes"],
      (S.top_ports || []).map(function (p) { return [p.port + "/" + proto(p.proto).toLowerCase(), num(p.flows), bytes(p.bytes)]; }), [0, 1, 1])));
    if ((S.tcp_states || []).length) g.appendChild(panel("TCP connection states", smallTable(["State", "Flows"],
      S.tcp_states.map(function (s) { return [stateBadge(s.name), num(s.count)]; }), [0, 1])));
    if ((S.top_dns_queries || []).length) g.appendChild(panel("Top DNS queries", smallTable(["Name", "Queries"],
      S.top_dns_queries.map(function (q) { return [q.name, num(q.count)]; }), [0, 1])));
    if ((S.dns_rcodes || []).length) g.appendChild(panel("DNS response codes", smallTable(["Code", "Responses"],
      S.dns_rcodes.map(function (r) { return [rcode(Number(r.name)), num(r.count)]; }), [0, 1])));
    if (LIVE || (DATA.notes || []).length) g.appendChild(renderNotesPanel());
    frag.appendChild(g);
    return frag;
  }

  function renderMeaningSearch() {
    var box = el("div", { cls: "panel" }), body = el("div", { cls: "body" });
    box.appendChild(el("h2", { text: "Search by meaning" }));
    box.appendChild(body);
    if (!LIVE || !DATA.ai.search) {
      body.appendChild(el("div", { cls: "note", text: "Search by meaning needs the model: open this case with tat-ai gui, or run tat ai search." }));
      return box;
    }
    var inp = el("input", { type: "search", placeholder: "for example: software update, login page, video streaming", "aria-label": "Search by meaning" });
    var res = el("div"), err = el("div", { cls: "err" }), timer = null, seqn = 0;
    inp.addEventListener("input", function () {
      clearTimeout(timer);
      timer = setTimeout(function () {
        var qv = inp.value.trim(), my = ++seqn;
        res.textContent = ""; err.textContent = "";
        if (!qv) return;
        getJSON("api/ai/search?q=" + encodeURIComponent(qv)).then(function (j) {
          if (my !== seqn) return;
          if (!j.results.length) { res.appendChild(el("div", { cls: "note", text: "No close matches." })); return; }
          res.appendChild(smallTable(["Match", "Kind", "Item", "Seen"], j.results.slice(0, 15).map(function (it) {
            return [Number(it.similarity).toFixed(2), AIKIND[it.kind] || it.kind,
              el("a", { cls: "ip", text: it.text, title: "Show the traffic", onclick: function () { goAI(it); } }), num(it.count)];
          }), [1, 0, 0, 1]));
        }, function (e) { if (my === seqn) err.textContent = e.message; });
      }, 300);
    });
    body.appendChild(el("div", { cls: "toolbar" }, [inp]));
    body.appendChild(err);
    body.appendChild(res);
    return box;
  }

  function renderTable(tab) {
    var T = TABS[tab], tbl = DATA.tables[tab], frag = document.createDocumentFragment();
    if (!LIVE && tab === "packets" && tbl.rows.length === 0 && tbl.total > 0) {
      frag.appendChild(el("div", { cls: "empty", text: "This capture has " + num(tbl.total) +
        " packets. Reports include packet rows only for captures up to 20,000 packets. Use tat packets or tat gui." }));
      return frag;
    }
    if (!LIVE && tbl.total > tbl.rows.length) frag.appendChild(el("div", { cls: "note",
      text: "This report holds the top " + num(tbl.rows.length) + " of " + num(tbl.total) + " " + T.title.toLowerCase() +
        ". Use tat " + tab + " or tat gui for all of them." }));
    if (!LIVE && st.host && !T.ip) frag.appendChild(el("div", { cls: "note",
      text: "Ports are grouped across all hosts; the host filter does not apply here. Run: tat ports <case> --host " + st.host }));
    if (HELP[tab]) frag.appendChild(el("div", { cls: "tabhelp", text: HELP[tab] }));
    if (tab === "ai") frag.appendChild(renderMeaningSearch());
    var EX = { flows: "flow.bytes > 1MB", hosts: "host.flows_out > 100", ports: "flow.sport == 443", dns: "dns.rcode == NXDOMAIN",
      http: "http.kind == pe", tls: "tls.self_signed == true", packets: "packet.flag == SYN", findings: "finding.severity == high",
      ai: "ai.unusual == true" };
    var input = el("input", { type: "search", value: st.q[tab] || "",
      placeholder: LIVE ? "Search text, or a filter like " + EX[tab] + " (see tat fields)" : "Filter rows (text match on every column)",
      "aria-label": "Filter rows" });
    var timer = null;
    input.addEventListener("input", function () {
      clearTimeout(timer);
      timer = setTimeout(function () { st.q[tab] = input.value; st.page[tab] = 0; writeHash(true); drawBody(); }, 150);
    });
    var info = el("span", { cls: "info" });
    var legend = el("span", { cls: "legend" }, [
      el("i", { cls: "sw anom" }), "anomaly", el("i", { cls: "sw hl" }), "highlight", el("i", { cls: "sw flow" }), "traffic"]);
    var errEl = el("div", { cls: "err" });
    var bar = [input, info];
    if (LIVE && tab !== "hosts" && tab !== "findings" && tab !== "ai") {
      var xb = el("button", { cls: "btn", text: "Export pcap", title: "Save the packets behind the rows shown (all pages) as a capture file" });
      xb.addEventListener("click", function () { download("api/export?" + listParams(tab).toString(), errEl, xb); });
      bar.push(xb);
    }
    bar.push(legend);
    frag.appendChild(el("div", { cls: "toolbar" }, bar));
    frag.appendChild(errEl);
    var table = el("table", { cls: "t" }), thead = el("thead"), tbody = el("tbody"), pager = el("div", { cls: "pager" });
    table.appendChild(thead); table.appendChild(tbody);
    frag.appendChild(table); frag.appendChild(pager);

    function drawHead() {
      thead.textContent = "";
      var s = st.sort[tab] || T.def, tr = el("tr");
      T.cols.forEach(function (col) {
        var sk = col.key;
        var hl = ((DATA.help || {})[tab] || {})[col.key];
        var th = el("th", { cls: "sort" + (col.num ? " num" : ""), text: col.h, title: (hl ? hl + ". " : "") + "Click to sort." });
        if (s.key === sk) th.appendChild(el("span", { cls: "arrow", text: s.desc ? "\u25bc" : "\u25b2" }));
        th.addEventListener("click", function () {
          var cur = st.sort[tab] || T.def;
          st.sort[tab] = { key: sk, desc: cur.key === sk ? !cur.desc : !!col.num };
          st.page[tab] = 0;
          writeHash(true); drawHead(); drawBody();
        });
        tr.appendChild(th);
      });
      thead.appendChild(tr);
    }
    var seq = 0;
    function drawBody() {
      var page = st.page[tab] || 0, my = ++seq;
      if (LIVE) info.textContent = "loading\u2026";
      getPage(tab, page).then(function (res) {
        if (my !== seq) return;
        errEl.textContent = "";
        var pages = Math.max(1, Math.ceil(res.total / PAGE));
        if (page >= pages && page > 0) { st.page[tab] = pages - 1; writeHash(true); drawBody(); return; }
        var q = res.filter ? "" : (st.q[tab] || "").toLowerCase().trim();
        tbody.textContent = "";
        res.rows.forEach(function (r) {
          var tr = el("tr");
          if (T.anom && T.anom(r)) tr.classList.add("anom");
          T.cols.forEach(function (col) {
            var td = el("td", { cls: (col.num ? "num " : "") + (col.cls || "") });
            if (col.node) { td.appendChild(col.node(r)); markNode(td, q); } else markText(td, cellText(col, r), q);
            if (st.host && r[col.key] === st.host) td.classList.add("hl");
            if (col.bad && col.bad(r)) td.classList.add("bad");
            tr.appendChild(td);
          });
          tr.addEventListener("click", function () {
            var s = tbody.querySelector("tr.sel");
            if (s) s.classList.remove("sel");
            tr.classList.add("sel");
            openDrawer(tab, r);
          });
          tbody.appendChild(tr);
        });
        var all = DATA.tables[tab].total;
        info.textContent = num(res.total) + (res.total === 1 ? " row" : " rows") + (res.total !== all ? " of " + num(all) : "");
        pager.textContent = "";
        if (!res.total) { tbody.appendChild(el("tr", null, [el("td", { colspan: T.cols.length, text: "No matching rows." })])); return; }
        if (pages > 1) {
          pager.appendChild(el("button", { cls: "btn", text: "\u2190 Prev", disabled: page === 0 ? "disabled" : null,
            onclick: function () { st.page[tab] = page - 1; writeHash(true); drawBody(); } }));
          pager.appendChild(el("span", { text: "Page " + (page + 1) + " of " + num(pages) }));
          pager.appendChild(el("button", { cls: "btn", text: "Next \u2192", disabled: page >= pages - 1 ? "disabled" : null,
            onclick: function () { st.page[tab] = page + 1; writeHash(true); drawBody(); } }));
        }
      }).catch(function (e) {
        if (my !== seq) return;
        tbody.textContent = ""; pager.textContent = ""; info.textContent = "";
        errEl.textContent = e.message;
      });
    }
    drawHead(); drawBody();
    return frag;
  }


  // ---------- network map ----------
  var MAPW = 1200, posCache = {};
  // Rules copied into an exported SVG so it looks the same outside the page.
  var MAP_SVG_CSS = "text{font:11px Helvetica,Arial,sans-serif;fill:#000}.sub{fill:#666;font-size:10px}" +
    ".edge{stroke:#9cc0ef;fill:none}.edge.bad{stroke:#e57373}.edge.sel{stroke:#e0b800}.dim{opacity:.18}" +
    ".nd{fill:#fff;stroke:#000;stroke-width:1.5}.nd.ext{stroke:#777}.nd.sel{fill:#fff3b0}.ring{fill:none;stroke:#000}" +
    ".dot{fill:#d32f2f}.col{fill:#999;font-size:11px;letter-spacing:1px}";
  function edgeVisible(e) {
    if (!st.from && !st.to) return true;
    return (e.spans || [[e.first, e.last]]).some(function (sp) {
      return (!st.from || sp[1] >= st.from) && (!st.to || sp[0] <= st.to);
    });
  }
  function hashStr(s) { var h = 2166136261; for (var i = 0; i < s.length; i++) { h ^= s.charCodeAt(i); h = Math.imul(h, 16777619); } return h >>> 0; }

  // Fruchterman-Reingold with a fixed seed, so the same capture always
  // draws the same way.
  function forceLayout(nodes, edges, H) {
    var n = nodes.length, pos = {}, W = MAPW, area = (W - 120) * (H - 120), k = 1.3 * Math.sqrt(area / Math.max(n, 1));
    var deg = {};
    edges.forEach(function (e) { deg[e.a] = (deg[e.a] || 0) + 1; deg[e.b] = (deg[e.b] || 0) + 1; });
    nodes.forEach(function (nd, i) {
      var a = (hashStr(nd.id) % 3600) / 3600 * 2 * Math.PI, r = 0.35 * Math.min(W, H) * (0.4 + (i % 7) / 10);
      pos[nd.id] = { x: W / 2 + r * Math.cos(a), y: H / 2 + r * Math.sin(a) };
    });
    var maxB = Math.max.apply(null, edges.map(function (e) { return e.bytes; }).concat([1]));
    var t = W / 8;
    for (var it = 0; it < 350; it++) {
      var disp = {};
      nodes.forEach(function (a) { disp[a.id] = { x: 0, y: 0 }; });
      for (var i = 0; i < n; i++) for (var j = i + 1; j < n; j++) {
        var p = pos[nodes[i].id], q = pos[nodes[j].id], dx = p.x - q.x, dy = p.y - q.y, d = Math.sqrt(dx * dx + dy * dy) || 0.01;
        // Hubs push each other apart harder, so two busy servers do not
        // end up on top of each other in the middle of their clients.
        var f = k * k / d * (1 + Math.min(deg[nodes[i].id] || 0, deg[nodes[j].id] || 0) / 8);
        disp[nodes[i].id].x += dx / d * f; disp[nodes[i].id].y += dy / d * f;
        disp[nodes[j].id].x -= dx / d * f; disp[nodes[j].id].y -= dy / d * f;
      }
      edges.forEach(function (e) {
        var p = pos[e.a], q = pos[e.b], dx = p.x - q.x, dy = p.y - q.y, d = Math.sqrt(dx * dx + dy * dy) || 0.01;
        var w = 0.6 + Math.log(1 + e.bytes) / Math.log(1 + maxB), f = d * d / k * w;
        disp[e.a].x -= dx / d * f; disp[e.a].y -= dy / d * f;
        disp[e.b].x += dx / d * f; disp[e.b].y += dy / d * f;
      });
      nodes.forEach(function (a) {
        var d = disp[a.id], l = Math.sqrt(d.x * d.x + d.y * d.y) || 0.01, p = pos[a.id];
        p.x += d.x / l * Math.min(l, t); p.y += d.y / l * Math.min(l, t);
        // gentle pull to the centre keeps separate islands on screen
        p.x += (W / 2 - p.x) * 0.01; p.y += (H / 2 - p.y) * 0.01;
        p.x = Math.min(W - 70, Math.max(70, p.x)); p.y = Math.min(H - 40, Math.max(40, p.y));
      });
      t *= 0.985;
    }
    // Collision pass: keep nodes (sized by bytes) from overlapping.
    var maxN = Math.max.apply(null, nodes.map(function (a) { return a.bytes; }).concat([1]));
    function rad(a) { return 5 + 17 * Math.sqrt(a.bytes / maxN); }
    for (var pass = 0; pass < 60; pass++) {
      var moved = false;
      for (var a = 0; a < n; a++) for (var b2 = a + 1; b2 < n; b2++) {
        var p1 = pos[nodes[a].id], p2 = pos[nodes[b2].id], ddx = p2.x - p1.x, ddy = p2.y - p1.y;
        var dd = Math.sqrt(ddx * ddx + ddy * ddy) || 0.01, need = rad(nodes[a]) + rad(nodes[b2]) + 26;
        if (dd < need) {
          var push = (need - dd) / 2, ux = ddx / dd, uy = ddy / dd;
          if (dd < 0.5) { ux = Math.cos(a + b2); uy = Math.sin(a + b2); }
          p1.x -= ux * push; p1.y -= uy * push; p2.x += ux * push; p2.y += uy * push;
          moved = true;
        }
      }
      if (!moved) break;
    }
    nodes.forEach(function (a) {
      var p = pos[a.id];
      p.x = Math.min(W - 70, Math.max(70, p.x)); p.y = Math.min(H - 40, Math.max(40, p.y));
    });
    return pos;
  }

  // Local hosts left, DNS servers in the middle, internet hosts right.
  function splitLayout(nodes) {
    var cols = { local: [], mid: [], ext: [] }, pos = {}, wrapped = {};
    nodes.forEach(function (nd) { cols[nd.local ? (nd.dns ? "mid" : "local") : "ext"].push(nd); });
    // Long columns wrap into sub-columns of at most PER rows.
    var PER = 36;
    var rows = Math.min(PER, Math.max(cols.local.length, cols.mid.length, cols.ext.length, 1)), H = Math.max(560, rows * 26 + 110);
    [["local", 0.16], ["mid", 0.5], ["ext", 0.84]].forEach(function (c) {
      var list = cols[c[0]].sort(function (a, b) { return b.bytes - a.bytes || (a.id < b.id ? -1 : 1); });
      var sub = Math.ceil(list.length / PER) || 1, per = Math.ceil(list.length / sub);
      var gap = sub > 1 ? Math.min(110, (MAPW / 3 - 180) / (sub - 1)) : 0;
      list.forEach(function (nd, i) {
        var sc = Math.floor(i / per), row = i % per, step = (H - 110) / per;
        pos[nd.id] = { x: MAPW * c[1] + (sc - (sub - 1) / 2) * gap, y: 80 + step * (row + 0.5) };
        if (sub > 1) wrapped[nd.id] = 1;
      });
    });
    return { pos: pos, H: H, wrapped: wrapped };
  }

  function renderMap() {
    var G = DATA.graph, frag = document.createDocumentFragment();
    if (!G || !G.nodes.length) { frag.appendChild(el("div", { cls: "empty", text: "No IP conversations in this capture." })); return frag; }
    var edges = G.edges.filter(edgeVisible), used = {};
    edges.forEach(function (e) { used[e.a] = used[e.b] = 1; });
    var nodes = G.nodes.filter(function (n) { return used[n.id] || (!st.from && !st.to); });
    var byId = {};
    nodes.forEach(function (n) { byId[n.id] = n; });
    edges = edges.filter(function (e) { return byId[e.a] && byId[e.b]; });

    function layoutBtn(id, label) {
      return el("button", { cls: "btn" + (st.layout === id ? " on" : ""), text: label, onclick: function () { go({ layout: id }, true); } });
    }
    var exp = el("button", { cls: "btn", text: "Export SVG" });
    var legend = el("span", { cls: "legend" }, [
      el("i", { cls: "sw anom" }), "anomaly", el("i", { cls: "sw hl" }), "selected", el("i", { cls: "sw flow" }), "traffic"]);
    frag.appendChild(el("div", { cls: "toolbar" }, [layoutBtn("force", "Clusters"), layoutBtn("split", "Local | Internet"), exp,
      el("span", { cls: "info", text: num(nodes.length) + " hosts, " + num(edges.length) + " connections" +
        (st.from || st.to ? " in the selected time range" : "") }), legend]));
    if (G.total_hosts > G.nodes.filter(function (n) { return !n.group; }).length)
      frag.appendChild(el("div", { cls: "note", text: "Showing the busiest hosts; the other " +
        num(G.total_hosts - G.nodes.filter(function (n) { return !n.group; }).length) + " are grouped by subnet (square nodes)." }));

    var H, pos, key = st.layout + "|" + nodes.map(function (n) { return n.id; }).join(",");
    var wrapped = {};
    if (st.layout === "split") { var sl = splitLayout(nodes); H = sl.H; wrapped = sl.wrapped; pos = posCache[key] || sl.pos; }
    else { H = 680; pos = posCache[key] || forceLayout(nodes, edges, H); }
    posCache[key] = pos;

    var root = svg("svg", { viewBox: "0 0 " + MAPW + " " + H, "class": "map", role: "img",
      "aria-label": "Network map: hosts and the connections between them" });
    var vp = svg("g", {}), view = { x: 0, y: 0, k: 1 };
    function applyView() { vp.setAttribute("transform", "translate(" + view.x + "," + view.y + ") scale(" + view.k + ")"); }
    root.appendChild(vp);
    if (st.layout === "split") [["LOCAL NETWORK", 0.16], ["DNS SERVERS", 0.5], ["INTERNET", 0.84]].forEach(function (c) {
      var t = svg("text", { x: MAPW * c[1], y: 40, "text-anchor": "middle", "class": "col" }); t.textContent = c[0]; vp.appendChild(t);
    });

    var maxE = Math.max.apply(null, edges.map(function (e) { return e.bytes; }).concat([1]));
    var maxN = Math.max.apply(null, nodes.map(function (n) { return n.bytes; }).concat([1]));
    var lines = [];
    edges.forEach(function (e) {
      var touches = st.host && (e.a === st.host || e.b === st.host);
      var cls = "edge" + (e.anom ? " bad" : "") + (touches ? " sel" : "") + (st.host && !touches ? " dim" : "");
      var ln = svg("line", { "class": cls, "stroke-width": (1 + 5 * Math.log(1 + e.bytes) / Math.log(1 + maxE)).toFixed(2) });
      var tt = svg("title", {});
      tt.textContent = e.a + " \u2194 " + e.b + "\n" + num(e.flows) + " flows, " + bytes(e.bytes) +
        (e.anom ? ", " + num(e.anom) + " with anomalies" : "") + "\n" + e.ports.join("  ") + "\nclick: show these flows";
      ln.appendChild(tt);
      var grouped = byId[e.a].group || byId[e.b].group;
      ln.addEventListener("click", function () { if (!grouped) go({ tab: "flows", host: e.a, peer: e.b, page: {} }); });
      vp.appendChild(ln);
      lines.push({ e: e, el: ln });
    });
    function place() {
      lines.forEach(function (l) {
        var p = pos[l.e.a], q = pos[l.e.b];
        l.el.setAttribute("x1", p.x); l.el.setAttribute("y1", p.y); l.el.setAttribute("x2", q.x); l.el.setAttribute("y2", q.y);
      });
    }
    // On busy maps only the important hosts get a label; the rest show it
    // on hover.
    var rank = {};
    nodes.slice().sort(function (a, b) { return b.bytes - a.bytes; }).forEach(function (n, i) { rank[n.id] = i; });
    function labelled(nd) {
      return nodes.length <= 40 || rank[nd.id] < 12 || nd.peers >= 6 || nd.group || nd.anom || flagged(nd.id) || nd.id === st.host;
    }
    var drag = null;
    nodes.forEach(function (nd) {
      var r = 5 + 17 * Math.sqrt(nd.bytes / maxN), sel = st.host === nd.id;
      var gEl = svg("g", { "class": "node" + (st.host && !sel && !edges.some(function (e) {
        return (e.a === st.host && e.b === nd.id) || (e.b === st.host && e.a === nd.id); }) ? " dim" : "") });
      var shape = nd.group
        ? svg("rect", { x: -r, y: -r, width: 2 * r, height: 2 * r, "class": "nd" + (nd.local ? "" : " ext") + (sel ? " sel" : "") })
        : svg("circle", { r: r, "class": "nd" + (nd.local ? "" : " ext") + (sel ? " sel" : "") });
      gEl.appendChild(shape);
      if (nd.dns && !nd.group) gEl.appendChild(svg("circle", { r: r + 4, "class": "ring" }));
      if (nd.anom || flagged(nd.id)) gEl.appendChild(svg("circle", { cx: r * 0.75, cy: -r * 0.75, r: 4, "class": "dot" }));
      // Split layout: labels face outward, or sit below in wrapped columns.
      var side = st.layout === "split" && !wrapped[nd.id] ? (nd.local ? (nd.dns ? 0 : -1) : 1) : 0;
      var tx = side * (r + 8), anchor = side < 0 ? "end" : side > 0 ? "start" : "middle", ty = side ? 4 : r + 14;
      var t1 = svg("text", { x: tx, y: ty, "text-anchor": anchor }); t1.textContent = nd.id;
      if (labelled(nd)) gEl.appendChild(t1);
      if (nd.label && labelled(nd)) {
        var t2 = svg("text", { x: tx, y: ty + 12, "text-anchor": anchor, "class": "sub" });
        t2.textContent = nd.label.length > 30 ? nd.label.slice(0, 29) + "\u2026" : nd.label; gEl.appendChild(t2);
      }
      var tt = svg("title", {});
      tt.textContent = nd.id + (nd.label ? " (" + nd.label + ")" : "") + "\n" + bytes(nd.bytes) + ", " + num(nd.flows) + " flows, " +
        num(nd.peers) + " peers" + (nd.anom ? "\nhas anomalies" : "") + (flagged(nd.id) ? "\nnamed in a " + DATA.flagged[nd.id] + " finding" : "") + (nd.group ? "" : "\nclick: select   double-click: its flows");
      gEl.appendChild(tt);
      function setPos() { gEl.setAttribute("transform", "translate(" + pos[nd.id].x + "," + pos[nd.id].y + ")"); }
      setPos();
      gEl.addEventListener("mousedown", function (ev) { ev.stopPropagation(); drag = { nd: nd, set: setPos, moved: false }; ev.preventDefault(); });
      gEl.addEventListener("click", function () {
        if (drag && drag.moved) return;
        if (!nd.group || LIVE) go({ host: st.host === nd.id ? "" : nd.id, peer: "" }, true);
      });
      gEl.addEventListener("dblclick", function () { if (!nd.group || LIVE) go({ tab: "flows", host: nd.id, peer: "", page: {} }); });
      vp.appendChild(gEl);
    });
    place();

    function toView(ev) {
      var m = root.getScreenCTM().inverse(), pt = root.createSVGPoint();
      pt.x = ev.clientX; pt.y = ev.clientY; pt = pt.matrixTransform(m);
      return { x: (pt.x - view.x) / view.k, y: (pt.y - view.y) / view.k, sx: pt.x, sy: pt.y };
    }
    var pan = null;
    root.addEventListener("mousedown", function (ev) { var p = toView(ev); pan = { sx: p.sx, sy: p.sy, x: view.x, y: view.y }; });
    root.addEventListener("mousemove", function (ev) {
      if (drag) { var p = toView(ev); pos[drag.nd.id] = { x: p.x, y: p.y }; drag.moved = true; drag.set(); place(); }
      else if (pan) { var q = toView(ev); view.x = pan.x + q.sx - pan.sx; view.y = pan.y + q.sy - pan.sy; applyView(); }
    });
    window.addEventListener("mouseup", function () { pan = null; setTimeout(function () { drag = null; }, 0); });
    root.addEventListener("wheel", function (ev) {
      ev.preventDefault();
      var p = toView(ev), k = Math.min(6, Math.max(0.3, view.k * Math.exp(-ev.deltaY * 0.0015)));
      view.x = p.sx - p.x * k; view.y = p.sy - p.y * k; view.k = k; applyView();
    }, { passive: false });

    exp.addEventListener("click", function () {
      var c = root.cloneNode(true);
      c.setAttribute("xmlns", "http://www.w3.org/2000/svg");
      var style = document.createElementNS(SVGNS, "style"); style.textContent = MAP_SVG_CSS;
      c.insertBefore(style, c.firstChild);
      var bg = svg("rect", { width: "100%", height: "100%", fill: "#fff" }); c.insertBefore(bg, style.nextSibling);
      var url = URL.createObjectURL(new Blob([new XMLSerializer().serializeToString(c)], { type: "image/svg+xml" }));
      var a = el("a", { href: url, download: (META.pcap_name || "capture").replace(/[^\w.-]+/g, "_") + "-map.svg" });
      document.body.appendChild(a); a.click(); a.remove();
      setTimeout(function () { URL.revokeObjectURL(url); }, 1000);
    });
    var wrap = el("div", { cls: "panel mapwrap" }, [root]);
    frag.appendChild(wrap);
    frag.appendChild(el("div", { cls: "note", text: "Drag a host to move it, drag the background to pan, scroll to zoom. " +
      "Click a host to select it, double-click to see its flows, click a line to see the flows between two hosts. " +
      "Circles are single hosts (gray outline: internet), squares are grouped subnets, a ring marks a DNS server." }));
    return frag;
  }

  function render() {
    renderTabs(); renderChips();
    main.textContent = "";
    main.appendChild(st.tab === "overview" ? renderOverview() : st.tab === "map" ? renderMap() : renderTable(st.tab));
  }

  if (LIVE) document.querySelector(".top").appendChild(el("a", { cls: "navlink", href: "/cases", text: "All cases" }));
  document.getElementById("file").textContent = (META.pcap_name || "capture") + "  \u00b7  " + bytes(META.pcap_size) +
    "  \u00b7  " + (META.format || "");
  document.getElementById("foot").textContent = (LIVE ? "Live dashboard, started " : "Generated ") + DATA.generated + " by tat " + DATA.version +
    "  \u00b7  sha256 " + (META.pcap_sha256 || "") + "  \u00b7  times are UTC";
  window.addEventListener("popstate", function () { readHash(); closeDrawer(); render(); });
  readHash();
  render();
})();
