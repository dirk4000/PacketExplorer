// v0.9: native protocol basics and capture export. No external decoder.
Object.assign(BASE_FIELDS, {
  dns: "DNS message",
  "dns.id": "Transaction ID",
  "dns.flags.response": "DNS response",
  "dns.qry.name": "DNS question name",
  "dns.qry.type": "DNS question type",
  "dns.count.answers": "Answer count",
  http: "HTTP/1.x header",
  "http.request.method": "HTTP method",
  "http.request.uri": "Request target",
  "http.host": "Host",
  "http.response.code": "HTTP status",
  tls: "TLS record",
  "tls.record.version": "TLS record version",
  "tls.handshake.type": "TLS handshake type",
  "tls.handshake.extensions_server_name": "TLS SNI",
  "ip.id": "IPv4 identification",
  "ip.flags.mf": "More fragments",
  "ip.frag_offset": "Fragment offset (bytes)",
  "tcp.analysis.retransmission": "Repeated TCP sequence range (suspected)",
  "tcp.analysis.out_of_order": "Earlier unseen TCP sequence range",
  "tcp.analysis.lost_segment": "Observed TCP sequence gap",
  "tcp.analysis.duplicate_ack": "Repeated pure ACK (suspected)",
  "tcp.analysis.zero_window": "Advertised zero window",
});
// Native header decoders (first complete PDU in a transport packet, no stream decryption).
Object.assign(BASE_FIELDS, {
  opcua: "OPC UA TCP",
  "opcua.message_type": "UA message type",
  "opcua.chunk_type": "Chunk type",
  "opcua.message_size": "Message size",
  "opcua.secure_channel_id": "Secure channel ID",
  "opcua.token_id": "Symmetric security token ID",
  someip: "SOME/IP",
  "someip.service_id": "Service ID",
  "someip.method_id": "Method/event ID",
  "someip.length": "Length after first 8 bytes",
  "someip.client_id": "Client ID",
  "someip.session_id": "Session ID",
  "someip.protocol_version": "Protocol version",
  "someip.interface_version": "Interface version",
  "someip.message_type": "Message type",
  "someip.return_code": "Return code",
  "someip.sd": "Service discovery",
  "someip.sd.flags": "SD flags",
  "someip.sd.entry_type": "Entry types",
  "someip.sd.service_id": "SD service IDs",
  "someip.sd.instance_id": "SD instance IDs",
  "someip.sd.ttl": "SD TTL (s)",
  mqtt: "MQTT",
  "mqtt.type": "Control packet type",
  "mqtt.remaining_length": "Remaining length",
  "mqtt.qos": "Publish QoS",
  "mqtt.dup": "Publish DUP",
  "mqtt.retain": "Publish retain",
  "mqtt.topic": "Publish topic",
  "mqtt.packet_id": "Packet identifier",
  "trdp.md": "TRDP MD",
  "trdp.md.reply_status": "Reply status",
  "trdp.md.session_id": "Session UUID bytes (hex)",
  "trdp.md.reply_timeout_us": "Reply timeout (us)",
  "trdp.md.src_uri": "Source URI user",
  "trdp.md.dst_uri": "Destination URI user",
});
function extendedApplication(a, d, sp, dp, kind, put, group, forced = null) {
  const n = a.length,
    u16 = (i) => d.getUint16(i),
    u32 = (i) => d.getUint32(i),
    str = (i, l) => new TextDecoder().decode(a.subarray(i, i + l)),
    port = (x) => sp === x || dp === x;
  if (
    (!forced || forced === "TRDP MD") &&
    port(17225) &&
    n >= 116 &&
    a[4] === 1 &&
    [0x4d6e, 0x4d72, 0x4d70, 0x4d71, 0x4d63, 0x4d65].includes(u16(6)) &&
    u32(20) <= n - 116
  ) {
    group("TRDP MD");
    put("trdp", true);
    put("trdp.md", true);
    put("trdp.sequence", u32(0), 0, 4);
    put("trdp.version", u16(4), 4, 2);
    put("trdp.msgtype", u16(6), 6, 2);
    put("trdp.comid", u32(8), 8, 4);
    put("trdp.dataset_length", u32(20), 20, 4);
    put("trdp.md.reply_status", d.getInt32(24), 24, 4);
    put(
      "trdp.md.session_id",
      Array.from(a.subarray(28, 44), (b) => b.toString(16).padStart(2, "0")).join(""),
      28,
      16
    );
    put("trdp.md.reply_timeout_us", u32(44), 44, 4);
    put("trdp.md.src_uri", str(48, 32).split("\0")[0], 48, 32);
    put("trdp.md.dst_uri", str(80, 32).split("\0")[0], 80, 32);
    return ["TRDP MD", str(6, 2) + " ComID=" + u32(8)];
  }
  if (kind === "TCP" && (!forced || forced === "OPC UA") && n >= 8) {
    const header = uaTcpHeader(a, 0);
    if (header && header.length <= n) {
      const { type: t, chunk: ch, length: size } = header,
        secure = ["OPN", "MSG", "CLO"].includes(t);
      group("OPC UA");
      put("opcua", true);
      put("opcua.message_type", t, 0, 3);
      put("opcua.chunk_type", ch, 3, 1);
      put("opcua.message_size", size, 4, 4);
      if (secure) {
        put("opcua.secure_channel_id", d.getUint32(8, true), 8, 4);
      }
      if (["MSG", "CLO"].includes(t) && size >= 16) {
        put("opcua.token_id", d.getUint32(12, true), 12, 4);
      }
      return ["OPC UA", t + " " + ch + " Len=" + size];
    }
  }
  if (kind === "TCP" && (!forced || forced === "MQTT") && port(1883) && n >= 2) {
    const type = a[0] >> 4,
      flags = a[0] & 15,
      qos = (flags >> 1) & 3;
    let q = 1,
      len = 0,
      m = 1,
      done = false;
    for (let i = 0; i < 4 && q < n; i++) {
      const b = a[q++];
      len += (b & 127) * m;
      if (!(b & 128)) {
        done = true;
        break;
      }
      m *= 128;
    }
    if (
      done &&
      type >= 1 &&
      type <= 14 &&
      q + len <= n &&
      (type === 3 ? qos !== 3 : flags === ([6, 8, 10].includes(type) ? 2 : 0))
    ) {
      const end = q + len,
        remainingBytes = q - 1;
      let topic = null,
        pid = null;
      if (type === 3) {
        if (q + 2 > end) {
          return null;
        }
        const l = u16(q);
        if (q + 2 + l + (qos ? 2 : 0) > end) {
          return null;
        }
        topic = [str(q + 2, l), q + 2, l];
        q += 2 + l;
        if (qos) {
          pid = [u16(q), q];
        }
      } else if ([4, 5, 6, 7, 8, 9, 10, 11].includes(type) && q + 2 <= end) {
        pid = [u16(q), q];
      }
      group("MQTT");
      put("mqtt", true);
      put("mqtt.type", type, 0, 1);
      put("mqtt.remaining_length", len, 1, remainingBytes);
      if (type === 3) {
        put("mqtt.qos", qos, 0, 1);
        put("mqtt.dup", !!(flags & 8), 0, 1);
        put("mqtt.retain", !!(flags & 1), 0, 1);
        put("mqtt.topic", ...topic);
      }
      if (pid) {
        put("mqtt.packet_id", ...pid, 2);
      }
      return [
        "MQTT",
        [
          "",
          "CONNECT",
          "CONNACK",
          "PUBLISH",
          "PUBACK",
          "PUBREC",
          "PUBREL",
          "PUBCOMP",
          "SUBSCRIBE",
          "SUBACK",
          "UNSUBSCRIBE",
          "UNSUBACK",
          "PINGREQ",
          "PINGRESP",
          "DISCONNECT",
        ][type] + (topic ? " " + topic[0] : ""),
      ];
    }
  }
  if (
    (!forced || forced === "SOME/IP") &&
    n >= 16 &&
    (port(30490) || port(30500) || port(30501)) &&
    a[12] === 1 &&
    u32(4) >= 8 &&
    u32(4) + 8 <= n &&
    [0, 1, 2, 0x20, 0x21, 0x22, 0x80, 0x81, 0xa0, 0xa1].includes(a[14])
  ) {
    const end = u32(4) + 8,
      sd = u32(0) === 0xffff8100;
    group("SOME/IP");
    put("someip", true);
    put("someip.service_id", u16(0), 0, 2);
    put("someip.method_id", u16(2), 2, 2);
    put("someip.length", u32(4), 4, 4);
    put("someip.client_id", u16(8), 8, 2);
    put("someip.session_id", u16(10), 10, 2);
    put("someip.protocol_version", a[12], 12, 1);
    put("someip.interface_version", a[13], 13, 1);
    put("someip.message_type", a[14], 14, 1);
    put("someip.return_code", a[15], 15, 1);
    if (kind === "UDP" && a[14] & 32 && end >= 20) {
      const tp = u32(16);
      put("someip.tp", true);
      put("someip.tp.offset", tp - (tp % 16), 16, 4);
      put("someip.tp.more", !!(tp & 1), 16, 4);
      put("someip.tp.reserved", (tp >> 1) & 7, 16, 4);
    }
    if (sd && end >= 28 && a[13] === 1 && a[14] === 2) {
      const l = u32(20),
        stop = 24 + l;
      if (l % 16 === 0 && stop + 4 <= end && stop + 4 + u32(stop) <= end) {
        group("SOME/IP-SD");
        put("someip.sd", true);
        put("someip.sd.flags", a[16], 16, 1);
        const types = [],
          services = [],
          instances = [],
          ttls = [];
        for (let q = 24; q < stop; q += 16) {
          types.push(a[q]);
          services.push(u16(q + 4));
          instances.push(u16(q + 6));
          ttls.push((a[q + 9] << 16) | (a[q + 10] << 8) | a[q + 11]);
        }
        put("someip.sd.entry_type", types, 24, l);
        put("someip.sd.service_id", services, 24, l);
        put("someip.sd.instance_id", instances, 24, l);
        put("someip.sd.ttl", ttls, 24, l);
      }
    }
    return ["SOME/IP", "Service=" + u16(0) + " Method=" + u16(2) + " Session=" + u16(10)];
  }
  return null;
}

const NTP_FIELDS = {
  ntp: "NTP client/server message",
  "ntp.version": "NTP version",
  "ntp.mode": "NTP mode (3 client, 4 server)",
  "ntp.stratum": "NTP stratum",
  "ntp.leap": "Leap indicator",
  "ntp.poll": "Poll exponent",
  "ntp.precision": "Clock precision exponent",
  "ntp.root_delay_ms": "Root delay (ms)",
  "ntp.root_dispersion_ms": "Root dispersion (ms)",
  "ntp.reference_id": "Reference identifier (hex)",
  "ntp.reference_timestamp": "Raw 64-bit NTP reference timestamp (hex)",
  "ntp.origin_timestamp": "Raw 64-bit NTP origin timestamp (hex)",
  "ntp.receive_timestamp": "Raw 64-bit NTP receive timestamp (hex)",
  "ntp.transmit_timestamp": "Raw 64-bit NTP transmit timestamp (hex)",
};
Object.assign(BASE_FIELDS, NTP_FIELDS);
function nativeNtp(a, d, sp, dp, kind, put, group) {
  if (kind !== "UDP" || (sp !== 123 && dp !== 123) || a.length < 48) {
    return null;
  }
  const version = (a[0] >> 3) & 7,
    mode = a[0] & 7;
  if (version < 3 || version > 4 || ![3, 4].includes(mode)) {
    return null;
  }
  const hex = (o, n) =>
    Array.from(a.subarray(o, o + n), (b) => b.toString(16).padStart(2, "0")).join("");
  group("Network Time Protocol");
  put("ntp", true);
  put("ntp.leap", a[0] >> 6, 0, 1);
  put("ntp.version", version, 0, 1);
  put("ntp.mode", mode, 0, 1);
  put("ntp.stratum", a[1], 1, 1);
  put("ntp.poll", d.getInt8(2), 2, 1);
  put("ntp.poll_seconds", 2 ** d.getInt8(2));
  if (mode === 4) {
    put("ntp.server_unsynchronized", a[0] >> 6 === 3 || a[1] >= 16 || a[1] === 0);
    if (a[1] === 0) {
      put("ntp.kiss_code", String.fromCharCode(...a.subarray(12, 16)), 12, 4);
    }
  }
  put("ntp.precision", d.getInt8(3), 3, 1);
  put("ntp.root_delay_ms", (d.getInt32(4) * 1000) / 65536, 4, 4);
  put("ntp.root_dispersion_ms", (d.getUint32(8) * 1000) / 65536, 8, 4);
  put("ntp.reference_id", hex(12, 4), 12, 4);
  for (const [key, o] of [
    ["reference", 16],
    ["origin", 24],
    ["receive", 32],
    ["transmit", 40],
  ]) {
    put("ntp." + key + "_timestamp", hex(o, 8), o, 8);
  }
  return [
    "NTP",
    `NTPv${version} ${mode === 3 ? "Client request" : "Server response"} · Stratum ${a[1]}`,
  ];
}

const INFRA_FIELDS = {
  ptp: "Precision Time Protocol v2",
  "ptp.transport_specific": "PTP transport-specific nibble",
  "ptp.version": "PTP version",
  "ptp.message_type": "PTP message type",
  "ptp.domain": "PTP domain",
  "ptp.source_clock": "Source clock identity",
  "ptp.source_port": "Source port number",
  "ptp.sequence_id": "PTP sequence ID",
  "ptp.correction_ns": "Correction field (ns)",
  "ptp.flags": "PTP flags",
  "ptp.log_interval": "Log message interval",
  "ptp.length": "PTP message length",
  dhcp: "DHCPv4",
  "dhcp.xid": "Transaction ID",
  "dhcp.type": "DHCP message type",
  "dhcp.client_ip": "Client IP",
  "dhcp.your_ip": "Offered IP",
  "dhcp.client_mac": "Client MAC",
  "dhcp.server_id": "Server identifier",
  "dhcp.requested_ip": "Requested IP",
  "dhcp.lease_seconds": "Lease duration",
  "dhcp.options_truncated": "Incomplete options",
  lldp: "Link Layer Discovery Protocol",
  "lldp.chassis_id": "Chassis identifier (hex)",
  "lldp.port_id": "Port identifier (hex)",
  "lldp.ttl": "Time to live (s)",
  "lldp.system_name": "System name",
  "lldp.port_description": "Port description",
  "lldp.system_description": "System description",
  "lldp.truncated": "Incomplete TLV",
  "arp.src.proto_ipv4": "Sender IPv4",
  "arp.dst.proto_ipv4": "Target IPv4",
  "arp.src.hw_mac": "Sender MAC",
  "arp.dst.hw_mac": "Target MAC",
  "icmp.code": "ICMP code",
  "icmp.ident": "Echo identifier",
  "icmp.seq": "Echo sequence",
  "icmpv6.code": "ICMPv6 code",
  "icmpv6.ident": "Echo identifier",
  "icmpv6.seq": "Echo sequence",
  "tcp.options.sack.left": "SACK block left edges",
  "tcp.options.sack.right": "SACK block right edges",
  "ntp.poll_seconds": "Advertised poll interval (s)",
  "ntp.server_unsynchronized": "Server advertises unsynchronized clock",
  "ntp.kiss_code": "Stratum-zero reference ID",
};
Object.assign(
  BASE_FIELDS,
  {
    "someip.tp": "SOME/IP-TP segment",
    "someip.tp.offset": "Payload byte offset",
    "someip.tp.more": "More segments flag",
    "someip.tp.reserved": "Reserved TP bits",
    "someip.tp.status": "TP reconstruction status",
    "someip.tp.reassembled_in": "Completion frame",
  },
  INFRA_FIELDS,
  {
    igmp: "Internet Group Management Protocol",
    "igmp.type": "IGMP type",
    "igmp.group": "Reported / queried multicast group(s)",
    "igmp.record_type": "IGMPv3 group record types",
    "igmp.source": "IGMPv3 listed source addresses",
    "igmp.truncated": "Incomplete IGMP group record",
  }
);
for (const k of "syslog syslog.priority syslog.facility syslog.level syslog.version syslog.timestamp syslog.hostname syslog.appname syslog.procid syslog.msgid syslog.structured_data syslog.msg syslog.truncated syslog.decode_error dns.response_in dns.response_to dns.time dns.flags dns.flags.authoritative dns.flags.truncated dns.flags.recdesired dns.flags.recavail dns.flags.authenticated dns.flags.checkdisable dns.flags.opcode dns.flags.rcode dns.count.queries dns.count.auth_rr dns.count.add_rr dns.qry.class dns.resp.name dns.resp.type dns.resp.ttl dns.resp.class dns.a dns.aaaa dns.cname dns.ns dns.dname dns.ptr.domain_name dns.mx.preference dns.mx.mail_exchange dns.srv.priority dns.srv.weight dns.srv.port dns.srv.target dns.txt dns.soa.mname dns.soa.rname dns.soa.serial dns.soa.refresh dns.soa.retry dns.soa.expire dns.soa.minimum dns.decode_error dns.decode_limited mdns llmnr dhcp.type.bootp dhcp.hw.type dhcp.hw.len dhcp.hops dhcp.id dhcp.secs dhcp.flags dhcp.server_ip dhcp.relay_ip dhcp.ip.client dhcp.ip.your dhcp.ip.server dhcp.ip.relay dhcp.option.type dhcp.option.subnet_mask dhcp.option.router dhcp.option.domain_name_server dhcp.option.hostname dhcp.option.domain_name dhcp.option.broadcast_address dhcp.option.ntp_server dhcp.option.requested_ip_address dhcp.option.ip_address_lease_time dhcp.option.dhcp dhcp.option.dhcp_server_id dhcp.option.parameter_request_list dhcp.option.renewal_time_value dhcp.option.rebinding_time_value dhcp.option.vendor_class_id dhcp.option.client_id dhcp.option.tftp_server_name dhcp.option.bootfile_name dhcpv6 dhcpv6.msgtype dhcpv6.xid dhcpv6.hopcount dhcpv6.linkaddr dhcpv6.peeraddr dhcpv6.option.type dhcpv6.client_id dhcpv6.server_id dhcpv6.iaaddr.ip dhcpv6.dns_server dhcpv6.status_code dhcpv6.truncated dhcpv6.decode_error arp.hw.type arp.proto.type arp.hw.size arp.proto.size arp.isgratuitous arp.isprobe arp.isannouncement igmp.checksum igmp.version igmp.max_resp igmp.max_response_ms igmp.qrv igmp.s igmp.qqic igmp.num_src igmp.num_grp_recs igmp.decode_limited igmp.maddr icmp.checksum icmp.mtu icmp.embedded.ip.src icmp.embedded.ip.dst icmp.embedded.ip.proto icmp.redir_gw icmpv6.checksum icmpv6.mtu icmpv6.embedded.ipv6.src icmpv6.embedded.ipv6.dst icmpv6.nd.ra.cur_hop_limit icmpv6.nd.ra.flag.m icmpv6.nd.ra.flag.o icmpv6.nd.ra.router_lifetime icmpv6.nd.ra.reachable_time icmpv6.nd.ra.retrans_timer icmpv6.nd.ns.target_address icmpv6.nd.na.target_address icmpv6.nd.na.flag.r icmpv6.nd.na.flag.s icmpv6.nd.na.flag.o icmpv6.nd.redirect.target_address icmpv6.nd.redirect.destination_address icmpv6.nd.truncated icmpv6.opt.type mld mld.version mld.group mld.num_records mld.max_response_code mld.qrv mld.qqic mld.num_sources mld.truncated lldp.chassis.subtype lldp.chassis.id lldp.port.subtype lldp.port.id lldp.system_capabilities lldp.enabled_capabilities lldp.management_address.ipv4 lldp.management_address.ipv6 lldp.management_address.raw".split(
  " "
)) {
  BASE_FIELDS[k] ??= k.replaceAll(".", " ");
}
function infraHex(a) {
  return Array.from(a, (b) => b.toString(16).padStart(2, "0")).join("");
}
