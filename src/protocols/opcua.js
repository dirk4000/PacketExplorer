// Selected namespace-zero binary encoding IDs from OPC Foundation UA-Nodeset Schema/NodeIds.csv.
const UA_SERVICE_NAMES = Object.freeze({
  397: "ServiceFault",
  422: "FindServersRequest",
  425: "FindServersResponse",
  428: "GetEndpointsRequest",
  431: "GetEndpointsResponse",
  446: "OpenSecureChannelRequest",
  449: "OpenSecureChannelResponse",
  452: "CloseSecureChannelRequest",
  455: "CloseSecureChannelResponse",
  461: "CreateSessionRequest",
  464: "CreateSessionResponse",
  467: "ActivateSessionRequest",
  470: "ActivateSessionResponse",
  473: "CloseSessionRequest",
  476: "CloseSessionResponse",
  479: "CancelRequest",
  482: "CancelResponse",
  527: "BrowseRequest",
  530: "BrowseResponse",
  533: "BrowseNextRequest",
  536: "BrowseNextResponse",
  554: "TranslateBrowsePathsToNodeIdsRequest",
  557: "TranslateBrowsePathsToNodeIdsResponse",
  560: "RegisterNodesRequest",
  563: "RegisterNodesResponse",
  566: "UnregisterNodesRequest",
  569: "UnregisterNodesResponse",
  631: "ReadRequest",
  634: "ReadResponse",
  664: "HistoryReadRequest",
  667: "HistoryReadResponse",
  673: "WriteRequest",
  676: "WriteResponse",
  700: "HistoryUpdateRequest",
  703: "HistoryUpdateResponse",
  712: "CallRequest",
  715: "CallResponse",
  751: "CreateMonitoredItemsRequest",
  754: "CreateMonitoredItemsResponse",
  763: "ModifyMonitoredItemsRequest",
  766: "ModifyMonitoredItemsResponse",
  769: "SetMonitoringModeRequest",
  772: "SetMonitoringModeResponse",
  775: "SetTriggeringRequest",
  778: "SetTriggeringResponse",
  781: "DeleteMonitoredItemsRequest",
  784: "DeleteMonitoredItemsResponse",
  787: "CreateSubscriptionRequest",
  790: "CreateSubscriptionResponse",
  793: "ModifySubscriptionRequest",
  796: "ModifySubscriptionResponse",
  799: "SetPublishingModeRequest",
  802: "SetPublishingModeResponse",
  826: "PublishRequest",
  829: "PublishResponse",
  832: "RepublishRequest",
  835: "RepublishResponse",
  841: "TransferSubscriptionsRequest",
  844: "TransferSubscriptionsResponse",
  847: "DeleteSubscriptionsRequest",
  850: "DeleteSubscriptionsResponse",
});
Object.assign(BASE_FIELDS, {
  "opcua.message.service_name": "Known OPC UA service name",
  "opcua.user_token.password_unencrypted":
    "Username token password transmitted without encryption (observed None channel, no token encryption algorithm)",
});
function uaServiceId(a) {
  if (a.length < 2) {
    return undefined;
  }
  const d = new DataView(a.buffer, a.byteOffset, a.byteLength);
  if (a[0] === 0) {
    return a[1];
  }
  if (a[0] === 1 && a.length >= 4 && a[1] === 0) {
    return d.getUint16(2, true);
  }
  if (a[0] === 2 && a.length >= 7 && d.getUint16(1, true) === 0) {
    return d.getUint32(3, true);
  }
  return undefined;
}
// UA Binary (OPC 10000-6). Structures follow OPC 10000-4; all lengths and recursion are bounded.
const UA_STATUS = {
  0x00000000: "Good",
  0x80000000: "Bad",
  0x40000000: "Uncertain",
  0x80010000: "BadUnexpectedError",
  0x80020000: "BadInternalError",
  0x80030000: "BadOutOfMemory",
  0x80050000: "BadCommunicationError",
  0x80060000: "BadEncodingError",
  0x80070000: "BadDecodingError",
  0x800a0000: "BadTimeout",
  0x801f0000: "BadUserAccessDenied",
  0x80200000: "BadIdentityTokenInvalid",
  0x80250000: "BadSessionIdInvalid",
  0x80260000: "BadSessionClosed",
  0x80330000: "BadNodeIdInvalid",
  0x80340000: "BadNodeIdUnknown",
  0x80350000: "BadAttributeIdInvalid",
  0x80360000: "BadIndexRangeInvalid",
  0x803a0000: "BadNotReadable",
  0x803b0000: "BadNotWritable",
  0x80740000: "BadTypeMismatch",
  0x80750000: "BadMethodInvalid",
  0x80760000: "BadArgumentsMissing",
  0x80280000: "BadSubscriptionIdInvalid",
  0x80420000: "BadMonitoredItemIdInvalid",
};
const UA_TYPES = [
  "Null",
  "Boolean",
  "SByte",
  "Byte",
  "Int16",
  "UInt16",
  "Int32",
  "UInt32",
  "Int64",
  "UInt64",
  "Float",
  "Double",
  "String",
  "DateTime",
  "Guid",
  "ByteString",
  "XmlElement",
  "NodeId",
  "ExpandedNodeId",
  "StatusCode",
  "QualifiedName",
  "LocalizedText",
  "ExtensionObject",
  "DataValue",
  "Variant",
  "DiagnosticInfo",
];
const UA_STRUCT = {
  RequestHeader:
    "authentication_token:NodeId timestamp:DateTime request_handle:UInt32 return_diagnostics:UInt32 audit_entry_id:String timeout_hint:UInt32 additional_header:ExtensionObject",
  ResponseHeader:
    "timestamp:DateTime request_handle:UInt32 service_result:StatusCode service_diagnostics:DiagnosticInfo string_table:String[] additional_header:ExtensionObject",
  ApplicationDescription:
    "application_uri:String product_uri:String application_name:LocalizedText application_type:Int32 gateway_server_uri:String discovery_profile_uri:String discovery_urls:String[]",
  UserTokenPolicy:
    "policy_id:String token_type:Int32 issued_token_type:String issuer_endpoint_url:String security_policy_uri:String",
  EndpointDescription:
    "endpoint_url:String server:ApplicationDescription server_certificate:ByteString security_mode:Int32 security_policy_uri:String user_identity_tokens:UserTokenPolicy[] transport_profile_uri:String security_level:Byte",
  SignatureData: "algorithm:String signature:ByteString",
  SignedSoftwareCertificate: "certificate_data:ByteString signature:ByteString",
  ChannelSecurityToken:
    "channel_id:UInt32 token_id:UInt32 created_at:DateTime revised_lifetime:UInt32",
  ReadValueId: "node_id:NodeId attribute_id:UInt32 index_range:String data_encoding:QualifiedName",
  WriteValue: "node_id:NodeId attribute_id:UInt32 index_range:String data_value:DataValue",
  ViewDescription: "view_id:NodeId timestamp:DateTime view_version:UInt32",
  BrowseDescription:
    "node_id:NodeId browse_direction:Int32 reference_type_id:NodeId include_subtypes:Boolean node_class_mask:UInt32 result_mask:UInt32",
  ReferenceDescription:
    "reference_type_id:NodeId is_forward:Boolean node_id:ExpandedNodeId browse_name:QualifiedName display_name:LocalizedText node_class:Int32 type_definition:ExpandedNodeId",
  BrowseResult:
    "status_code:StatusCode continuation_point:ByteString references:ReferenceDescription[]",
  RelativePathElement:
    "reference_type_id:NodeId is_inverse:Boolean include_subtypes:Boolean target_name:QualifiedName",
  RelativePath: "elements:RelativePathElement[]",
  BrowsePath: "starting_node:NodeId relative_path:RelativePath",
  BrowsePathTarget: "target_id:ExpandedNodeId remaining_path_index:UInt32",
  BrowsePathResult: "status_code:StatusCode targets:BrowsePathTarget[]",
  MonitoringParameters:
    "client_handle:UInt32 sampling_interval:Double filter:ExtensionObject queue_size:UInt32 discard_oldest:Boolean",
  MonitoredItemCreateRequest:
    "item_to_monitor:ReadValueId monitoring_mode:Int32 requested_parameters:MonitoringParameters",
  MonitoredItemCreateResult:
    "status_code:StatusCode monitored_item_id:UInt32 revised_sampling_interval:Double revised_queue_size:UInt32 filter_result:ExtensionObject",
  MonitoredItemModifyRequest: "monitored_item_id:UInt32 requested_parameters:MonitoringParameters",
  MonitoredItemModifyResult:
    "status_code:StatusCode revised_sampling_interval:Double revised_queue_size:UInt32 filter_result:ExtensionObject",
  SubscriptionAcknowledgement: "subscription_id:UInt32 sequence_number:UInt32",
  NotificationMessage:
    "sequence_number:UInt32 publish_time:DateTime notification_data:ExtensionObject[]",
  MonitoredItemNotification: "client_handle:UInt32 data_value:DataValue",
  DataChangeNotification:
    "monitored_items:MonitoredItemNotification[] diagnostic_infos:DiagnosticInfo[]",
  EventFieldList: "client_handle:UInt32 event_fields:Variant[]",
  EventNotificationList: "events:EventFieldList[]",
  StatusChangeNotification: "status:StatusCode diagnostic_info:DiagnosticInfo",
  TransferResult: "status_code:StatusCode available_sequence_numbers:UInt32[]",
  CallMethodRequest: "object_id:NodeId method_id:NodeId input_arguments:Variant[]",
  CallMethodResult:
    "status_code:StatusCode input_argument_results:StatusCode[] input_argument_diagnostic_infos:DiagnosticInfo[] output_arguments:Variant[]",
  AnonymousIdentityToken: "policy_id:String",
  UserNameIdentityToken:
    "policy_id:String user_name:String password:SecretBytes encryption_algorithm:String",
  X509IdentityToken: "policy_id:String certificate_data:ByteString",
  IssuedIdentityToken: "policy_id:String token_data:SecretBytes encryption_algorithm:String",
  DataChangeFilter: "trigger:Int32 deadband_type:UInt32 deadband_value:Double",
  FindServersRequest: "endpoint_url:String locale_ids:String[] server_uris:String[]",
  FindServersResponse: "servers:ApplicationDescription[]",
  GetEndpointsRequest: "endpoint_url:String locale_ids:String[] profile_uris:String[]",
  GetEndpointsResponse: "endpoints:EndpointDescription[]",
  OpenSecureChannelRequest:
    "client_protocol_version:UInt32 request_type:Int32 security_mode:Int32 client_nonce:ByteString requested_lifetime:UInt32",
  OpenSecureChannelResponse:
    "server_protocol_version:UInt32 security_token:ChannelSecurityToken server_nonce:ByteString",
  CloseSecureChannelRequest: "",
  CloseSecureChannelResponse: "",
  CreateSessionRequest:
    "client_description:ApplicationDescription server_uri:String endpoint_url:String session_name:String client_nonce:ByteString client_certificate:ByteString requested_session_timeout:Double max_response_message_size:UInt32",
  CreateSessionResponse:
    "session_id:NodeId authentication_token:NodeId revised_session_timeout:Double server_nonce:ByteString server_certificate:ByteString server_endpoints:EndpointDescription[] server_software_certificates:SignedSoftwareCertificate[] server_signature:SignatureData max_request_message_size:UInt32",
  ActivateSessionRequest:
    "client_signature:SignatureData client_software_certificates:SignedSoftwareCertificate[] locale_ids:String[] user_identity_token:ExtensionObject user_token_signature:SignatureData",
  ActivateSessionResponse:
    "server_nonce:ByteString results:StatusCode[] diagnostic_infos:DiagnosticInfo[]",
  CloseSessionRequest: "delete_subscriptions:Boolean",
  CloseSessionResponse: "",
  CancelRequest: "request_handle:UInt32",
  CancelResponse: "cancel_count:UInt32",
  ServiceFault: "",
  ReadRequest: "max_age:Double timestamps_to_return:Int32 nodes_to_read:ReadValueId[]",
  ReadResponse: "results:DataValue[] diagnostic_infos:DiagnosticInfo[]",
  WriteRequest: "nodes_to_write:WriteValue[]",
  WriteResponse: "results:StatusCode[] diagnostic_infos:DiagnosticInfo[]",
  BrowseRequest:
    "view:ViewDescription requested_max_references_per_node:UInt32 nodes_to_browse:BrowseDescription[]",
  BrowseResponse: "results:BrowseResult[] diagnostic_infos:DiagnosticInfo[]",
  BrowseNextRequest: "release_continuation_points:Boolean continuation_points:ByteString[]",
  BrowseNextResponse: "results:BrowseResult[] diagnostic_infos:DiagnosticInfo[]",
  TranslateBrowsePathsToNodeIdsRequest: "browse_paths:BrowsePath[]",
  TranslateBrowsePathsToNodeIdsResponse:
    "results:BrowsePathResult[] diagnostic_infos:DiagnosticInfo[]",
  RegisterNodesRequest: "nodes_to_register:NodeId[]",
  RegisterNodesResponse: "registered_node_ids:NodeId[]",
  UnregisterNodesRequest: "nodes_to_unregister:NodeId[]",
  UnregisterNodesResponse: "",
  CreateSubscriptionRequest:
    "requested_publishing_interval:Double requested_lifetime_count:UInt32 requested_max_keep_alive_count:UInt32 max_notifications_per_publish:UInt32 publishing_enabled:Boolean priority:Byte",
  CreateSubscriptionResponse:
    "subscription_id:UInt32 revised_publishing_interval:Double revised_lifetime_count:UInt32 revised_max_keep_alive_count:UInt32",
  ModifySubscriptionRequest:
    "subscription_id:UInt32 requested_publishing_interval:Double requested_lifetime_count:UInt32 requested_max_keep_alive_count:UInt32 max_notifications_per_publish:UInt32 priority:Byte",
  ModifySubscriptionResponse:
    "revised_publishing_interval:Double revised_lifetime_count:UInt32 revised_max_keep_alive_count:UInt32",
  SetPublishingModeRequest: "publishing_enabled:Boolean subscription_ids:UInt32[]",
  SetPublishingModeResponse: "results:StatusCode[] diagnostic_infos:DiagnosticInfo[]",
  CreateMonitoredItemsRequest:
    "subscription_id:UInt32 timestamps_to_return:Int32 items_to_create:MonitoredItemCreateRequest[]",
  CreateMonitoredItemsResponse:
    "results:MonitoredItemCreateResult[] diagnostic_infos:DiagnosticInfo[]",
  ModifyMonitoredItemsRequest:
    "subscription_id:UInt32 timestamps_to_return:Int32 items_to_modify:MonitoredItemModifyRequest[]",
  ModifyMonitoredItemsResponse:
    "results:MonitoredItemModifyResult[] diagnostic_infos:DiagnosticInfo[]",
  SetMonitoringModeRequest:
    "subscription_id:UInt32 monitoring_mode:Int32 monitored_item_ids:UInt32[]",
  SetMonitoringModeResponse: "results:StatusCode[] diagnostic_infos:DiagnosticInfo[]",
  DeleteMonitoredItemsRequest: "subscription_id:UInt32 monitored_item_ids:UInt32[]",
  DeleteMonitoredItemsResponse: "results:StatusCode[] diagnostic_infos:DiagnosticInfo[]",
  SetTriggeringRequest:
    "subscription_id:UInt32 triggering_item_id:UInt32 links_to_add:UInt32[] links_to_remove:UInt32[]",
  SetTriggeringResponse:
    "add_results:StatusCode[] add_diagnostic_infos:DiagnosticInfo[] remove_results:StatusCode[] remove_diagnostic_infos:DiagnosticInfo[]",
  PublishRequest: "subscription_acknowledgements:SubscriptionAcknowledgement[]",
  PublishResponse:
    "subscription_id:UInt32 available_sequence_numbers:UInt32[] more_notifications:Boolean notification_message:NotificationMessage results:StatusCode[] diagnostic_infos:DiagnosticInfo[]",
  RepublishRequest: "subscription_id:UInt32 retransmit_sequence_number:UInt32",
  RepublishResponse: "notification_message:NotificationMessage",
  TransferSubscriptionsRequest: "subscription_ids:UInt32[] send_initial_values:Boolean",
  TransferSubscriptionsResponse: "results:TransferResult[] diagnostic_infos:DiagnosticInfo[]",
  DeleteSubscriptionsRequest: "subscription_ids:UInt32[]",
  DeleteSubscriptionsResponse: "results:StatusCode[] diagnostic_infos:DiagnosticInfo[]",
  CallRequest: "methods_to_call:CallMethodRequest[]",
  CallResponse: "results:CallMethodResult[] diagnostic_infos:DiagnosticInfo[]",
};
const UA_SCHEMA = Object.fromEntries(
  Object.entries(UA_STRUCT).map(([k, v]) => [k, v ? v.split(" ").map((x) => x.split(":")) : []])
);
const UA_EXT = {
  321: "AnonymousIdentityToken",
  324: "UserNameIdentityToken",
  327: "X509IdentityToken",
  940: "IssuedIdentityToken",
  724: "DataChangeFilter",
  811: "DataChangeNotification",
  820: "StatusChangeNotification",
  916: "EventNotificationList",
};
const UA_HEX = (a) => Array.from(a, (x) => x.toString(16).padStart(2, "0")).join("");
class UABinary {
  constructor(a, budget = { left: 200000 }, ranges = null, base = 0, path = "") {
    this.a = a;
    this.d = new DataView(a.buffer, a.byteOffset, a.byteLength);
    this.p = 0;
    this.budget = budget;
    this.ranges = ranges;
    this.base = base;
    this.path = path;
  }
  // Only the detail decoder requests ranges. No per-packet offset index is retained.
  record(path, start, end) {
    if (this.ranges && path && end > start && this.ranges.size < 16384) {
      this.ranges.set(path, { off: this.base + start, len: end - start });
    }
  }
  span(key, fn) {
    if (!this.ranges) {
      return fn();
    }
    const start = this.p,
      v = fn();
    this.record(this.path + "." + key, start, this.p);
    return v;
  }
  take(n) {
    if (!Number.isSafeInteger(n) || n < 0 || this.p + n > this.a.length) {
      throw Error("Truncated UA Binary at byte " + this.p);
    }
    let p = this.p;
    this.p += n;
    return p;
  }
  num(n, k) {
    return this.d[k](this.take(n), true);
  }
  u8() {
    return this.num(1, "getUint8");
  }
  u32() {
    return this.num(4, "getUint32");
  }
  i32() {
    return this.num(4, "getInt32");
  }
  bytes() {
    let n = this.i32();
    if (n === -1) {
      return null;
    }
    if (n < 0) {
      throw Error("Invalid byte length");
    }
    let p = this.take(n);
    return this.a.subarray(p, p + n);
  }
  string() {
    const a = this.bytes();
    if (a === null) {
      return null;
    }
    if (a.length > 1048576) {
      throw Error("UA string limit");
    }
    return new TextDecoder().decode(a);
  }
  array(t, d) {
    const n = this.i32();
    if (n === -1) {
      return null;
    }
    if (n < 0 || n > 50000 || n > this.budget.left) {
      throw Error("UA array limit");
    }
    const a = [];
    for (let i = 0; i < n; i++) {
      a.push(this.read(t, d + 1, this.ranges ? this.path + "[" + i + "]" : ""));
    }
    return a;
  }
  guid() {
    const p = this.take(16),
      d = this.d,
      h = (n, w) => n.toString(16).padStart(w, "0");
    return (
      h(d.getUint32(p, true), 8) +
      "-" +
      h(d.getUint16(p + 4, true), 4) +
      "-" +
      h(d.getUint16(p + 6, true), 4) +
      "-" +
      UA_HEX(this.a.subarray(p + 8, p + 10)) +
      "-" +
      UA_HEX(this.a.subarray(p + 10, p + 16))
    );
  }
  node(expanded = false) {
    const mask = this.u8(),
      t = mask & 63;
    let ns = 0,
      id,
      kind = "i";
    if (!expanded && mask & 192) {
      throw Error("Invalid NodeId flags");
    }
    switch (t) {
      case 0:
        id = this.u8();
        break;
      case 1:
        ns = this.u8();
        id = this.num(2, "getUint16");
        break;
      case 2:
        ns = this.num(2, "getUint16");
        id = this.u32();
        break;
      case 3:
        ns = this.num(2, "getUint16");
        kind = "s";
        id = this.string();
        break;
      case 4:
        ns = this.num(2, "getUint16");
        kind = "g";
        id = this.guid();
        break;
      case 5:
        ns = this.num(2, "getUint16");
        kind = "b";
        {
          const b = this.bytes();
          id = b === null ? null : UA_HEX(b);
        }
        break;
      default:
        throw Error("Invalid NodeId encoding");
    }
    let text = (ns ? "ns=" + ns + ";" : "") + kind + "=" + String(id);
    if (mask & 128) {
      text = "nsu=" + this.string() + ";" + kind + "=" + String(id);
    }
    if (mask & 64) {
      text = "svr=" + this.u32() + ";" + text;
    }
    return { text, ns, id, kind };
  }
  status() {
    const code = this.u32(),
      hex = "0x" + code.toString(16).padStart(8, "0").toUpperCase();
    return {
      code,
      hex,
      name:
        UA_STATUS[(code & 0xffff0000) >>> 0] ||
        (code >>> 30 === 0
          ? "Good (unknown code)"
          : code >>> 30 === 1
            ? "Uncertain (unknown code)"
            : "Bad (unknown code)"),
    };
  }
  time() {
    const ticks = this.num(8, "getBigInt64");
    if (ticks === 0n) {
      return null;
    }
    const t = Number((ticks - 116444736000000000n) / 10000n);
    return Math.abs(t) <= 8640000000000000 ? new Date(t).toISOString() : ticks.toString();
  }
  read(t, d = 0, path = this.path) {
    if (!this.ranges) {
      return this.readValue(t, d);
    }
    const old = this.path,
      start = this.p;
    this.path = path;
    try {
      const v = this.readValue(t, d);
      this.record(path, start, this.p);
      return v;
    } finally {
      this.path = old;
    }
  }
  readValue(t, d = 0) {
    if (d > 40 || --this.budget.left < 0) {
      throw Error("UA complexity limit");
    }
    if (t.endsWith("[]")) {
      return this.array(t.slice(0, -2), d);
    }
    if (Object.hasOwn(UA_SCHEMA, t)) {
      const o = {};
      for (const [k, v] of UA_SCHEMA[t]) {
        o[k] = this.read(v, d + 1, this.ranges ? this.path + "." + k : "");
      }
      return o;
    }
    switch (t) {
      case "Null":
        return null;
      case "Boolean":
        return !!this.u8();
      case "SByte":
        return this.num(1, "getInt8");
      case "Byte":
        return this.u8();
      case "Int16":
        return this.num(2, "getInt16");
      case "UInt16":
        return this.num(2, "getUint16");
      case "Int32":
        return this.i32();
      case "UInt32":
        return this.u32();
      case "Int64":
        return this.num(8, "getBigInt64").toString();
      case "UInt64":
        return this.num(8, "getBigUint64").toString();
      case "Float":
      case "Double": {
        const v = t === "Float" ? this.num(4, "getFloat32") : this.num(8, "getFloat64");
        return Number.isFinite(v) ? v : String(v);
      }
      case "String":
      case "XmlElement":
        return this.string();
      case "DateTime":
        return this.time();
      case "Guid":
        return this.guid();
      case "ByteString":
      case "SecretBytes": {
        const start = this.p,
          a = this.bytes();
        this.record(this.path + ".length", start, start + 4);
        if (t === "ByteString" && this.ranges && a !== null) {
          (this.ranges.uaByteStrings ??= []).push({
            path: this.path,
            off: this.base + start + 4,
            len: a.length,
          });
        }
        return a === null
          ? null
          : t === "SecretBytes"
            ? { redacted: true, length: a.length }
            : {
                length: a.length,
                hex: UA_HEX(a.subarray(0, 512)),
                truncated: a.length > 512,
              };
      }
      case "NodeId":
        return this.node().text;
      case "ExpandedNodeId":
        return this.node(true).text;
      case "StatusCode":
        return this.status();
      case "QualifiedName":
        return {
          namespace_index: this.span("namespace_index", () => this.num(2, "getUint16")),
          name: this.span("name", () => this.string()),
        };
      case "LocalizedText": {
        const m = this.u8(),
          o = {};
        if (m & ~3) {
          throw Error("Invalid LocalizedText mask");
        }
        if (m & 1) {
          o.locale = this.span("locale", () => this.string());
        }
        if (m & 2) {
          o.text = this.span("text", () => this.string());
        }
        return o;
      }
      case "DiagnosticInfo": {
        const m = this.u8(),
          o = {};
        if (m & 128) {
          throw Error("Invalid DiagnosticInfo mask");
        }
        for (const [bit, k] of [
          [1, "symbolic_id"],
          [2, "namespace_uri"],
          [4, "locale"],
          [8, "localized_text"],
        ]) {
          if (m & bit) {
            o[k] = this.span(k, () => this.i32());
          }
        }
        if (m & 16) {
          o.additional_info = this.span("additional_info", () => this.string());
        }
        if (m & 32) {
          o.inner_status_code = this.span("inner_status_code", () => this.status());
        }
        if (m & 64) {
          o.inner_diagnostic_info = this.read(t, d + 1, this.path + ".inner_diagnostic_info");
        }
        return o;
      }
      case "ExtensionObject": {
        const id = this.span("type_id", () => this.node()),
          e = this.span("encoding", () => this.u8()),
          o = { type_id: id.text, encoding: e };
        if (e === 0) {
          return o;
        }
        if (e !== 1 && e !== 2) {
          throw Error("Invalid ExtensionObject encoding");
        }
        const lengthStart = this.p,
          a = this.bytes();
        if (a === null) {
          return o;
        }
        this.record(this.path + ".length", lengthStart, lengthStart + 4);
        const name = id.ns === 0 && id.kind === "i" ? UA_EXT[id.id] : null;
        o.length = a.length;
        if (e === 1 && name) {
          o.type = name;
          const r = new UABinary(
            a,
            this.budget,
            this.ranges,
            this.base + this.p - a.length,
            this.path + ".body"
          );
          try {
            o.body = r.read(name, d + 1);
            if (r.p !== a.length) {
              o.trailing_bytes = a.length - r.p;
            }
          } catch (err) {
            o.decode_error = err.message;
          }
        } else {
          o.hex = UA_HEX(a.subarray(0, 512));
          o.truncated = a.length > 512;
        }
        return o;
      }
      case "Variant": {
        const m = this.u8(),
          type = UA_TYPES[m & 63];
        if (!type || (m & 64 && !(m & 128))) {
          throw Error("Invalid Variant mask");
        }
        this.record(this.path + ".type", this.p - 1, this.p);
        const start = this.p,
          o = {
            type,
            value: this.read(type + (m & 128 ? "[]" : ""), d + 1, this.path + ".value"),
          };
        if (this.ranges && o.value != null) {
          const path = this.path + ".value",
            all = this.ranges.uaValues ?? (this.ranges.uaValues = []),
            array = !!(m & 128);
          if (type === "ByteString" || type === "String" || type === "XmlElement") {
            if (array) {
              for (let i = 0; i < o.value.length; i++) {
                const q = this.ranges.get(path + "[" + i + "]");
                if (o.value[i] != null && q?.len > 4) {
                  all.push({
                    path: path + "[" + i + "]",
                    off: q.off + 4,
                    len: q.len - 4,
                    type,
                  });
                }
              }
            } else if (this.p - start > 4) {
              all.push({
                path,
                off: this.base + start + 4,
                len: this.p - start - 4,
                type,
              });
            }
          } else if (
            type !== "Variant" &&
            type !== "DataValue" &&
            this.p - start > (array ? 4 : 0)
          ) {
            all.push({
              path,
              off: this.base + start + (array ? 4 : 0),
              len: this.p - start - (array ? 4 : 0),
              type,
              array,
            });
          }
        }
        if (m & 64) {
          o.dimensions = this.read("Int32[]", d + 1, this.path + ".dimensions");
        }
        return o;
      }
      case "DataValue": {
        const m = this.u8(),
          o = {};
        if (m & 192) {
          throw Error("Invalid DataValue mask");
        }
        if (m & 1) {
          o.value = this.read("Variant", d + 1, this.path + ".value");
        }
        if (m & 2) {
          o.status_code = this.span("status_code", () => this.status());
        } else {
          o.status_code = {
            code: 0,
            hex: "0x00000000",
            name: "Good",
            implicit: true,
          };
        }
        if (m & 4) {
          o.source_timestamp = this.span("source_timestamp", () => this.time());
        }
        if (m & 16) {
          o.source_picoseconds = this.span("source_picoseconds", () => this.num(2, "getUint16"));
        }
        if (m & 8) {
          o.server_timestamp = this.span("server_timestamp", () => this.time());
        }
        if (m & 32) {
          o.server_picoseconds = this.span("server_picoseconds", () => this.num(2, "getUint16"));
        }
        return o;
      }
      default:
        throw Error("Unsupported UA type " + t);
    }
  }
}
function uaDecodeService(a, detail = false) {
  const ranges = detail ? new Map() : null,
    r = new UABinary(a, undefined, ranges),
    fields = {},
    decoded = {};
  let name;
  try {
    const id = r.node();
    if (id.ns !== 0 || id.kind !== "i") {
      throw Error("Not a namespace-zero service");
    }
    for (const k of [
      "opcua.service_id",
      "opcua.service_name",
      "opcua.message.service_id",
      "opcua.message.service_name",
      "opcua.service_role",
    ]) {
      r.record(k, 0, r.p);
    }
    name = UA_SERVICE_NAMES[id.id];
    if (!name) {
      throw Error("Unknown service " + id.id);
    }
    fields["opcua.message.service_id"] = id.id;
    fields["opcua.message.service_name"] = name;
    fields["opcua.service_id"] = id.id;
    fields["opcua.service_name"] = name;
    const response = name.endsWith("Response") || name === "ServiceFault";
    fields["opcua.service_role"] = response ? "response" : "request";
    decoded.header = r.read(response ? "ResponseHeader" : "RequestHeader", 0, "opcua.header");
    if (!Object.hasOwn(UA_SCHEMA, name)) {
      fields["opcua.decode_status"] = "Header only (service body unsupported)";
    } else {
      decoded.parameters = {};
      for (const [k, t] of UA_SCHEMA[name]) {
        decoded.parameters[k] = r.read(t, 0, "opcua.parameters." + k);
      }
      fields["opcua.decode_status"] =
        r.p === a.length ? "Complete" : "Trailing bytes: " + (a.length - r.p);
    }
  } catch (e) {
    fields["opcua.decode_status"] = "Partial: " + e.message;
  }
  uaCollectFields(fields, decoded);
  return { fields, decoded, name, ...(detail ? { ranges } : {}) };
}
function uaCollectFields(fields, decoded, item = null) {
  let indexedCount = 0;
  const put = (k, v) => {
    if (v === null || v === undefined || typeof v === "object") {
      return;
    }
    if (
      (k.startsWith("opcua.parameters.") || k.startsWith("opcua.header.")) &&
      !Object.hasOwn(fields, k)
    ) {
      if (indexedCount >= 4096) {
        return;
      }
      indexedCount++;
    }
    const old = fields[k];
    if (old === undefined) {
      fields[k] = v;
    } else if (Array.isArray(old)) {
      if (old.length < 50000) {
        old.push(v);
      }
    } else {
      fields[k] = [old, v];
    }
  };
  const walk = (o, path, key, aliasOnly = false) => {
    if (o == null) {
      return;
    }
    if (Array.isArray(o)) {
      if (item?.choices && item.structures.has(path)) {
        const i = item.choices.get(path);
        if (i !== undefined) {
          walk(o[i], path + "[" + i + "]", key, aliasOnly || i >= 256);
        }
        return;
      }
      for (let i = 0; i < o.length; i++) {
        walk(o[i], aliasOnly ? path : path + "[" + i + "]", key, aliasOnly || i >= 256);
      }
      return;
    }
    if (typeof o === "object") {
      if (Object.hasOwn(o, "type") && Object.hasOwn(o, "value") && UA_TYPES.includes(o.type)) {
        put("opcua.value_type", o.type);
        walk(o.value, "opcua.value", "variant_value", true);
      }
      if (Object.hasOwn(o, "code") && Object.hasOwn(o, "hex")) {
        put("opcua.status_code", o.code);
        put("opcua.status_name", o.name);
        if (path.startsWith("opcua.parameters.")) {
          put("opcua.result_status_code", o.code);
          put("opcua.result_status_name", o.name);
        }
        if (!aliasOnly) {
          put(path, o.code);
          put(path + "_name", o.name);
        }
        return;
      }
      for (const [k, v] of Object.entries(o)) {
        if (k === "hex" || k === "password" || k === "token_data") {
          continue;
        }
        walk(v, path + "." + k, k, aliasOnly);
      }
      return;
    }
    if (!aliasOnly || path === "opcua.value") {
      put(path, o);
    }
    if (
      [
        "node_id",
        "session_id",
        "subscription_id",
        "monitored_item_id",
        "client_handle",
        "attribute_id",
        "request_handle",
        "endpoint_url",
        "source_timestamp",
        "server_timestamp",
        "authentication_token",
      ].includes(key)
    ) {
      put("opcua." + key, o);
    }
  };
  if (decoded.header) {
    walk(decoded.header, "opcua.header", "");
  }
  if (decoded.parameters) {
    if (item?.choices) {
      walk(decoded.parameters, "opcua.parameters", "");
    } else if (item) {
      for (const [k, v] of Object.entries(decoded.parameters)) {
        if (!Array.isArray(v)) {
          walk(v, "opcua.parameters." + k, k);
        } else if (k === item.key) {
          walk(v[item.index], item.path, k);
        }
      }
    } else {
      walk(decoded.parameters, "opcua.parameters", "");
    }
  }
  if (decoded.header?.service_result) {
    fields["opcua.service_result"] = decoded.header.service_result.code;
    fields["opcua.service_result_name"] = decoded.header.service_result.name;
  }
  return fields;
}
// SDUs retain the actual decoded structure boundary, never zip flattened alias arrays.
// Bounded derived-data caches: the compact index and original UA bytes remain authoritative.
class PsSduCache {
  constructor(maxBytes, maxEntries) {
    this.maxBytes = maxBytes;
    this.maxEntries = maxEntries;
    this.entries = new Map();
    this.bytes = 0;
    this.hits = 0;
    this.misses = 0;
    this.evictions = 0;
  }
  get(key) {
    const e = this.entries.get(key);
    if (!e) {
      this.misses++;
      return undefined;
    }
    this.hits++;
    this.entries.delete(key);
    this.entries.set(key, e);
    return e.value;
  }
  put(key, value, weight) {
    if (weight > this.maxBytes) {
      return value;
    }
    const old = this.entries.get(key);
    if (old) {
      this.bytes -= old.weight;
      this.entries.delete(key);
    }
    while (
      this.entries.size &&
      (this.entries.size >= this.maxEntries || this.bytes + weight > this.maxBytes)
    ) {
      const k = this.entries.keys().next().value;
      this.bytes -= this.entries.get(k).weight;
      this.entries.delete(k);
      this.evictions++;
    }
    this.entries.set(key, { value, weight });
    this.bytes += weight;
    return value;
  }
  clear() {
    this.entries.clear();
    this.bytes = 0;
    this.hits = 0;
    this.misses = 0;
    this.evictions = 0;
  }
  stats() {
    return {
      entries: this.entries.size,
      estimatedBytes: this.bytes,
      maxBytes: this.maxBytes,
      maxEntries: this.maxEntries,
      hits: this.hits,
      misses: this.misses,
      evictions: this.evictions,
    };
  }
}
const uaScopeCache = new PsSduCache(8 * 1024 * 1024, 4096);
function psScopeWeight(scopes) {
  let n = 64;
  for (const s of scopes) {
    n +=
      320 +
      (s.path?.length ?? 0) * 2 +
      (s.values?.length ?? 0) * 48 +
      Math.min(
        4096,
        (s.values ?? []).reduce((a, v) => a + (v.type === "ByteString" ? v.len * 3 : 0), 0)
      ) *
        2;
    for (const [k, v] of Object.entries(s.fields)) {
      n += 96 + k.length * 2;
      if (typeof v === "string") {
        n += v.length * 2;
      } else if (Array.isArray(v)) {
        n += 32 + v.length * 16;
        for (const x of v) {
          if (typeof x === "string") {
            n += x.length * 2;
          }
        }
      }
    }
  }
  return n;
}

const UA_SDU_ALIASES = new Set([
  "node_id",
  "session_id",
  "subscription_id",
  "monitored_item_id",
  "client_handle",
  "attribute_id",
  "request_handle",
  "endpoint_url",
  "source_timestamp",
  "server_timestamp",
  "authentication_token",
  "value",
  "value_type",
  "value.bytes",
  "status_code",
  "status_name",
  "result_status_code",
  "result_status_name",
]);
function uaScopedKey(k) {
  if (typeof k !== "string") {
    return false;
  }
  k = k.replace(/^(?:pdu|reassembled)\./, "");
  return (
    k.startsWith("opcua.") && (UA_SDU_ALIASES.has(k.slice(6)) || k.startsWith("opcua.parameters."))
  );
}
const PS_SDU_JS = "__ps.sdu.js",
  PS_SDU_LUA = "__ps.sdu.lua";
function psSduAdd(fields, key, value) {
  if (!key || value == null || !["string", "number", "boolean"].includes(typeof value)) {
    return;
  }
  const old = fields[key];
  fields[key] = old === undefined ? value : Array.isArray(old) ? [...old, value] : [old, value];
}
function psTreeSduScopes(items) {
  if (!items?.some((x) => x.sdu === true || /^SDU(?:\s*:|$)/i.test(x.text ?? ""))) {
    return [];
  }
  const roots = [],
    stack = [],
    shared = Object.create(null),
    sharedRanges = Object.create(null),
    owned = new Set();
  const add = (fields, ranges, x) => {
    psSduAdd(fields, x.key, x.value);
    if (x.off >= 0 && x.len > 0) {
      (ranges[x.key] ??= []).push({ off: x.off, len: x.len });
    }
  };
  for (const x of items) {
    while (stack.length && stack.at(-1).depth >= x.depth) {
      stack.pop();
    }
    const above = stack.at(-1),
      parent = above?.scope;
    if (x.hidden || above?.hidden) {
      stack.push({ depth: x.depth, hidden: true });
      continue;
    }
    if (x.sdu === true || /^SDU(?:\s*:|$)/i.test(x.text ?? "")) {
      const d = {
        path:
          (parent ? parent.path + " / " : "") + String(x.text ?? "SDU").replace(/^SDU\s*:\s*/i, ""),
        range: x.off >= 0 && x.len > 0 ? { off: x.off, len: x.len } : null,
        fields: Object.create(null),
        ranges: Object.create(null),
        children: [],
      };
      (parent?.children ?? roots).push(d);
      stack.push({ depth: x.depth, scope: d });
      if (x.key) {
        add(d.fields, d.ranges, x);
        owned.add(x.key);
      }
      continue;
    }
    stack.push({ depth: x.depth, scope: parent });
    if (x.key && !x.expert) {
      add(parent?.fields ?? shared, parent?.ranges ?? sharedRanges, x);
      if (parent) {
        owned.add(x.key);
      }
    }
  }
  const ownedKeys = [...owned],
    namespaces = [
      ...new Set(
        ownedKeys.map((k) =>
          k.startsWith("js.") ? k.split(".").slice(0, 2).join(".") : k.split(".")[0]
        )
      ),
    ],
    scopes = [];
  function visit(d, anc, ancRanges) {
    const fields = Object.assign(Object.create(null), anc, d.fields),
      ranges = Object.assign(Object.create(null), ancRanges, d.ranges);
    if (d.children.length) {
      for (const c of d.children) {
        visit(c, fields, ranges);
      }
      return;
    }
    scopes.push({
      kind: "plugin",
      path: d.path,
      range: d.range,
      fields,
      ranges,
      namespaces,
      owned: ownedKeys,
      values: [],
    });
  }
  for (const d of roots) {
    visit(d, shared, sharedRanges);
  }
  return scopes;
}
// Versioned compact format: field names, namespace and ownership once per PDU;
// numeric field IDs in rows; byte spans remain exact. RC107 strings remain readable.
function psPackSdus(scopes) {
  if (!scopes.length) {
    return undefined;
  }
  const keys = [],
    ids = new Map(),
    id = (k) => {
      let i = ids.get(k);
      if (i === undefined) {
        i = keys.length;
        keys.push(k);
        ids.set(k, i);
      }
      return i;
    };
  const owned = scopes[0].owned.map(id),
    namespaces = scopes[0].namespaces,
    rows = [];
  for (const scope of scopes) {
    const values = [],
      ranges = [];
    for (const k in scope.fields) {
      values.push(id(k), scope.fields[k]);
    }
    for (const k in scope.ranges) {
      const spans = [];
      for (const r of scope.ranges[k]) {
        spans.push(r.off, r.len);
      }
      ranges.push(id(k), spans);
    }
    rows.push([scope.path, scope.range?.off ?? -1, scope.range?.len ?? 0, values, ranges]);
  }
  return JSON.stringify([2, keys, owned, namespaces, rows]);
}
function psEncodeSdus(items) {
  return psPackSdus(psTreeSduScopes(items));
}
function psUnpackSdus(value) {
  const data = typeof value === "string" ? JSON.parse(value) : value;
  if (data[0] !== 2) {
    return Array.isArray(data) ? data : [];
  }
  const [, keys, ownedIds, namespaces, rows] = data,
    owned = ownedIds.map((i) => keys[i]),
    out = [];
  for (const [path, off, len, values, spans] of rows) {
    const fields = Object.create(null);
    for (let i = 0; i < values.length; i += 2) {
      fields[keys[values[i]]] = values[i + 1];
    }
    // Byte ranges are used only by the detail pane, not by the filter hot path.
    let decodedRanges;
    out.push({
      kind: "plugin",
      path,
      range: off >= 0 ? { off, len } : null,
      fields,
      get ranges() {
        if (!decodedRanges) {
          decodedRanges = Object.create(null);
          for (let i = 0; i < spans.length; i += 2) {
            const pairs = spans[i + 1],
              list = [];
            for (let j = 0; j < pairs.length; j += 2) {
              list.push({ off: pairs[j], len: pairs[j + 1] });
            }
            decodedRanges[keys[spans[i]]] = list;
          }
        }
        return decodedRanges;
      },
      namespaces,
      owned,
      values: [],
    });
  }
  return out;
}
const psScopeJsonCache = new PsSduCache(8 * 1024 * 1024, 4096);
function psGetSduPack(value) {
  if (typeof value !== "string") {
    return null;
  }
  const cached = psScopeJsonCache.get(value);
  if (cached !== undefined) {
    return cached;
  }
  let data;
  try {
    data = JSON.parse(value);
  } catch {
    return null;
  }
  if (!Array.isArray(data)) {
    return null;
  }
  const record = { data, scopes: null };
  return psScopeJsonCache.put(
    value,
    record,
    value.length * 6 + (data[0] === 2 ? data[4].length : data.length) * 512 + 64
  );
}
function psDecodeSduString(value) {
  const pack = psGetSduPack(value);
  return pack ? (pack.scopes ??= psUnpackSdus(pack.data)) : [];
}
function psReadSdus(owner, fields) {
  const js = fields?.[PS_SDU_JS],
    lua = fields?.[PS_SDU_LUA];
  if (js === undefined) {
    return psDecodeSduString(lua);
  }
  if (lua === undefined) {
    return psDecodeSduString(js);
  }
  return psDecodeSduString(js).concat(psDecodeSduString(lua));
}
function psPacketSdus(p) {
  return psReadSdus(p, p.f);
}
function psMessageSdus(r) {
  if (r?.kind === "OPC UA Message") {
    return uaSduScopes(r);
  }
  const d = r?.sduData;
  if (!d?.length) {
    return [];
  }
  if (typeof d[0] !== "string") {
    return d;
  }
  return d.length === 1 ? psDecodeSduString(d[0]) : d.flatMap(psDecodeSduString);
}
function psSduCacheStats() {
  return { plugin: psScopeJsonCache.stats(), opcua: uaScopeCache.stats() };
}
function psClearSduCaches() {
  psScopeJsonCache.clear();
  uaScopeCache.clear();
}
function psSduDetailFields(scope, base = 0) {
  return Object.entries(scope.fields).map(([key, v]) => {
    const ranges = (scope.ranges?.[key] ?? []).map((r) => ({
      off: r.off + base,
      len: r.len,
    }));
    return {
      key,
      v,
      off: ranges[0]?.off ?? -1,
      len: ranges[0]?.len ?? 0,
      byteRanges: ranges,
    };
  });
}
function psSduRecordId(frame, index) {
  return "sdu_" + frame + "_" + index;
}
function psPhysicalSduId(recid) {
  const m = /^sdu_([1-9]\d*)_(\d+)$/.exec(String(recid));
  return m ? [Number(m[1]), Number(m[2])] : null;
}
function psGenericSduView(r, p, scope) {
  return new Proxy(Object.create(null), {
    get: (_, key) => {
      if (typeof key !== "string") {
        return undefined;
      }
      if (key === "frame.type") {
        return "sdu";
      }
      if (key === "frame.virtual") {
        return true;
      }
      if (Object.hasOwn(scope.fields, key)) {
        return scope.fields[key];
      }
      const bare = key.replace(/^(?:pdu|reassembled)\./, ""),
        specific =
          scope.owned.includes(bare) || scope.namespaces.some((n) => bare.startsWith(n + "."));
      if (specific && bare !== key && (!r || !key.startsWith(psMessagePrefix(r)))) {
        return undefined;
      }
      if (Object.hasOwn(scope.fields, bare)) {
        return scope.fields[bare];
      }
      if (specific) {
        if (scope.owned.includes(bare)) {
          return undefined;
        }
        return r ? (r.app?.fields ?? r.fields)?.[bare] : p.f[bare];
      }
      return r ? psMessageField(r, p, key) : p.f[key];
    },
  });
}
function psSduFieldView(r, p, scope) {
  return scope?.kind === "plugin"
    ? psGenericSduView(r, p, scope)
    : scope
      ? uaSduView(r, p, scope)
      : r
        ? psMessageFieldView(r, p)
        : p.f;
}
function psRowTypeKey(k) {
  return k === "frame.type" || k === "frame.virtual";
}
function psRowTypedPlan(plan) {
  return !!(plan && (plan.rowTyped || psRowTypedPlan(plan.a) || psRowTypedPlan(plan.b)));
}
function psRowTypeView(f, type) {
  return new Proxy(Object.create(null), {
    get: (_, key) =>
      key === "frame.type" ? type : key === "frame.virtual" ? type !== "physical" : f[key],
  });
}
function psPlanForRowType(plan, type) {
  if (!psRowTypedPlan(plan)) {
    return plan;
  }
  if (plan.op !== "leaf") {
    const a = psPlanForRowType(plan.a, type),
      b = psPlanForRowType(plan.b, type),
      x = a?.rowConstant,
      y = b?.rowConstant;
    const rowConstant =
      plan.op === "not"
        ? x === undefined
          ? undefined
          : !x
        : plan.op === "and"
          ? x === false || y === false
            ? false
            : x === true && y === true
              ? true
              : undefined
          : x === true || y === true
            ? true
            : x === false && y === false
              ? false
              : undefined;
    return { ...plan, a, b, rowConstant };
  }
  if (!plan.rawPayload && plan.fieldKeys?.length && plan.fieldKeys.every(psRowTypeKey)) {
    const rowConstant = plan.fn(psRowTypeView({}, type));
    return { ...plan, fn: () => rowConstant, rowConstant };
  }
  const copy = {
    ...plan,
    fn: (f) => plan.fn(psRowTypeView(f, type)),
    original: plan,
  };
  if (plan.rawPayload) {
    copy.rawPayload = {
      ...plan.rawPayload,
      eval: (f, bytes) => plan.rawPayload.eval(psRowTypeView(f, type), bytes),
    };
  }
  return copy;
}
function psTypedRowPlans(plan) {
  return {
    physical: psPlanForRowType(plan, "physical"),
    pdu: psPlanForRowType(plan, "pdu"),
    sdu: psPlanForRowType(plan, "sdu"),
  };
}
function psRowVisibility(config) {
  return { pdu: config.messageRows !== false, sdu: config.sduRows === true };
}
function psTypedRows(p, messages, allMessages, plans, raw, scoped, keys, visibility) {
  const allowPdu = visibility.pdu && plans.pdu.rowConstant !== false,
    allowSdu = visibility.sdu && plans.sdu.rowConstant !== false;
  const matched = [];
  if (
    plans.physical.rowConstant !== false &&
    (plans.physical.rowConstant === true ||
      (scoped
        ? psPacketScopedMatch(p, allMessages, plans.physical, raw, keys)
        : uaEvalPlan(plans.physical, p.f, raw)))
  ) {
    matched.push(p.id);
  }
  if (allowSdu) {
    for (const [index, scope] of psPacketSdus(p).entries()) {
      if (uaSduMatches(plans.sdu, null, p, scope, raw)) {
        matched.push(psSduRecordId(p.id, index));
      }
    }
  }
  if (allowPdu || allowSdu) {
    for (const r of messages ?? []) {
      const scopes =
        allowSdu || (allowPdu && scoped && plans.pdu.rowConstant === undefined)
          ? psMessageSdus(r)
          : [];
      const pduMatch =
        allowPdu &&
        (plans.pdu.rowConstant ??
          (scoped && scopes.length
            ? scopes.some((scope) => uaSduMatches(plans.pdu, r, p, scope, raw))
            : uaSduMatches(plans.pdu, r, p, null, raw)));
      const id = psMessageRecordId(r.id);
      if (pduMatch) {
        matched.push(id);
      }
      if (allowSdu) {
        for (const [index, scope] of scopes.entries()) {
          if (uaSduMatches(plans.sdu, r, p, scope, raw)) {
            matched.push(id + "_sdu_" + index);
          }
        }
      }
    }
  }
  return matched;
}
function psSduPlanFields(plan, set = new Set()) {
  if (!plan) {
    return set;
  }
  if (plan.op === "leaf") {
    for (const k of plan.fieldKeys ?? []) {
      set.add(k.replace(/^(?:pdu|reassembled)\./, ""));
    }
  } else {
    psSduPlanFields(plan.a, set);
    psSduPlanFields(plan.b, set);
  }
  return set;
}
function psPluginScopeRelevant(plan, keys) {
  for (const k of psSduPlanFields(plan)) {
    if (keys.has(k)) {
      return true;
    }
  }
  return false;
}
// Cache exact result bitmaps only for queries composed of indexed SDU fields.
// Do not cache mixed/display-dependent, virtual, named-expression or raw-byte leaves.
function psSduCacheablePlan(plan, keys) {
  if (!plan) {
    return false;
  }
  if (plan.op === "leaf") {
    return (
      !plan.rawPayload &&
      !!plan.fieldKeys?.length &&
      plan.fieldKeys.every(
        (k) => uaScopedKey(k) || keys.has(k.replace(/^(?:pdu|reassembled)\./, ""))
      )
    );
  }
  return (
    psSduCacheablePlan(plan.a, keys) && (plan.op === "not" || psSduCacheablePlan(plan.b, keys))
  );
}

function uaSduScopes(r) {
  if (r?.kind !== "OPC UA Message" || !r.appData) {
    return [];
  }
  const cached = uaScopeCache.get(r);
  if (cached !== undefined) {
    return cached;
  }
  const x = uaDecodeService(r.appData, true),
    list = [],
    structures = new Set(),
    leaves = [];
  function walk(o, path, choices) {
    if (!o || typeof o !== "object") {
      return false;
    }
    if (Array.isArray(o)) {
      const structured =
        o.some((v) => v && typeof v === "object" && !Array.isArray(v)) &&
        !path.endsWith(".diagnostic_infos") &&
        !path.endsWith(".value.value");
      if (!structured) {
        return false;
      }
      structures.add(path);
      for (let i = 0; i < o.length; i++) {
        const child = path + "[" + i + "]",
          next = new Map(choices);
        next.set(path, i);
        if (!walk(o[i], child, next)) {
          leaves.push({
            path: child,
            key: path.split(".").at(-1),
            index: i,
            choices: next,
          });
        }
      }
      return true;
    }
    if (Object.hasOwn(o, "type") && UA_TYPES.includes(o.type) && Object.hasOwn(o, "value")) {
      return false;
    }
    let found = false;
    for (const [k, v] of Object.entries(o)) {
      if (!["password", "token_data", "hex"].includes(k)) {
        found = walk(v, path + "." + k, choices) || found;
      }
    }
    return found;
  }
  if (x.fields["opcua.decode_status"] === "Complete") {
    walk(x.decoded.parameters, "opcua.parameters", new Map());
  }
  const byRoot = new Map(),
    byScope = new Map();
  for (const v of x.ranges.uaValues ?? []) {
    const root = /^opcua\.parameters\.[^.\[]+\[\d+\]/.exec(v.path)?.[0];
    if (root) {
      if (!byRoot.has(root)) {
        byRoot.set(root, []);
      }
      byRoot.get(root).push(v);
    }
    let owner = "";
    for (const match of v.path.matchAll(/\[\d+\]/g)) {
      if (structures.has(v.path.slice(0, match.index))) {
        owner = v.path.slice(0, match.index + match[0].length);
      }
    }
    if (!byScope.has(owner)) {
      byScope.set(owner, []);
    }
    byScope.get(owner).push(v);
  }
  for (const item of leaves) {
    const fields = uaCollectFields({}, x.decoded, { ...item, structures }),
      range = x.ranges.get(item.path);
    const items =
      item.choices.size === 1 && byRoot.has(item.path)
        ? byRoot.get(item.path)
        : [...(byScope.get("") ?? [])];
    if (!(item.choices.size === 1 && byRoot.has(item.path))) {
      for (const [root, i] of item.choices) {
        for (const v of byScope.get(root + "[" + i + "]") ?? []) {
          items.push(v);
        }
      }
    }
    const values = items.map(({ off, len, type }) => ({ off, len, type }));
    if (item.choices.size > 1) {
      values.sort((a, b) => a.off - b.off);
    }
    list.push({
      key: item.key,
      index: item.index,
      path: item.path,
      fields,
      range,
      values,
    });
  }
  return uaScopeCache.put(r, list, psScopeWeight(list) + r.appData.byteLength);
}
function uaSduView(r, p, scope) {
  return new Proxy(Object.create(null), {
    get: (_, key) => {
      if (typeof key !== "string") {
        return undefined;
      }
      if (key === "frame.type") {
        return "sdu";
      }
      if (key === "frame.virtual") {
        return true;
      }
      const prefix = psMessagePrefix(r),
        bare = key.replace(/^(?:pdu|reassembled)\./, "");
      if (bare !== key && !key.startsWith(prefix)) {
        return undefined;
      }
      if (bare === "opcua.value") {
        if (Object.hasOwn(scope, "displayValue")) {
          return scope.displayValue;
        }
        const binary = scope.values.filter((v) => v.type === "ByteString");
        if (binary.length) {
          const value = scope.fields[bare],
            strings = binary.map((v) => uaHexText(r.appData.subarray(v.off, v.off + v.len)));
          if (value !== undefined) {
            strings.unshift(...[].concat(value));
          }
          const display = strings.length === 1 ? strings[0] : strings;
          if (strings.reduce((n, v) => n + String(v).length, 0) <= 4096) {
            scope.displayValue = display;
          }
          return display;
        }
      }
      if (uaScopedKey(bare)) {
        return scope.fields[bare];
      }
      return psMessageField(r, p, key);
    },
  });
}
function uaAliasKey(k) {
  return (
    typeof k === "string" &&
    UA_SDU_ALIASES.has(k.replace(/^(?:pdu|reassembled)\./, "").replace(/^opcua\./, "")) &&
    /^(?:(?:pdu|reassembled)\.)?opcua\./.test(k)
  );
}
function uaPlanScoped(plan) {
  return !!(plan && (plan.uaScoped || uaPlanScoped(plan.a) || uaPlanScoped(plan.b)));
}
function uaEvalPlan(plan, f, rawMatch) {
  if (plan.op === "and") {
    return uaEvalPlan(plan.a, f, rawMatch) && uaEvalPlan(plan.b, f, rawMatch);
  }
  if (plan.op === "or") {
    return uaEvalPlan(plan.a, f, rawMatch) || uaEvalPlan(plan.b, f, rawMatch);
  }
  if (plan.op === "not") {
    return !uaEvalPlan(plan.a, f, rawMatch);
  }
  return plan.rawPayload ? rawMatch(plan, f) : plan.fn(f);
}
function uaSduMatches(plan, r, p, scope, rawMatch = () => false) {
  if (!plan) {
    return true;
  }
  const f = psSduFieldView(r, p, scope);
  if (!r) {
    return uaEvalPlan(plan, f, rawMatch);
  }
  return uaEvalPlan(plan, f, (leaf, fields) => {
    if (leaf.rawPayload.key !== "opcua.value.bytes") {
      return rawMatch(leaf, fields, r);
    }
    // Only a decoded OPC UA service owns Variant byte ranges. A wire chunk's parent
    // bitmap can refer to an entirely different message completed in the same frame.
    if (r.kind !== "OPC UA Message" || !r.appData || scope?.kind === "plugin") {
      return false;
    }
    const ranges = scope ? scope.values : uaValueByteRanges(r.appData);
    return ranges.some((v) =>
      leaf.rawPayload.eval(fields, r.appData.subarray(v.off, v.off + v.len))
    );
  });
}
// A compact PDU can be tested without building per-SDU objects, field maps,
// byte-range objects or one Proxy per leaf. Restore full detail only for visible SDUs.
function psCompactSduMatch(data, r, p, plan, raw, keys) {
  const [, names, owned, namespaces, rows] = data;
  let relevant = false;
  for (const k of keys) {
    if (owned.includes(names.indexOf(k)) || namespaces.some((n) => k.startsWith(n + "."))) {
      relevant = true;
      break;
    }
  }
  if (!relevant || !rows.length) {
    return -1;
  }
  let values;
  const f = p.f,
    prefix = r ? psMessagePrefix(r) : "";
  const view = new Proxy(Object.create(null), {
    get: (_, key) => {
      if (typeof key !== "string") {
        return undefined;
      }
      let idx = names.indexOf(key);
      if (idx >= 0) {
        for (let i = 0; i < values.length; i += 2) {
          if (values[i] === idx) {
            return values[i + 1];
          }
        }
      }
      const bare = key.startsWith("pdu.")
        ? key.slice(4)
        : key.startsWith("reassembled.")
          ? key.slice(12)
          : key;
      if (bare !== key) {
        idx = names.indexOf(bare);
      }
      const own = owned.includes(idx),
        specific = own || namespaces.some((n) => bare.startsWith(n + "."));
      if (specific && bare !== key && (!r || !key.startsWith(prefix))) {
        return undefined;
      }
      if (bare !== key && idx >= 0) {
        for (let i = 0; i < values.length; i += 2) {
          if (values[i] === idx) {
            return values[i + 1];
          }
        }
      }
      if (specific) {
        return own ? undefined : r ? (r.app?.fields ?? r.fields)?.[bare] : f[bare];
      }
      return r ? psMessageField(r, p, key) : f[key];
    },
  });
  for (const row of rows) {
    values = row[3];
    if (uaEvalPlan(plan, view, (leaf, fields) => raw(leaf, fields, r))) {
      return 1;
    }
  }
  return 0;
}
function psPacketScopedMatch(p, rows, plan, raw = () => false, keys = psSduPlanFields(plan)) {
  const f = p.f,
    js = f[PS_SDU_JS],
    lua = f[PS_SDU_LUA],
    ids = f["reassembly.message"];
  if (js === undefined && lua === undefined && ids == null) {
    return uaEvalPlan(plan, f, raw);
  }
  let candidate = false;
  const ua = uaPlanScoped(plan);
  function relevant(scope) {
    if (scope.kind !== "plugin") {
      return ua;
    }
    for (const k of keys) {
      if (scope.owned.includes(k)) {
        return true;
      }
      for (const n of scope.namespaces) {
        if (k.startsWith(n + ".")) {
          return true;
        }
      }
    }
    return false;
  }
  function matches(r, scopes) {
    for (const scope of scopes) {
      if (!relevant(scope)) {
        continue;
      }
      candidate = true;
      if (uaSduMatches(plan, r, p, scope, raw)) {
        return true;
      }
    }
    return false;
  }
  function encoded(r, value) {
    const pack = psGetSduPack(value);
    if (!pack) {
      return false;
    }
    if (pack.data[0] !== 2) {
      return matches(r, (pack.scopes ??= psUnpackSdus(pack.data)));
    }
    const result = psCompactSduMatch(pack.data, r, p, plan, raw, keys);
    if (result >= 0) {
      candidate = true;
    }
    return result === 1;
  }
  if (js !== undefined && encoded(null, js)) {
    return true;
  }
  if (lua !== undefined && encoded(null, lua)) {
    return true;
  }
  if (ids != null) {
    for (const id of Array.isArray(ids) ? ids : [ids]) {
      const r = rows[id - 1];
      if (r?.frame !== p.id || !((r.kind === "OPC UA Message" && r.appData) || r.sduData?.length)) {
        continue;
      }
      if (typeof r.sduData?.[0] === "string" && r.kind !== "OPC UA Message") {
        for (const value of r.sduData) {
          if (encoded(r, value)) {
            return true;
          }
        }
        continue;
      }
      const scopes = psMessageSdus(r);
      if (scopes.length) {
        if (matches(r, scopes)) {
          return true;
        }
      } else if (r.kind === "OPC UA Message" && ua) {
        candidate = true;
        if (uaSduMatches(plan, r, p, null, raw)) {
          return true;
        }
      }
    }
  }
  return !candidate && uaEvalPlan(plan, f, raw);
}
function uaPacketScopedMatch(p, rows, plan, raw = () => false) {
  const ids = p.f["reassembly.message"];
  if (ids == null) {
    return uaEvalPlan(plan, p.f, raw);
  }
  const messages = []
    .concat(ids)
    .map((id) => rows[id - 1])
    .filter((r) => r?.kind === "OPC UA Message" && r.frame === p.id && r.appData);
  if (!messages.length) {
    return uaEvalPlan(plan, p.f, raw);
  }
  return messages.some((r) => {
    const scopes = uaSduScopes(r);
    return scopes.length
      ? scopes.some((scope) => uaSduMatches(plan, r, p, scope, raw))
      : uaSduMatches(plan, r, p, null, raw);
  });
}
// Credentials are decoded from captured bytes only on demand; never index the text.
const UA_PASSWORD_PATH = "opcua.parameters.user_identity_token.body.password";
function uaUsernameToken(x) {
  const t = x.decoded.parameters?.user_identity_token;
  return x.name === "ActivateSessionRequest" &&
    x.fields["opcua.decode_status"] === "Complete" &&
    t?.type === "UserNameIdentityToken" &&
    t.encoding === 1 &&
    !t.decode_error &&
    !t.trailing_bytes &&
    t.body &&
    Object.hasOwn(t.body, "encryption_algorithm")
    ? t.body
    : null;
}
function uaPasswordDetails(data, x, security, reveal = false) {
  const t = uaUsernameToken(x);
  if (!t) {
    return [];
  }
  const range = x.ranges.get(UA_PASSWORD_PATH),
    length = t.password?.length;
  if (
    !range ||
    range.len !== (length ?? 0) + 4 ||
    range.off < 0 ||
    range.off + range.len > data.length
  ) {
    return [];
  }
  const payload = { off: range.off + 4, len: length ?? 0 },
    span = payload.len ? payload : range,
    entry = (key, value, r = span) => ({
      depth: 1,
      key,
      text: key,
      value,
      off: r.off,
      len: r.len,
      detailOnly: true,
    });
  const status = (value) => entry("opcua.user_token.password_status", value);
  if (t.password === null) {
    return [status("Null password")];
  }
  if (t.encryption_algorithm !== null && t.encryption_algorithm !== "") {
    return [status("Encrypted token · " + t.encryption_algorithm)];
  }
  const confirmed = security === "None (OPN policy)",
    assumed = security === "None (manual assumption)",
    candidate = security?.startsWith("Unverified plaintext candidate");
  if (!confirmed && !assumed && !candidate) {
    return [status("Token encryption not established · password not interpreted")];
  }
  if (!reveal) {
    return [
      status(
        confirmed
          ? "Unencrypted password · hidden in Settings → Security"
          : "Unverified token · password hidden in Settings → Security"
      ),
    ];
  }
  if (length > 16384) {
    return [status("Password exceeds detail display limit (16384 bytes)")];
  }
  let value;
  try {
    value = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(
      data.subarray(payload.off, payload.off + payload.len)
    );
  } catch {
    return [status("No encryption algorithm declared, but password is not valid UTF-8")];
  }
  const key = confirmed ? UA_PASSWORD_PATH : UA_PASSWORD_PATH + "_candidate";
  return [
    status(
      confirmed
        ? "Unencrypted password (observed None channel)"
        : assumed
          ? "Unverified password (manual None assumption)"
          : "Unverified plaintext candidate (channel policy not captured)"
    ),
    entry(key, value),
  ];
}
// Match only exact canonical paths. Ambiguous aggregates and implicit values have no byte range.
// Create real tree nodes for arrays of structured service values. Array length and
// individual element spans come from the UA binary reader, never from guessed offsets.
function uaGroupStructuredItems(items, ranges, length, allowUnpositioned = false) {
  const root = { children: [], nodes: new Map() },
    group = (parent, key, text, value) => {
      let n = parent.nodes.get(key);
      if (n) {
        return n;
      }
      const r = ranges.get(key),
        valid = r && r.off >= 0 && r.len > 0 && r.off + r.len <= length;
      if (!valid && !allowUnpositioned) {
        return parent;
      }
      n = {
        children: [],
        nodes: new Map(),
        item: {
          key,
          text,
          value,
          off: valid ? r.off : -1,
          len: valid ? r.len : 0,
          detailOnly: true,
          structuredGroup: true,
        },
      };
      parent.nodes.set(key, n);
      parent.children.push(n);
      return n;
    };
  const human = (k) => k.replace(/^.*[.]/, "").replace(/_/g, " ");
  for (const item of items) {
    if (!item.key || !/^opcua\.(?:header|parameters)\./.test(item.key)) {
      root.children.push({ item });
      continue;
    }
    let parent = root,
      last = "";
    // Only indexes followed by another field denote a structured element, not a byte array leaf.
    for (const m of item.key.matchAll(/\[(\d+)\](?=\.)/g)) {
      const list = item.key.slice(0, m.index),
        element = item.key.slice(0, m.index + m[0].length);
      const collection = group(parent, list, human(list), "");
      if (collection !== parent) {
        parent = collection;
      }
      const node = group(
        parent,
        element,
        (/nodes_to_(?:write|read)$/.test(list) ? "Request" : "Item") + " [" + m[1] + "]",
        ""
      );
      if (node !== parent) {
        parent = node;
        last = element;
        if (item.key === element + ".node_id" && typeof item.value === "string") {
          node.item.text = node.item.text.split(" · ")[0] + " · " + item.value.slice(0, 120);
        }
      }
    }
    parent.children.push({
      item: last ? { ...item, text: item.key.slice(last.length + 1) } : item,
    });
  }
  const out = [];
  function flatten(n, depth) {
    for (const c of n.children) {
      const x = c.item;
      if (!x) {
        continue;
      }
      if (x.structuredGroup) {
        out.push({ ...x, depth });
        flatten(c, depth + 1);
      } else {
        out.push({ ...x, depth: x.key ? depth : 0 });
      }
    }
  }
  flatten(root, 1);
  return out;
}
function uaHexText(a) {
  const parts = [];
  for (let i = 0; i < a.length; i += 8192) {
    parts.push(Array.from(a.subarray(i, i + 8192), (v) => hex2[v]).join(":"));
  }
  return parts.join(":");
}
function uaValueByteRanges(data) {
  const x = uaDecodeService(data, true);
  return (x.ranges.uaValues ?? []).filter(
    (v) => v.len > 0 && v.off >= 0 && v.off + v.len <= data.length
  );
}
function uaServiceDetailItems(data, security, reveal = false, includeUnpositioned = false) {
  const x = uaDecodeService(data, true),
    items = [],
    canonical = Object.entries(x.fields).filter(
      ([k]) => k.startsWith("opcua.header.") || k.startsWith("opcua.parameters.")
    );
  const add = (key, value, range) => {
    if (range && range.off >= 0 && range.len > 0 && range.off + range.len <= data.length) {
      items.push({
        depth: 1,
        key,
        text: key,
        value,
        off: range.off,
        len: range.len,
      });
    } else if (includeUnpositioned && /^opcua\.(?:header|parameters)\./.test(key)) {
      items.push({ depth: 1, key, text: key, value, off: -1, len: 0 });
    }
  };
  const rangeFor = (k) =>
    x.ranges.get(k) ?? (k.endsWith("_name") ? x.ranges.get(k.slice(0, -5)) : undefined);
  items.push({
    depth: 0,
    text: "OPC UA · " + (x.name ?? "Service"),
    off: data.length ? 0 : -1,
    len: data.length,
  });
  for (const [k, v] of Object.entries(x.fields)) {
    let range = rangeFor(k);
    if (
      !range &&
      !Array.isArray(v) &&
      !k.startsWith("opcua.header.") &&
      !k.startsWith("opcua.parameters.")
    ) {
      const suffix = k.slice(6),
        matches = canonical.filter(
          ([path, value]) =>
            Object.is(value, v) &&
            (path.endsWith("." + suffix) ||
              (suffix === "value" && path.endsWith(".value.value")) ||
              (suffix === "value_type" && path.endsWith(".value.type")) ||
              (suffix === "service_result" && path === "opcua.header.service_result") ||
              (suffix === "service_result_name" && path === "opcua.header.service_result_name"))
        );
      if (matches.length === 1) {
        range = rangeFor(matches[0][0]);
      }
    }
    add(k, v, range);
  }
  // Detail-only parent values (not added to the indexed packet fields).
  const present = new Set(items.map((i) => i.key)),
    arrays = [];
  const walk = (o, path) => {
    if (!o || typeof o !== "object") {
      return;
    }
    if (Array.isArray(o)) {
      for (let i = 0; i < o.length; i++) {
        if (typeof o[i] === "object") {
          walk(o[i], path + "[" + i + "]");
        }
      }
      return;
    }
    if (
      Array.isArray(o.value) &&
      UA_TYPES.includes(o.type) &&
      o.value.every((v) => v == null || ["number", "string", "boolean"].includes(typeof v))
    ) {
      arrays.push({ path: path + ".value", values: o.value });
    }
    for (const [k, v] of Object.entries(o)) {
      if (!["password", "token_data", "hex"].includes(k)) {
        walk(v, path + "." + k);
      }
    }
  };
  walk(x.decoded.parameters, "opcua.parameters");
  walk(x.decoded.header, "opcua.header");
  for (const { path, values } of arrays) {
    const r = x.ranges.get(path);
    if (!r || r.len <= 0 || r.off + r.len > data.length) {
      continue;
    }
    items.push({
      depth: 1,
      key: path,
      text: path,
      value: values,
      off: r.off,
      len: r.len,
      arrayParent: true,
      detailOnly: true,
    });
    // Keep the exact existing indexed children. Additional values are display-only.
    for (let i = 0; i < values.length; i++) {
      const key = path + "[" + i + "]",
        span = x.ranges.get(key);
      if (!present.has(key) && span && span.len > 0 && span.off + span.len <= data.length) {
        items.push({
          depth: 1,
          key,
          text: key,
          value: values[i],
          off: span.off,
          len: span.len,
          arrayChild: true,
          detailOnly: true,
        });
      }
    }
  }
  for (const v of x.ranges.uaByteStrings ?? []) {
    if (v.off < 0 || v.len < 0 || v.off + v.len > data.length) {
      continue;
    }
    const value = uaHexText(data.subarray(v.off, v.off + v.len));
    items.push({
      depth: 1,
      key: v.path,
      text: v.path,
      value,
      off: v.off,
      len: v.len,
      detailOnly: true,
      byteValue: true,
    });
  }
  items.push(...uaPasswordDetails(data, x, security, reveal));
  return uaGroupStructuredItems(items, x.ranges, data.length, includeUnpositioned);
}
function psS7ReturnLabel(key, value) {
  if (
    !/^(?:(?:pdu|reassembled)\.)?s7comm\.data_items\[\d+\]\.return_code$/.test(key) ||
    !Number.isInteger(value) ||
    value < 0 ||
    value > 255
  ) {
    return null;
  }
  const names = {
    0: "Reserved",
    1: "Hardware fault",
    3: "Access fault",
    5: "Address out of range",
    6: "Type not supported",
    7: "Data type inconsistent",
    10: "Item not available",
    255: "Success",
  };
  return (
    "0x" +
    value.toString(16).padStart(2, "0").toUpperCase() +
    " (" +
    (names[value] ?? "Unknown") +
    ")"
  );
}
function psS7DetailFields(fields) {
  const key = (f) => f.rawKey ?? f.key ?? "",
    items = new Map(),
    covered = new Set();
  for (const f of fields) {
    const m = /^((?:(?:pdu|reassembled)\.)?s7comm)\.data_items\[(\d+)\]\.(.+)$/.exec(key(f));
    if (!m) {
      continue;
    }
    const [, prefix, index, member] = m;
    let group = items.get(prefix);
    if (!group) {
      items.set(prefix, (group = new Map()));
    }
    let list = group.get(index);
    if (!list) {
      group.set(index, (list = []));
    }
    list.push({ f, member });
    if (member === "return_code") {
      covered.add(prefix + ".return_code");
    }
  }
  if (!items.size) {
    return fields;
  }
  const moved = new Map();
  for (const [prefix, group] of items) {
    for (const list of group.values()) {
      for (const { f } of list) {
        moved.set(f, prefix);
      }
    }
  }
  const out = [],
    shown = new Set();
  for (const f of fields) {
    if (covered.has(key(f))) {
      continue;
    }
    const prefix = moved.get(f);
    if (!prefix) {
      out.push(f);
      continue;
    }
    if (shown.has(prefix)) {
      continue;
    }
    shown.add(prefix);
    const depth = f.depth ?? 0,
      group = items.get(prefix);
    out.push({
      key: "Data Items",
      text: "Data Items",
      rawKey: "",
      v: "",
      off: -1,
      len: 0,
      depth,
      tree: true,
      structuredGroup: true,
    });
    for (const [index, list] of group) {
      out.push({
        key: "[" + index + "]",
        text: "[" + index + "]",
        rawKey: "",
        v: "",
        off: -1,
        len: 0,
        depth: depth + 1,
        tree: true,
        structuredGroup: true,
      });
      for (const { f: child, member } of list) {
        out.push({
          ...child,
          rawKey: key(child),
          displayKey: member === "return_code" ? "Return Code" : member,
          depth: depth + 2,
          tree: true,
        });
      }
    }
  }
  return out;
}
function psDetailArrayGroups(fields) {
  fields = psS7DetailFields(fields);
  const parents = new Map(),
    children = new Map();
  for (const f of fields) {
    const k = f.rawKey ?? f.key;
    if (k && Array.isArray(f.v) && (f.arrayParent || (f.off >= 0 && f.len > 0))) {
      parents.set(k, f);
    }
  }
  for (const f of fields) {
    const k = f.rawKey ?? f.key,
      m = /^(.*)\[(\d+)\]$/.exec(k);
    if (m && parents.has(m[1])) {
      const a = children.get(m[1]) ?? [];
      a.push({ f, i: Number(m[2]) });
      children.set(m[1], a);
    }
  }
  const moved = new Set([...children.values()].flat().map((x) => x.f)),
    out = [];
  for (const f of fields) {
    if (moved.has(f)) {
      continue;
    }
    const k = f.rawKey ?? f.key,
      a = children.get(k);
    if (!a?.length) {
      out.push(f);
      continue;
    }
    const depth = f.depth ?? 0;
    out.push({
      ...f,
      tree: true,
      depth,
      arrayParent: true,
      defaultCollapsed: true,
    });
    for (const { f: child } of a.sort((a, b) => a.i - b.i)) {
      out.push({ ...child, tree: true, depth: depth + 1 });
    }
  }
  return out;
}
function uaPhysicalSpans(r, p, buf) {
  if (!r.appData) {
    return [];
  }
  const spans = [],
    a = new Uint8Array(buf, p.off, p.cap);
  for (const q of r.uaSourceSpans ?? []) {
    if (q.id !== p.id) {
      continue;
    }
    const off = p.payload + q.payloadOff;
    if (
      q.off < 0 ||
      q.len <= 0 ||
      q.off + q.len > r.appData.length ||
      off < p.payload ||
      off + q.len > p.payloadEnd ||
      off + q.len > a.length
    ) {
      continue;
    }
    if (r.appData.subarray(q.off, q.off + q.len).every((v, i) => v === a[off + i])) {
      spans.push({ off: q.off, len: q.len, packetOff: off });
    }
  }
  if (!spans.length) {
    const off = uaOriginalBodyOffset(r, p, buf);
    if (off >= 0) {
      spans.push({ off: 0, len: r.appData.length, packetOff: off });
    }
  }
  return spans;
}
function uaProjectRange(spans, field) {
  if (!field || field.off < 0 || field.len <= 0) {
    return { off: -1, len: 0, byteRanges: [] };
  }
  const parts = [];
  for (const q of spans) {
    const lo = Math.max(q.off, field.off),
      hi = Math.min(q.off + q.len, field.off + field.len);
    if (hi > lo) {
      parts.push({ off: q.packetOff + lo - q.off, len: hi - lo });
    }
  }
  parts.sort((a, b) => a.off - b.off);
  return {
    off: parts.length === 1 ? parts[0].off : -1,
    len: parts.reduce((n, x) => n + x.len, 0),
    byteRanges: parts,
  };
}
function uaOriginalBodyOffset(r, p, buf) {
  if (
    !r.appData ||
    r.frames.length !== 1 ||
    r.frames[0] !== p.id ||
    r.fields["opcua.message.chunks"] !== 1
  ) {
    return -1;
  }
  const a = new Uint8Array(buf, p.off + p.payload, p.payloadEnd - p.payload),
    dv = new DataView(a.buffer, a.byteOffset, a.byteLength);
  let found = -1;
  for (let at = 0; at + 8 <= a.length; ) {
    const h = uaTcpHeader(a, at);
    if (!h || at + h.length > a.length) {
      break;
    }
    if (h.chunk === "F" && h.type === r.fields["opcua.message_type"]) {
      try {
        const chunk = a.subarray(at, at + h.length),
          header = h.type === "OPN" ? uaOpenHeader(chunk).offset : 16,
          body = header + 8;
        if (
          body <= chunk.length &&
          dv.getUint32(at + header + 4, true) === r.uaRequest &&
          chunk.length - body === r.appData.length &&
          r.appData.every((v, i) => v === chunk[body + i])
        ) {
          if (found >= 0) {
            return -1;
          }
          found = p.payload + at + body;
        }
      } catch (e) {}
    }
    at += h.length;
  }
  return found;
}
Object.assign(BASE_FIELDS, {
  "opcua.service_id": "UA Binary service encoding ID",
  "opcua.service_name": "OPC UA service name",
  "opcua.service_role": "Request or response",
  "opcua.decode_status": "UA Binary decode status",
  "opcua.node_id": "NodeId(s)",
  "opcua.attribute_id": "Attribute ID(s)",
  "opcua.value": "Variant value(s)",
  "opcua.value_type": "Variant type(s)",
  "opcua.status_code": "StatusCode(s), numeric",
  "opcua.status_name": "StatusCode names",
  "opcua.result_status_code": "Per-result or DataValue StatusCode",
  "opcua.result_status_name": "Per-result or DataValue StatusCode name",
  "opcua.service_result": "ResponseHeader ServiceResult",
  "opcua.service_result_name": "ResponseHeader ServiceResult name",
  "opcua.request_handle": "RequestHandle",
  "opcua.session_id": "SessionId",
  "opcua.authentication_token": "Authentication token",
  "opcua.subscription_id": "SubscriptionId",
  "opcua.monitored_item_id": "MonitoredItemId",
  "opcua.client_handle": "ClientHandle",
  "opcua.endpoint_url": "Endpoint URL",
  "opcua.source_timestamp": "Source timestamp",
  "opcua.server_timestamp": "Server timestamp",
});

const UA_NONE = "http://opcfoundation.org/UA/SecurityPolicy#None";
function uaOpenHeader(a) {
  const r = new UABinary(a);
  r.p = 12;
  const policy = r.string();
  r.bytes();
  r.bytes();
  return { policy, offset: r.p };
}
// Only complete, pure UA Binary service decoding is memoized. Channel policy,
// sequences, request IDs, source spans and plugin state are deliberately excluded.
const UA_REPLAY_SERVICES = new Set([
  "ReadRequest",
  "ReadResponse",
  "WriteRequest",
  "WriteResponse",
  "BrowseRequest",
  "BrowseResponse",
  "BrowseNextRequest",
  "BrowseNextResponse",
  "PublishRequest",
  "PublishResponse",
]);
class PsUaServiceReplayCache {
  constructor(limit = 8 * 1024 * 1024, maxEntries = 1024, maxBody = 128 * 1024) {
    this.limit = limit;
    this.maxEntries = maxEntries;
    this.maxBody = maxBody;
    this.clear();
  }
  clear() {
    this.entries = new Map();
    this.bytes = 0;
    this.scanToken = null;
    this.scanSkipped = 0;
    this.scanRetired = 0;
    this.hits = 0;
    this.misses = 0;
    this.bypasses = 0;
    this.evictions = 0;
    this.decodes = 0;
    this.collisions = 0;
  }
  key(body, service) {
    let h = 2166136261;
    for (let i = 0; i < body.length; i++) {
      h = Math.imul(h ^ body[i], 16777619);
    }
    return service + ":" + body.length + ":" + (h >>> 0);
  }
  clone(value) {
    if (Array.isArray(value)) {
      return value.map((v) => this.clone(v));
    }
    if (value && typeof value === "object") {
      const out = {};
      for (const k of Object.keys(value)) {
        out[k] = this.clone(value[k]);
      }
      return out;
    }
    return value;
  }
  weight(value) {
    let n = 0;
    const todo = [value];
    while (todo.length && n <= this.limit) {
      const x = todo.pop();
      if (typeof x === "string") {
        n += 24 + x.length * 2;
      } else if (Array.isArray(x)) {
        n += 32 + x.length * 8;
        for (const y of x) {
          todo.push(y);
        }
      } else if (x && typeof x === "object") {
        n += 64;
        for (const [k, v] of Object.entries(x)) {
          n += 48 + k.length * 2;
          todo.push(v);
        }
      } else {
        n += 16;
      }
    }
    return n;
  }
  decode(body, service = uaServiceId(body)) {
    if (
      !UA_REPLAY_SERVICES.has(UA_SERVICE_NAMES[service]) ||
      body.length > this.maxBody ||
      !this.maxEntries ||
      !this.limit
    ) {
      this.bypasses++;
      this.decodes++;
      return uaDecodeService(body);
    }
    const key = this.key(body, service),
      old = this.entries.get(key);
    if (old) {
      const same = old.body.length === body.length && old.body.every((v, i) => v === body[i]);
      if (same) {
        this.entries.delete(key);
        this.entries.set(key, old);
        psReplayScanTouch(this, key);
        this.hits++;
        return this.clone(old.result);
      }
      this.collisions++;
      this.entries.delete(key);
      this.bytes -= old.weight;
    }
    this.misses++;
    this.decodes++;
    const result = uaDecodeService(body);
    if (result.fields["opcua.decode_status"] !== "Complete") {
      return result;
    }
    const weight = body.length + 256 + this.weight(result);
    if (weight > this.limit) {
      return result;
    }
    if (!psReplayScanAdmit(this, weight)) {
      return result;
    }
    while (
      this.entries.size &&
      (this.bytes + weight > this.limit || this.entries.size >= this.maxEntries)
    ) {
      const [k, e] = this.entries.entries().next().value;
      this.entries.delete(k);
      this.bytes -= e.weight;
      this.evictions++;
    }
    this.entries.set(key, {
      body: new Uint8Array(body),
      result: this.clone(result),
      weight,
    });
    this.bytes += weight;
    psReplayScanTouch(this, key);
    return result;
  }
  stats() {
    return {
      entries: this.entries.size,
      estimatedBytes: this.bytes,
      limitBytes: this.limit,
      maxEntries: this.maxEntries,
      hits: this.hits,
      misses: this.misses,
      bypasses: this.bypasses,
      evictions: this.evictions,
      scanSkipped: this.scanSkipped,
      scanRetired: this.scanRetired,
      decodes: this.decodes,
      collisions: this.collisions,
    };
  }
}
const psUaServiceReplayCache = new PsUaServiceReplayCache();
function uaPlainMessages(
  rows,
  cap = 4 * 1024 * 1024,
  assume = true,
  state = { policy: null, channels: new Map() },
  recoverUnknown = false,
  decodeService = (body) => uaDecodeService(body)
) {
  const out = [],
    notes = [];
  let pending = null,
    total = 0;
  const abandon = (t) => {
    if (pending) {
      notes.push(t);
    }
    pending = null;
  };
  for (const r of rows) {
    if (r.discontinuity) {
      abandon("OPC UA discontinuity; pending chunks discarded");
    }
    const a = r.data;
    if (a.length < 8) {
      abandon("Interrupted OPC UA message");
      continue;
    }
    const type = String.fromCharCode(a[0], a[1], a[2]);
    if (!["OPN", "MSG", "CLO"].includes(type)) {
      abandon("Interrupted OPC UA message");
      continue;
    }
    const d = new DataView(a.buffer, a.byteOffset, a.byteLength);
    if (a.length < 12) {
      continue;
    }
    const c = String.fromCharCode(a[3]),
      channel = d.getUint32(8, true);
    let token = 0,
      offset = 16,
      security = "";
    if (type === "OPN") {
      try {
        const h = uaOpenHeader(a);
        state.policy = h.policy;
        if (channel) {
          state.channels.set(channel, h.policy);
        }
        offset = h.offset;
        if (h.policy !== UA_NONE) {
          abandon("Secured OPC UA channel; payload not decoded");
          continue;
        }
        security = "None (OPN policy)";
      } catch (e) {
        abandon(e.message);
        continue;
      }
    } else {
      if (a.length < 24) {
        continue;
      }
      token = d.getUint32(12, true);
      const policy = state.channels.get(channel) ?? state.policy;
      if (policy && policy !== UA_NONE) {
        abandon("Secured OPC UA channel; payload not decoded");
        continue;
      }
      if (policy === UA_NONE) {
        security = "None (OPN policy)";
      } else if (assume) {
        security = "None (manual assumption)";
      } else if (recoverUnknown) {
        security = "Unverified plaintext candidate (OPN policy not captured)";
      } else {
        continue;
      }
    }
    if (offset + 8 > a.length) {
      abandon("Truncated sequence header");
      continue;
    }
    const seq = d.getUint32(offset, true),
      request = d.getUint32(offset + 4, true);
    offset += 8;
    const key = JSON.stringify([type, channel, token, request]);
    if (c === "A") {
      abandon("Aborted OPC UA message");
      continue;
    }
    if (c !== "C" && c !== "F") {
      abandon("Invalid chunk flag");
      continue;
    }
    if (pending && (pending.key !== key || (pending.last + 1) >>> 0 !== seq)) {
      abandon("OPC UA chunk key or sequence mismatch");
      if (c === "F") {
        notes.push("Final chunk skipped after discontinuity");
        continue;
      }
    }
    if (!pending) {
      pending = {
        key,
        first: seq,
        last: seq,
        parts: [],
        ids: new Set(),
        length: 0,
        sourceSpans: [],
        recovered: !!r.discontinuity,
      };
    }
    pending.last = seq;
    pending.parts.push(a.subarray(offset));
    for (const q of r.sourceSpans ?? []) {
      const lo = Math.max(offset, q.off),
        hi = Math.min(a.length, q.off + q.len);
      if (hi > lo) {
        pending.sourceSpans.push({
          id: q.id,
          off: pending.length + lo - offset,
          len: hi - lo,
          payloadOff: q.payloadOff + lo - q.off,
        });
      }
    }
    for (const id of r.ids) {
      pending.ids.add(id);
    }
    pending.length += a.length - offset;
    if (pending.length > cap || pending.parts.length > 4096) {
      abandon("OPC UA message limit");
      break;
    }
    if (c === "F") {
      const body = new Uint8Array(pending.length);
      let at = 0;
      for (const b of pending.parts) {
        body.set(b, at);
        at += b.length;
      }
      const service = uaServiceId(body);
      total += body.length;
      if (total > 16 * 1024 * 1024 || out.length >= 4096) {
        abandon("OPC UA output limit");
        break;
      }
      const decoded = decodeService(body, service);
      const unverified = security.startsWith("Unverified");
      if (
        (unverified || pending.recovered) &&
        decoded.fields["opcua.decode_status"] !== "Complete"
      ) {
        notes.push(
          "OPC UA candidate skipped: complete supported service body required after recovery/unknown policy."
        );
        pending = null;
        continue;
      }
      if (type === "OPN" && decoded.decoded.parameters?.security_token?.channel_id) {
        state.channels.set(decoded.decoded.parameters.security_token.channel_id, UA_NONE);
      }
      const usernameToken = uaUsernameToken(decoded);
      if (
        security === "None (OPN policy)" &&
        usernameToken?.password?.length > 0 &&
        (usernameToken.encryption_algorithm === null || usernameToken.encryption_algorithm === "")
      ) {
        decoded.fields["opcua.user_token.password_unencrypted"] = 1;
      }
      const fields = {
        opcua: true,
        "opcua.message_type": type,
        "opcua.chunk_type": "F",
        "opcua.secure_channel_id": channel,
        "opcua.token_id": token,
        "opcua.message.reassembled": true,
        "opcua.message.request_id": request,
        "opcua.message.sequence_first": pending.first,
        "opcua.message.sequence_last": seq,
        "opcua.message.chunks": pending.parts.length,
        "opcua.message.security_assumption": security,
        ...(unverified ? { "opcua.message.unverified_plaintext": true } : {}),
        ...decoded.fields,
      };
      if (service !== undefined) {
        fields["opcua.message.service_id"] = service;
        if (UA_SERVICE_NAMES[service]) {
          fields["opcua.message.service_name"] = UA_SERVICE_NAMES[service];
        }
      }
      out.push({
        data: body,
        ids: [...pending.ids],
        fields,
        request,
        decoded: decoded.decoded,
        sourceSpans: pending.sourceSpans,
      });
      pending = null;
    }
  }
  abandon("Incomplete OPC UA message");
  return { out, notes };
}
