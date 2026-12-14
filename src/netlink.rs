//! Minimal NETLINK_NETFILTER client: attribute encoding, batched
//! transactions and dumps. Only what portguard needs, no external crates.

use anyhow::{bail, Result};
use std::io;
use std::os::fd::{AsRawFd, OwnedFd};

pub const NLM_F_REQUEST: u16 = 0x1;
pub const NLM_F_ACK: u16 = 0x4;
pub const NLM_F_DUMP: u16 = 0x300;
pub const NLM_F_CREATE: u16 = 0x400;
pub const NLM_F_EXCL: u16 = 0x200;
pub const NLM_F_APPEND: u16 = 0x800;
const NLMSG_ERROR: u16 = 2;
const NLMSG_DONE: u16 = 3;
const NFNL_MSG_BATCH_BEGIN: u16 = 0x10;
const NFNL_MSG_BATCH_END: u16 = 0x11;
pub const NLA_F_NESTED: u16 = 0x8000;
pub const NFPROTO_IPV4: u8 = 2;
pub const NFNL_SUBSYS_NFTABLES: u8 = 10;

fn align4(n: usize) -> usize {
    (n + 3) & !3
}

/// Builder for a netlink attribute payload (possibly nested).
#[derive(Default, Clone)]
pub struct Attrs(pub Vec<u8>);

impl Attrs {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn bytes(mut self, ty: u16, data: &[u8]) -> Self {
        let len = 4 + data.len();
        self.0.extend_from_slice(&(len as u16).to_ne_bytes());
        self.0.extend_from_slice(&ty.to_ne_bytes());
        self.0.extend_from_slice(data);
        self.0.resize(align4(self.0.len()), 0);
        self
    }
    pub fn str(self, ty: u16, s: &str) -> Self {
        let mut v = s.as_bytes().to_vec();
        v.push(0);
        self.bytes(ty, &v)
    }
    pub fn be16(self, ty: u16, v: u16) -> Self {
        self.bytes(ty, &v.to_be_bytes())
    }
    pub fn be32(self, ty: u16, v: u32) -> Self {
        self.bytes(ty, &v.to_be_bytes())
    }
    pub fn be64(self, ty: u16, v: u64) -> Self {
        self.bytes(ty, &v.to_be_bytes())
    }
    pub fn nest(self, ty: u16, inner: Attrs) -> Self {
        self.bytes(ty | NLA_F_NESTED, &inner.0)
    }
    /// Concatenate already-encoded attributes.
    pub fn append(mut self, other: Attrs) -> Self {
        self.0.extend_from_slice(&other.0);
        self
    }
}

/// Parsed attribute view: (type without flags, payload).
pub fn parse_attrs(mut buf: &[u8]) -> Vec<(u16, &[u8])> {
    let mut out = Vec::new();
    while buf.len() >= 4 {
        let len = u16::from_ne_bytes([buf[0], buf[1]]) as usize;
        let ty = u16::from_ne_bytes([buf[2], buf[3]]) & 0x3fff;
        if len < 4 || len > buf.len() {
            break;
        }
        out.push((ty, &buf[4..len]));
        buf = &buf[align4(len).min(buf.len())..];
    }
    out
}

pub fn attr<'a>(attrs: &[(u16, &'a [u8])], ty: u16) -> Option<&'a [u8]> {
    attrs.iter().find(|(t, _)| *t == ty).map(|(_, d)| *d)
}

pub fn attr_str(attrs: &[(u16, &[u8])], ty: u16) -> Option<String> {
    attr(attrs, ty)
        .map(|d| String::from_utf8_lossy(d.split(|b| *b == 0).next().unwrap_or(d)).into_owned())
}

pub fn attr_be64(attrs: &[(u16, &[u8])], ty: u16) -> Option<u64> {
    attr(attrs, ty)
        .and_then(|d| d.try_into().ok())
        .map(u64::from_be_bytes)
}

pub fn attr_be32(attrs: &[(u16, &[u8])], ty: u16) -> Option<u32> {
    attr(attrs, ty)
        .and_then(|d| d.try_into().ok())
        .map(u32::from_be_bytes)
}

/// One message inside a batch: type, extra flags, family, attributes, label for errors.
pub struct Msg {
    pub ty: u16,
    pub flags: u16,
    pub family: u8,
    pub attrs: Attrs,
    pub what: String,
}

// nf_tables message types (enum nf_tables_msg_types). On the wire the
// type is (NFNL_SUBSYS_NFTABLES << 8) | NFT_MSG_*.
pub const NFT_MSG_NEWTABLE: u16 = 0;
pub const NFT_MSG_DELTABLE: u16 = 2;
pub const NFT_MSG_NEWCHAIN: u16 = 3;
pub const NFT_MSG_DELCHAIN: u16 = 5;
pub const NFT_MSG_NEWRULE: u16 = 6;
pub const NFT_MSG_NEWSET: u16 = 9;
pub const NFT_MSG_GETSET: u16 = 10;
pub const NFT_MSG_NEWSETELEM: u16 = 12;
pub const NFT_MSG_GETSETELEM: u16 = 13;
pub const NFT_MSG_DELSETELEM: u16 = 14;

// enum nft_table_attributes
pub const NFTA_TABLE_NAME: u16 = 1;

// enum nft_chain_attributes
pub const NFTA_CHAIN_TABLE: u16 = 1;
pub const NFTA_CHAIN_NAME: u16 = 3;
pub const NFTA_CHAIN_HOOK: u16 = 4;
pub const NFTA_CHAIN_POLICY: u16 = 5;
pub const NFTA_CHAIN_TYPE: u16 = 7;

// enum nft_hook_attributes
pub const NFTA_HOOK_HOOKNUM: u16 = 1;
pub const NFTA_HOOK_PRIORITY: u16 = 2;

// enum nf_inet_hooks
pub const NF_INET_PRE_ROUTING: u32 = 0;
pub const NF_INET_LOCAL_IN: u32 = 1;

// enum nft_rule_attributes
pub const NFTA_RULE_TABLE: u16 = 1;
pub const NFTA_RULE_CHAIN: u16 = 2;
pub const NFTA_RULE_EXPRESSIONS: u16 = 4;

// enum nft_set_attributes
pub const NFTA_SET_TABLE: u16 = 1;
pub const NFTA_SET_NAME: u16 = 2;
pub const NFTA_SET_FLAGS: u16 = 3;
pub const NFTA_SET_KEY_TYPE: u16 = 4;
pub const NFTA_SET_KEY_LEN: u16 = 5;
pub const NFTA_SET_DATA_TYPE: u16 = 6;
pub const NFTA_SET_DATA_LEN: u16 = 7;
pub const NFTA_SET_ID: u16 = 10;

// enum nft_set_flags
pub const NFT_SET_INTERVAL: u32 = 1 << 2;
pub const NFT_SET_TIMEOUT: u32 = 1 << 4;

// nft userspace datatype ids, stored in NFTA_SET_KEY_TYPE
pub const NFT_TYPE_IPV4_ADDR: u32 = 7;
pub const NFT_TYPE_ETHER_ADDR: u32 = 9;

// enum nft_set_elem_list_attributes
pub const NFTA_SET_ELEM_LIST_TABLE: u16 = 1;
pub const NFTA_SET_ELEM_LIST_SET: u16 = 2;
pub const NFTA_SET_ELEM_LIST_ELEMENTS: u16 = 3;

// enum nft_set_elem_attributes
pub const NFTA_SET_ELEM_KEY: u16 = 1;
pub const NFTA_SET_ELEM_FLAGS: u16 = 3;
pub const NFTA_SET_ELEM_TIMEOUT: u16 = 4;
pub const NFTA_SET_ELEM_EXPIRATION: u16 = 5;
pub const NFTA_SET_ELEM_USERDATA: u16 = 6;
pub const NFT_SET_ELEM_INTERVAL_END: u32 = 1;

// enum nft_list_attributes / nft_expr_attributes
pub const NFTA_LIST_ELEM: u16 = 1;
pub const NFTA_EXPR_NAME: u16 = 1;
pub const NFTA_EXPR_DATA: u16 = 2;

// enum nft_data_attributes / nft_verdict_attributes
pub const NFTA_DATA_VALUE: u16 = 1;
pub const NFTA_DATA_VERDICT: u16 = 2;
pub const NFTA_VERDICT_CODE: u16 = 1;

// Expression attributes: cmp, immediate, payload, meta, counter
pub const NFTA_CMP_SREG: u16 = 1;
pub const NFTA_CMP_OP: u16 = 2;
pub const NFTA_CMP_DATA: u16 = 3;
pub const NFT_CMP_EQ: u32 = 0;
pub const NFTA_IMMEDIATE_DREG: u16 = 1;
pub const NFTA_IMMEDIATE_DATA: u16 = 2;
pub const NFTA_PAYLOAD_DREG: u16 = 1;
pub const NFTA_PAYLOAD_BASE: u16 = 2;
pub const NFTA_PAYLOAD_OFFSET: u16 = 3;
pub const NFTA_PAYLOAD_LEN: u16 = 4;
pub const NFT_PAYLOAD_TRANSPORT_HEADER: u32 = 2;
pub const NFTA_META_DREG: u16 = 1;
pub const NFTA_META_KEY: u16 = 2;
pub const NFT_META_L4PROTO: u32 = 16;
pub const NFTA_COUNTER_BYTES: u16 = 1;
pub const NFTA_COUNTER_PACKETS: u16 = 2;

// Registers and verdicts
pub const NFT_REG_VERDICT: u32 = 0;
pub const NFT_REG_1: u32 = 1;
pub const NF_DROP: u32 = 0;
pub const NF_ACCEPT: u32 = 1;

/// NFT message builder helpers.
impl Msg {
    /// Create a table.
    pub fn new_table(name: &str) -> Self {
        Self {
            ty: NFT_MSG_NEWTABLE,
            flags: NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE,
            family: NFPROTO_IPV4,
            attrs: Attrs::new().str(NFTA_TABLE_NAME, name),
            what: format!("table {}", name),
        }
    }
    /// Delete a table.
    pub fn del_table(name: &str) -> Self {
        Self {
            ty: NFT_MSG_DELTABLE,
            flags: NLM_F_REQUEST | NLM_F_ACK,
            family: NFPROTO_IPV4,
            attrs: Attrs::new().str(NFTA_TABLE_NAME, name),
            what: format!("del table {}", name),
        }
    }
    /// Create a base chain of type `filter` on `hook` (e.g. NF_INET_LOCAL_IN).
    pub fn new_chain(table: &str, chain: &str, hook: u32, priority: i32, policy: u32) -> Self {
        let attrs = Attrs::new()
            .str(NFTA_CHAIN_TABLE, table)
            .str(NFTA_CHAIN_NAME, chain)
            .nest(
                NFTA_CHAIN_HOOK,
                Attrs::new()
                    .be32(NFTA_HOOK_HOOKNUM, hook)
                    .be32(NFTA_HOOK_PRIORITY, priority as u32),
            )
            .be32(NFTA_CHAIN_POLICY, policy)
            .str(NFTA_CHAIN_TYPE, "filter");
        Self {
            ty: NFT_MSG_NEWCHAIN,
            flags: NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE,
            family: NFPROTO_IPV4,
            attrs,
            what: format!("chain {}/{}", table, chain),
        }
    }
    /// Delete a chain.
    pub fn del_chain(table: &str, chain: &str) -> Self {
        Self {
            ty: NFT_MSG_DELCHAIN,
            flags: NLM_F_REQUEST | NLM_F_ACK,
            family: NFPROTO_IPV4,
            attrs: Attrs::new()
                .str(NFTA_CHAIN_TABLE, table)
                .str(NFTA_CHAIN_NAME, chain),
            what: format!("del chain {}/{}", table, chain),
        }
    }
}

/// Batch-local set id. The kernel requires NFTA_SET_ID on NEWSET so later
/// messages in the same batch can refer to a set not yet committed.
fn next_set_id() -> u32 {
    use std::sync::atomic::{AtomicU32, Ordering};
    static ID: AtomicU32 = AtomicU32::new(1);
    ID.fetch_add(1, Ordering::Relaxed)
}

/// Create a set. `key_type` is an nft datatype id (NFT_TYPE_IPV4_ADDR,
/// NFT_TYPE_ETHER_ADDR), `key_len` the key size in bytes.
pub fn new_set(table: &str, name: &str, key_type: u32, key_len: u32, flags: u32) -> Msg {
    new_set_with_id(table, name, key_type, key_len, flags, next_set_id())
}

/// Like `new_set`, with a caller-chosen batch id so `ex::lookup` in the
/// same batch can reference the set.
pub fn new_set_with_id(
    table: &str,
    name: &str,
    key_type: u32,
    key_len: u32,
    flags: u32,
    id: u32,
) -> Msg {
    let attrs = Attrs::new()
        .str(NFTA_SET_TABLE, table)
        .str(NFTA_SET_NAME, name)
        .be32(NFTA_SET_FLAGS, flags)
        .be32(NFTA_SET_KEY_TYPE, key_type)
        .be32(NFTA_SET_KEY_LEN, key_len)
        .be32(NFTA_SET_ID, id);
    Msg {
        ty: NFT_MSG_NEWSET,
        flags: NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE,
        family: NFPROTO_IPV4,
        attrs,
        what: format!("set {}/{}", table, name),
    }
}

fn set_elems_msg(
    ty: u16,
    flags: u16,
    table: &str,
    set: &str,
    elements: Vec<Attrs>,
    what: String,
) -> Msg {
    let list = elements
        .into_iter()
        .fold(Attrs::new(), |a, e| a.nest(NFTA_LIST_ELEM, e));
    let attrs = Attrs::new()
        .str(NFTA_SET_ELEM_LIST_TABLE, table)
        .str(NFTA_SET_ELEM_LIST_SET, set)
        .nest(NFTA_SET_ELEM_LIST_ELEMENTS, list);
    Msg {
        ty,
        flags,
        family: NFPROTO_IPV4,
        attrs,
        what,
    }
}

/// Add elements to a set. Each element is built from the `elem_*` helpers.
pub fn add_set_elems(table: &str, set: &str, elements: Vec<Attrs>) -> Msg {
    let flags = NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE;
    set_elems_msg(
        NFT_MSG_NEWSETELEM,
        flags,
        table,
        set,
        elements,
        format!("set {}/{} add", table, set),
    )
}

/// Delete elements from a set.
pub fn del_set_elems(table: &str, set: &str, elements: Vec<Attrs>) -> Msg {
    let flags = NLM_F_REQUEST | NLM_F_ACK;
    set_elems_msg(
        NFT_MSG_DELSETELEM,
        flags,
        table,
        set,
        elements,
        format!("set {}/{} del", table, set),
    )
}

/// Dump request for all elements of a set. Send it with `dump`, not `send`:
/// the kernel rejects GET messages inside a batch.
pub fn get_set_elems(table: &str, set: &str) -> Msg {
    set_elems_msg(
        NFT_MSG_GETSETELEM,
        NLM_F_REQUEST | NLM_F_DUMP,
        table,
        set,
        Vec::new(),
        format!("get set {}/{}", table, set),
    )
}

/// One expression wrapped as a list element of NFTA_RULE_EXPRESSIONS.
fn expr(name: &str, data: Option<Attrs>) -> Attrs {
    let mut e = Attrs::new().str(NFTA_EXPR_NAME, name);
    if let Some(d) = data {
        e = e.nest(NFTA_EXPR_DATA, d);
    }
    Attrs::new().nest(NFTA_LIST_ELEM, e)
}

fn expr_cmp_eq(value: &[u8]) -> Attrs {
    expr(
        "cmp",
        Some(
            Attrs::new()
                .be32(NFTA_CMP_SREG, NFT_REG_1)
                .be32(NFTA_CMP_OP, NFT_CMP_EQ)
                .nest(NFTA_CMP_DATA, Attrs::new().bytes(NFTA_DATA_VALUE, value)),
        ),
    )
}

fn expr_verdict(verdict: u32) -> Attrs {
    expr(
        "immediate",
        Some(
            Attrs::new()
                .be32(NFTA_IMMEDIATE_DREG, NFT_REG_VERDICT)
                .nest(
                    NFTA_IMMEDIATE_DATA,
                    Attrs::new().nest(
                        NFTA_DATA_VERDICT,
                        Attrs::new().be32(NFTA_VERDICT_CODE, verdict),
                    ),
                ),
        ),
    )
}

fn expr_counter() -> Attrs {
    expr("counter", None)
}

fn rule_msg(table: &str, chain: &str, exprs: Attrs, what: String) -> Msg {
    let attrs = Attrs::new()
        .str(NFTA_RULE_TABLE, table)
        .str(NFTA_RULE_CHAIN, chain)
        .nest(NFTA_RULE_EXPRESSIONS, exprs);
    Msg {
        ty: NFT_MSG_NEWRULE,
        flags: NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_APPEND,
        family: NFPROTO_IPV4,
        attrs,
        what,
    }
}

/// `meta l4proto <proto> <proto> dport <port> accept`.
pub fn new_rule_port_accept(table: &str, chain: &str, proto: &str, port: u16) -> Result<Msg> {
    let proto_num: u8 = match proto {
        "tcp" => 6,
        "udp" => 17,
        _ => bail!("unsupported proto {}", proto),
    };
    let exprs = Attrs::new()
        .append(expr(
            "meta",
            Some(
                Attrs::new()
                    .be32(NFTA_META_KEY, NFT_META_L4PROTO)
                    .be32(NFTA_META_DREG, NFT_REG_1),
            ),
        ))
        .append(expr_cmp_eq(&[proto_num]))
        .append(expr(
            "payload",
            Some(
                Attrs::new()
                    .be32(NFTA_PAYLOAD_DREG, NFT_REG_1)
                    .be32(NFTA_PAYLOAD_BASE, NFT_PAYLOAD_TRANSPORT_HEADER)
                    .be32(NFTA_PAYLOAD_OFFSET, 2)
                    .be32(NFTA_PAYLOAD_LEN, 2),
            ),
        ))
        .append(expr_cmp_eq(&port.to_be_bytes()))
        .append(expr_verdict(NF_ACCEPT));
    let what = format!("rule {}/{} accept {} dport {}", table, chain, proto, port);
    Ok(rule_msg(table, chain, exprs, what))
}

/// A rule with only a counter.
pub fn new_rule_counter(table: &str, chain: &str) -> Msg {
    rule_msg(
        table,
        chain,
        expr_counter(),
        format!("rule {}/{} counter", table, chain),
    )
}

/// `counter drop`.
pub fn new_rule_drop(table: &str, chain: &str) -> Msg {
    new_rule_verdict(table, chain, NF_DROP)
}

/// `counter accept`.
pub fn new_rule_accept(table: &str, chain: &str) -> Msg {
    new_rule_verdict(table, chain, NF_ACCEPT)
}

fn new_rule_verdict(table: &str, chain: &str, verdict: u32) -> Msg {
    let exprs = expr_counter().append(expr_verdict(verdict));
    rule_msg(
        table,
        chain,
        exprs,
        format!("rule {}/{} verdict {}", table, chain, verdict),
    )
}

// Constants for the generic expression builders below.
pub const NFT_PAYLOAD_LL_HEADER: u32 = 0;
pub const NFT_PAYLOAD_NETWORK_HEADER: u32 = 1;
pub const NFT_CMP_NEQ: u32 = 1;
pub const NFTA_CT_DREG: u16 = 1;
pub const NFTA_CT_KEY: u16 = 2;
pub const NFT_CT_STATE: u32 = 0;
pub const NFTA_BITWISE_SREG: u16 = 1;
pub const NFTA_BITWISE_DREG: u16 = 2;
pub const NFTA_BITWISE_LEN: u16 = 3;
pub const NFTA_BITWISE_MASK: u16 = 4;
pub const NFTA_BITWISE_XOR: u16 = 5;
pub const NFTA_LOOKUP_SET: u16 = 1;
pub const NFTA_LOOKUP_SREG: u16 = 2;
pub const NFTA_LOOKUP_SET_ID: u16 = 4;
pub const NFT_META_IIF: u32 = 4;
pub const NFTA_VERDICT_CHAIN: u16 = 2;
pub const NFT_JUMP: u32 = -3i32 as u32;
// ct state bits: NF_CT_STATE_BIT(ctinfo) = 1 << (ctinfo + 1)
pub const CT_STATE_ESTABLISHED: u32 = 1 << 1;
pub const CT_STATE_RELATED: u32 = 1 << 2;
pub const CT_STATE_NEW: u32 = 1 << 3;

/// Generic expression builders. Each returns one NFTA_LIST_ELEM, so a rule
/// body is built by `append`-ing them in order.
pub const NFT_MSG_GETRULE: u16 = 7;
pub const NFTA_LOG_GROUP: u16 = 1;
pub const NFTA_LOG_PREFIX: u16 = 2;
pub const NFTA_LOG_SNAPLEN: u16 = 3;
pub const NFTA_LIMIT_RATE: u16 = 1;
pub const NFTA_LIMIT_UNIT: u16 = 2;
pub const NFTA_LIMIT_BURST: u16 = 3;
pub const NFTA_LIMIT_TYPE: u16 = 4;
pub const NFTA_FIB_DREG: u16 = 1;
pub const NFTA_FIB_RESULT: u16 = 2;
pub const NFTA_FIB_FLAGS: u16 = 3;
pub const NFT_FIB_RESULT_ADDRTYPE: u32 = 3;
pub const NFTA_FIB_F_DADDR: u32 = 1 << 1;
// Route types (rtnetlink RTN_*), the value `fib ... type` loads.
pub const RTN_UNICAST: u32 = 1;

pub mod ex {
    use super::*;

    pub fn meta(key: u32) -> Attrs {
        expr(
            "meta",
            Some(
                Attrs::new()
                    .be32(NFTA_META_KEY, key)
                    .be32(NFTA_META_DREG, NFT_REG_1),
            ),
        )
    }
    /// reg1 = route type of the destination address (`fib daddr type`).
    pub fn fib_daddr_type() -> Attrs {
        expr(
            "fib",
            Some(
                Attrs::new()
                    .be32(NFTA_FIB_DREG, NFT_REG_1)
                    .be32(NFTA_FIB_RESULT, NFT_FIB_RESULT_ADDRTYPE)
                    .be32(NFTA_FIB_FLAGS, NFTA_FIB_F_DADDR),
            ),
        )
    }
    pub fn payload(base: u32, offset: u32, len: u32) -> Attrs {
        let d = Attrs::new()
            .be32(NFTA_PAYLOAD_DREG, NFT_REG_1)
            .be32(NFTA_PAYLOAD_BASE, base)
            .be32(NFTA_PAYLOAD_OFFSET, offset)
            .be32(NFTA_PAYLOAD_LEN, len);
        expr("payload", Some(d))
    }
    pub fn cmp(op: u32, value: &[u8]) -> Attrs {
        let d = Attrs::new()
            .be32(NFTA_CMP_SREG, NFT_REG_1)
            .be32(NFTA_CMP_OP, op)
            .nest(NFTA_CMP_DATA, Attrs::new().bytes(NFTA_DATA_VALUE, value));
        expr("cmp", Some(d))
    }
    pub fn ct_state() -> Attrs {
        expr(
            "ct",
            Some(
                Attrs::new()
                    .be32(NFTA_CT_KEY, NFT_CT_STATE)
                    .be32(NFTA_CT_DREG, NFT_REG_1),
            ),
        )
    }
    /// reg1 = (reg1 & mask) ^ 0 on a 4-byte value (`ct state` bit tests).
    pub fn bitwise_mask32(mask: u32) -> Attrs {
        let d = Attrs::new()
            .be32(NFTA_BITWISE_SREG, NFT_REG_1)
            .be32(NFTA_BITWISE_DREG, NFT_REG_1)
            .be32(NFTA_BITWISE_LEN, 4)
            .nest(
                NFTA_BITWISE_MASK,
                Attrs::new().bytes(NFTA_DATA_VALUE, &mask.to_ne_bytes()),
            )
            .nest(
                NFTA_BITWISE_XOR,
                Attrs::new().bytes(NFTA_DATA_VALUE, &0u32.to_ne_bytes()),
            );
        expr("bitwise", Some(d))
    }
    /// `ct state & bits != 0`.
    pub fn ct_state_any(bits: u32) -> Attrs {
        ct_state()
            .append(bitwise_mask32(bits))
            .append(cmp(NFT_CMP_NEQ, &0u32.to_ne_bytes()))
    }
    /// Match reg1 against a set created in the same batch (name + batch id).
    pub fn lookup(set: &str, set_id: u32) -> Attrs {
        let d = Attrs::new()
            .str(NFTA_LOOKUP_SET, set)
            .be32(NFTA_LOOKUP_SREG, NFT_REG_1)
            .be32(NFTA_LOOKUP_SET_ID, set_id);
        expr("lookup", Some(d))
    }
    pub fn counter() -> Attrs {
        expr_counter()
    }
    pub fn verdict(code: u32) -> Attrs {
        expr_verdict(code)
    }
    /// `log group G prefix P` (NFLOG to userspace).
    pub fn log(group: u16, prefix: &str) -> Attrs {
        let d = Attrs::new()
            .be16(NFTA_LOG_GROUP, group)
            .str(NFTA_LOG_PREFIX, prefix)
            .be32(NFTA_LOG_SNAPLEN, 64);
        expr("log", Some(d))
    }
    /// `limit rate N/second burst 5 packets`.
    pub fn limit(per_sec: u32) -> Attrs {
        let d = Attrs::new()
            .be64(NFTA_LIMIT_RATE, per_sec as u64)
            .be64(NFTA_LIMIT_UNIT, 1)
            .be32(NFTA_LIMIT_BURST, 5)
            .be32(NFTA_LIMIT_TYPE, 0);
        expr("limit", Some(d))
    }
    pub fn jump(chain: &str) -> Attrs {
        let v = Attrs::new()
            .be32(NFTA_VERDICT_CODE, NFT_JUMP)
            .str(NFTA_VERDICT_CHAIN, chain);
        let d = Attrs::new()
            .be32(NFTA_IMMEDIATE_DREG, NFT_REG_VERDICT)
            .nest(NFTA_IMMEDIATE_DATA, Attrs::new().nest(NFTA_DATA_VERDICT, v));
        expr("immediate", Some(d))
    }
}

/// Append a rule built from `ex::*` expressions.
pub fn new_rule(table: &str, chain: &str, exprs: Attrs, what: String) -> Msg {
    rule_msg(table, chain, exprs, what)
}

/// Parse verdict from expression data.
pub fn parse_verdict(data: &[u8]) -> Option<u32> {
    let attrs = parse_attrs(data);
    attr_be32(&attrs, NFTA_VERDICT_CODE)
}

/// Build element key attributes for IP.
pub fn elem_key_ip(ip: u32) -> Attrs {
    Attrs::new().nest(NFTA_SET_ELEM_KEY, Attrs::new().be32(NFTA_DATA_VALUE, ip))
}

/// Build element key attributes for MAC.
pub fn elem_key_mac(mac: &[u8; 6]) -> Attrs {
    Attrs::new().nest(NFTA_SET_ELEM_KEY, Attrs::new().bytes(NFTA_DATA_VALUE, mac))
}

/// Element flags (e.g. NFT_SET_ELEM_INTERVAL_END).
pub fn elem_flags(flags: u32) -> Attrs {
    Attrs::new().be32(NFTA_SET_ELEM_FLAGS, flags)
}

/// Element timeout in milliseconds (set needs NFT_SET_TIMEOUT).
pub fn elem_timeout_ms(ms: u64) -> Attrs {
    Attrs::new().be64(NFTA_SET_ELEM_TIMEOUT, ms)
}

/// Open a NETLINK_NETFILTER socket.
pub fn open() -> Result<OwnedFd> {
    use std::os::fd::FromRawFd;
    let fd = unsafe {
        libc::socket(
            libc::AF_NETLINK,
            libc::SOCK_RAW | libc::SOCK_CLOEXEC,
            libc::NETLINK_NETFILTER,
        )
    };
    if fd < 0 {
        return Err(anyhow::Error::from(io::Error::last_os_error()).context("open netlink socket"));
    }
    let fd = unsafe { OwnedFd::from_raw_fd(fd) };

    // Request that error replies do not echo the original request payload.
    // This prevents ENOBUFS from hiding the real error label when a large
    // batch fails.
    let cap_ack: libc::c_int = 1;
    let rc = unsafe {
        libc::setsockopt(
            fd.as_raw_fd(),
            libc::SOL_NETLINK,
            libc::NETLINK_CAP_ACK,
            &cap_ack as *const _ as *const libc::c_void,
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if rc < 0 {
        return Err(
            anyhow::Error::from(io::Error::last_os_error()).context("setsockopt NETLINK_CAP_ACK")
        );
    }

    Ok(fd)
}

/// Join a netlink multicast group.
pub fn add_membership(fd: &OwnedFd, group: u32) -> Result<()> {
    let val = group as i32;
    let rc = unsafe {
        libc::setsockopt(
            fd.as_raw_fd(),
            libc::SOL_NETLINK,
            libc::NETLINK_ADD_MEMBERSHIP,
            &val as *const _ as *const libc::c_void,
            std::mem::size_of::<libc::c_int>() as u32,
        )
    };
    if rc < 0 {
        return Err(anyhow::Error::from(io::Error::last_os_error())
            .context("setsockopt NETLINK_ADD_MEMBERSHIP"));
    }
    Ok(())
}

/// Build element expiration (in seconds from now).
pub fn elem_expiration(secs: u64) -> Attrs {
    Attrs::new().be64(NFTA_SET_ELEM_EXPIRATION, secs)
}

/// Build element userdata (comment).
pub fn elem_userdata(comment: &str) -> Attrs {
    let mut v = comment.as_bytes().to_vec();
    v.push(0);
    Attrs::new().bytes(NFTA_SET_ELEM_USERDATA, &v)
}

/// Parse IP from element key.
pub fn parse_elem_ip(data: &[u8]) -> Option<u32> {
    let attrs = parse_attrs(data);
    attr(&attrs, NFTA_DATA_VALUE)
        .and_then(|d| d.try_into().ok())
        .map(u32::from_be_bytes)
}

/// Parse MAC from element key.
pub fn parse_elem_mac(data: &[u8]) -> Option<[u8; 6]> {
    let attrs = parse_attrs(data);
    attr(&attrs, NFTA_DATA_VALUE)
        .and_then(|d| d.try_into().ok())
        .map(|arr: [u8; 6]| arr)
}

/// Parse comment from element userdata.
pub fn parse_elem_comment(data: &[u8]) -> Option<String> {
    attr_str(&parse_attrs(data), NFTA_SET_ELEM_USERDATA)
}

/// Counters from element.
pub fn parse_elem_counters(data: &[u8]) -> Option<(u64, u64)> {
    let attrs = parse_attrs(data);
    let bytes = attr_be64(&attrs, NFTA_COUNTER_BYTES)?;
    let pkts = attr_be64(&attrs, NFTA_COUNTER_PACKETS)?;
    Some((bytes, pkts))
}

/// Get set elements from kernel.
pub fn get_set(table: &str, name: &str) -> Msg {
    let attrs = Attrs::new()
        .str(NFTA_TABLE_NAME, table)
        .str(NFTA_SET_NAME, name);
    Msg {
        ty: NFT_MSG_GETSET,
        flags: NLM_F_REQUEST | NLM_F_ACK | NLM_F_DUMP,
        family: NFPROTO_IPV4,
        attrs,
        what: format!("get set {}/{}", table, name),
    }
}

/// A parsed netlink response message. `data` is the payload after the
/// nlmsghdr and, for nf_tables messages, after the nfgenmsg header.
#[derive(Debug)]
pub struct Resp {
    pub ty: u16,
    pub flags: u16,
    pub seq: u32,
    pub data: Vec<u8>,
}

const NLMSG_HDRLEN: usize = 16;
const NFGENMSG_LEN: usize = 4;

/// Append nlmsghdr + nfgenmsg + attributes (20-byte header).
fn push_msg(
    buf: &mut Vec<u8>,
    ty: u16,
    flags: u16,
    seq: u32,
    family: u8,
    res_id: u16,
    attrs: &[u8],
) {
    let len = NLMSG_HDRLEN + NFGENMSG_LEN + attrs.len();
    buf.extend_from_slice(&(len as u32).to_ne_bytes());
    buf.extend_from_slice(&ty.to_ne_bytes());
    buf.extend_from_slice(&flags.to_ne_bytes());
    buf.extend_from_slice(&seq.to_ne_bytes());
    buf.extend_from_slice(&0u32.to_ne_bytes()); // nlmsg_pid
    buf.push(family); // nfgen_family
    buf.push(0); // version = NFNETLINK_V0
    buf.extend_from_slice(&res_id.to_be_bytes());
    buf.extend_from_slice(attrs);
    buf.resize(align4(buf.len()), 0);
}

/// Encode `msgs` as one nfnetlink batch. Message i gets seq i + 1.
pub fn encode_batch(msgs: &[Msg]) -> Vec<u8> {
    let mut batch = Vec::with_capacity(4096);
    let subsys = NFNL_SUBSYS_NFTABLES as u16;
    push_msg(
        &mut batch,
        NFNL_MSG_BATCH_BEGIN,
        NLM_F_REQUEST,
        0,
        0,
        subsys,
        &[],
    );
    for (i, m) in msgs.iter().enumerate() {
        let ty = (subsys << 8) | m.ty;
        push_msg(
            &mut batch,
            ty,
            m.flags,
            i as u32 + 1,
            m.family,
            0,
            &m.attrs.0,
        );
    }
    let end_seq = msgs.len() as u32 + 1;
    push_msg(
        &mut batch,
        NFNL_MSG_BATCH_END,
        NLM_F_REQUEST,
        end_seq,
        0,
        subsys,
        &[],
    );
    batch
}

/// Split a received buffer into messages.
pub fn decode_msgs(buf: &[u8]) -> Vec<Resp> {
    let mut out = Vec::new();
    let mut off = 0;
    while off + NLMSG_HDRLEN <= buf.len() {
        let h = &buf[off..];
        let len = u32::from_ne_bytes([h[0], h[1], h[2], h[3]]) as usize;
        if len < NLMSG_HDRLEN || off + len > buf.len() {
            break;
        }
        let ty = u16::from_ne_bytes([h[4], h[5]]);
        let flags = u16::from_ne_bytes([h[6], h[7]]);
        let seq = u32::from_ne_bytes([h[8], h[9], h[10], h[11]]);
        let skip = if ty == NLMSG_ERROR || ty == NLMSG_DONE {
            NLMSG_HDRLEN
        } else {
            NLMSG_HDRLEN + NFGENMSG_LEN
        };
        let data = h[skip.min(len)..len].to_vec();
        out.push(Resp {
            ty,
            flags,
            seq,
            data,
        });
        off += align4(len);
    }
    out
}

/// Receive-buffer budget per batch message. Every message carries NLM_F_ACK
/// and each ACK is its own skb, charged by truesize (well under 1 KiB for a
/// plain ACK). With NETLINK_CAP_ACK, error replies are small and do not echo
/// the original request, so 2 KiB per message is ample.
const RCVBUF_PER_MSG: usize = 2048;
/// Headroom for the batch begin/end messages and skb overhead.
const BUF_BASE: usize = 64 * 1024;

/// Current socket buffer size (`SO_RCVBUF` / `SO_SNDBUF`) as reported by
/// the kernel, which doubles the requested value for bookkeeping overhead.
fn sockbuf(fd: &OwnedFd, opt: libc::c_int) -> Option<usize> {
    let mut val: libc::c_int = 0;
    let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            opt,
            &mut val as *mut _ as *mut libc::c_void,
            &mut len,
        )
    };
    (rc == 0).then_some(val.max(0) as usize)
}

/// Grow a socket buffer to at least `want` bytes; never shrinks it.
/// `force` (SO_*BUFFORCE) bypasses net.core.[rw]mem_max but needs
/// CAP_NET_ADMIN; on failure fall back to `opt`, which the kernel caps.
fn grow_sockbuf(fd: &OwnedFd, opt: libc::c_int, force: libc::c_int, want: usize) -> Result<()> {
    if sockbuf(fd, opt).is_some_and(|cur| cur >= want) {
        return Ok(());
    }
    let val = libc::c_int::try_from(want).unwrap_or(libc::c_int::MAX / 2);
    let set = |o: libc::c_int| unsafe {
        libc::setsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            o,
            &val as *const _ as *const libc::c_void,
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if set(force) == 0 || set(opt) == 0 {
        return Ok(());
    }
    Err(anyhow::Error::from(io::Error::last_os_error()).context("setsockopt socket buffer"))
}

/// Size the socket buffers for one batch of `msgs` messages, `bytes` long.
/// The kernel rejects a sendmsg larger than the send buffer with EMSGSIZE,
/// and drops ACKs that do not fit the receive buffer (recv then fails with
/// ENOBUFS). Both defaults (net.core.[rw]mem_default, ~208 KiB) are too
/// small for a full-table replace with a few hundred ports.
pub fn ensure_bufs(fd: &OwnedFd, msgs: usize, bytes: usize) -> Result<()> {
    grow_sockbuf(
        fd,
        libc::SO_SNDBUF,
        libc::SO_SNDBUFFORCE,
        BUF_BASE.saturating_add(bytes),
    )?;
    grow_sockbuf(
        fd,
        libc::SO_RCVBUF,
        libc::SO_RCVBUFFORCE,
        BUF_BASE.saturating_add(msgs.saturating_mul(RCVBUF_PER_MSG)),
    )
}

/// Send `msgs` as one batch and collect the replies. The kernel processes
/// a batch synchronously inside sendmsg, so every reply is queued when
/// `send` returns and a non-blocking drain picks them all up; the socket
/// buffers are sized up front so the batch fits and no reply is dropped.
/// Returns (non-ACK replies, first error labeled with the failing message).
pub fn send(fd: &OwnedFd, msgs: &[Msg]) -> Result<(Vec<Resp>, Option<String>)> {
    let batch = encode_batch(msgs);
    ensure_bufs(fd, msgs.len(), batch.len())?;
    let n = unsafe {
        libc::send(
            fd.as_raw_fd(),
            batch.as_ptr() as *const _,
            batch.len(),
            libc::MSG_NOSIGNAL,
        )
    };
    if n < 0 {
        return Err(anyhow::Error::from(io::Error::last_os_error()).context("send netlink"));
    }
    let mut responses = Vec::new();
    let mut error_msg: Option<String> = None;
    let mut buf = vec![0u8; 1 << 16];
    loop {
        let n = unsafe {
            libc::recv(
                fd.as_raw_fd(),
                buf.as_mut_ptr() as *mut _,
                buf.len(),
                libc::MSG_DONTWAIT,
            )
        };
        if n < 0 {
            let e = io::Error::last_os_error();
            if e.kind() == io::ErrorKind::WouldBlock {
                break;
            }
            return Err(anyhow::Error::from(e).context("recv netlink"));
        }
        if n == 0 {
            break;
        }
        for r in decode_msgs(&buf[..n as usize]) {
            match r.ty {
                NLMSG_ERROR if r.data.len() >= 4 => {
                    let err = i32::from_ne_bytes([r.data[0], r.data[1], r.data[2], r.data[3]]);
                    if err < 0 && error_msg.is_none() {
                        let what = (r.seq as usize)
                            .checked_sub(1)
                            .and_then(|i| msgs.get(i))
                            .map_or("batch", |m| m.what.as_str());
                        error_msg =
                            Some(format!("{}: {}", what, io::Error::from_raw_os_error(-err)));
                    }
                }
                NLMSG_ERROR | NLMSG_DONE => {}
                _ => responses.push(r),
            }
        }
    }
    Ok((responses, error_msg))
}

/// Send one non-batch message (e.g. a dump or a ctnetlink/NFLOG request)
/// and block until the kernel finishes: NLMSG_DONE for dumps, the ACK
/// otherwise. `ty` is the full message type `(subsys << 8) | msg`.
pub fn request(
    fd: &OwnedFd,
    ty: u16,
    flags: u16,
    family: u8,
    res_id: u16,
    attrs: &[u8],
) -> Result<Vec<Resp>> {
    let mut buf = Vec::new();
    push_msg(
        &mut buf,
        ty,
        flags | NLM_F_REQUEST | NLM_F_ACK,
        1,
        family,
        res_id,
        attrs,
    );
    let n = unsafe {
        libc::send(
            fd.as_raw_fd(),
            buf.as_ptr() as *const _,
            buf.len(),
            libc::MSG_NOSIGNAL,
        )
    };
    if n < 0 {
        return Err(anyhow::Error::from(io::Error::last_os_error()).context("send netlink"));
    }
    let dump = flags & NLM_F_DUMP == NLM_F_DUMP;
    let mut out = Vec::new();
    let mut rbuf = vec![0u8; 1 << 17];
    loop {
        let n = unsafe { libc::recv(fd.as_raw_fd(), rbuf.as_mut_ptr() as *mut _, rbuf.len(), 0) };
        if n < 0 {
            let e = io::Error::last_os_error();
            if e.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(anyhow::Error::from(e).context("recv netlink"));
        }
        for r in decode_msgs(&rbuf[..n as usize]) {
            match r.ty {
                NLMSG_DONE => return Ok(out),
                NLMSG_ERROR if r.data.len() >= 4 => {
                    let err = i32::from_ne_bytes([r.data[0], r.data[1], r.data[2], r.data[3]]);
                    if err < 0 {
                        return Err(io::Error::from_raw_os_error(-err).into());
                    }
                    if !dump {
                        return Ok(out);
                    }
                }
                _ => out.push(r),
            }
        }
    }
}

/// Raw netlink socket with a receive timeout so a lost reply cannot hang the caller.
pub fn open_with_timeout(secs: i64) -> Result<OwnedFd> {
    let fd = open()?;
    let tv = libc::timeval {
        tv_sec: secs,
        tv_usec: 0,
    };
    unsafe {
        libc::setsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_RCVTIMEO,
            &tv as *const _ as *const libc::c_void,
            std::mem::size_of::<libc::timeval>() as u32,
        );
    }
    Ok(fd)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn attrs_basic() {
        let a = Attrs::new().str(NFTA_TABLE_NAME, "test");
        // "test" + null = 5 bytes, header = 4 bytes, total = 9, align4 = 12
        assert_eq!(a.0.len(), 12);
        // nla_len excludes padding: 4 + 5 = 9 (native-endian)
        assert_eq!(u16::from_ne_bytes([a.0[0], a.0[1]]), 9);
        // Type is NFTA_TABLE_NAME (native-endian)
        assert_eq!(u16::from_ne_bytes([a.0[2], a.0[3]]), NFTA_TABLE_NAME);
        // Payload "test\0", then 3 bytes of padding up to 12
        assert_eq!(&a.0[4..9], b"test\0");
        assert_eq!(&a.0[9..12], &[0, 0, 0]);
    }

    #[test]
    fn attrs_be16() {
        let a = Attrs::new().be16(5, 80u16);
        let parsed = parse_attrs(&a.0);
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].0, 5);
        assert_eq!(parsed[0].1, &[0, 80]);
    }

    #[test]
    fn parse_response_attrs() {
        let a = Attrs::new()
            .str(1, "table")
            .str(2, "chain")
            .be64(3, 1234u64);
        let parsed = parse_attrs(&a.0);
        assert_eq!(parsed.len(), 3);
        assert_eq!(attr_str(&parsed, 1), Some("table".into()));
        assert_eq!(attr_str(&parsed, 2), Some("chain".into()));
        assert_eq!(attr_be64(&parsed, 3), Some(1234u64));
    }

    #[test]
    fn msg_new_table() {
        let m = Msg::new_table("portguard");
        assert_eq!(m.ty, NFT_MSG_NEWTABLE);
        assert_eq!(m.family, NFPROTO_IPV4);
        let parsed = parse_attrs(&m.attrs.0);
        assert_eq!(attr_str(&parsed, NFTA_TABLE_NAME), Some("portguard".into()));
    }

    #[test]
    fn msg_new_chain() {
        let m = Msg::new_chain("ip", "portguard", 0, -150, NF_ACCEPT);
        let parsed = parse_attrs(&m.attrs.0);
        assert_eq!(attr_str(&parsed, NFTA_TABLE_NAME), Some("ip".into()));
        assert_eq!(attr_str(&parsed, NFTA_CHAIN_NAME), Some("portguard".into()));
        assert_eq!(attr_be32(&parsed, NFTA_CHAIN_POLICY), Some(NF_ACCEPT));
        assert_eq!(attr_str(&parsed, NFTA_CHAIN_TYPE), Some("filter".into()));
        let hook = parse_attrs(attr(&parsed, NFTA_CHAIN_HOOK).unwrap());
        assert_eq!(attr_be32(&hook, NFTA_HOOK_HOOKNUM), Some(0));
        assert_eq!(attr_be32(&hook, NFTA_HOOK_PRIORITY), Some(-150i32 as u32));
    }

    #[test]
    fn rule_port_accept_tcp_80() {
        let m = new_rule_port_accept("ip", "input", "tcp", 80).unwrap();
        assert_eq!(m.ty, NFT_MSG_NEWRULE);
        let parsed = parse_attrs(&m.attrs.0);
        assert_eq!(attr_str(&parsed, NFTA_RULE_TABLE), Some("ip".into()));
        assert_eq!(attr_str(&parsed, NFTA_RULE_CHAIN), Some("input".into()));
        let list = parse_attrs(attr(&parsed, NFTA_RULE_EXPRESSIONS).unwrap());
        assert!(list.iter().all(|(t, _)| *t == NFTA_LIST_ELEM));
        let exprs: Vec<_> = list.iter().map(|(_, d)| parse_attrs(d)).collect();
        let names: Vec<_> = exprs
            .iter()
            .map(|e| attr_str(e, NFTA_EXPR_NAME).unwrap())
            .collect();
        assert_eq!(names, ["meta", "cmp", "payload", "cmp", "immediate"]);
        let data = |i: usize| parse_attrs(attr(&exprs[i], NFTA_EXPR_DATA).unwrap());
        assert_eq!(attr_be32(&data(0), NFTA_META_KEY), Some(NFT_META_L4PROTO));
        let cmp_val = |i: usize| {
            attr(
                &parse_attrs(attr(&data(i), NFTA_CMP_DATA).unwrap()),
                NFTA_DATA_VALUE,
            )
            .unwrap()
            .to_vec()
        };
        assert_eq!(cmp_val(1), vec![6u8]);
        assert_eq!(
            attr_be32(&data(2), NFTA_PAYLOAD_BASE),
            Some(NFT_PAYLOAD_TRANSPORT_HEADER)
        );
        assert_eq!(attr_be32(&data(2), NFTA_PAYLOAD_OFFSET), Some(2));
        assert_eq!(cmp_val(3), 80u16.to_be_bytes().to_vec());
        let imm = parse_attrs(attr(&data(4), NFTA_IMMEDIATE_DATA).unwrap());
        let verdict = parse_attrs(attr(&imm, NFTA_DATA_VERDICT).unwrap());
        assert_eq!(attr_be32(&verdict, NFTA_VERDICT_CODE), Some(NF_ACCEPT));
    }

    #[test]
    fn fib_daddr_type_expr() {
        let fib = ex::fib_daddr_type();
        let list = parse_attrs(&fib.0);
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].0, NFTA_LIST_ELEM);
        let e = parse_attrs(list[0].1);
        assert_eq!(attr_str(&e, NFTA_EXPR_NAME), Some("fib".into()));
        let d = parse_attrs(attr(&e, NFTA_EXPR_DATA).unwrap());
        assert_eq!(attr_be32(&d, NFTA_FIB_DREG), Some(NFT_REG_1));
        assert_eq!(
            attr_be32(&d, NFTA_FIB_RESULT),
            Some(NFT_FIB_RESULT_ADDRTYPE)
        );
        assert_eq!(attr_be32(&d, NFTA_FIB_FLAGS), Some(NFTA_FIB_F_DADDR));
    }

    #[test]
    fn batch_headers_are_20_bytes() {
        let b = encode_batch(&[Msg::new_table("t")]);
        // BATCH_BEGIN: 16 nlmsghdr + 4 nfgenmsg, res_id = subsys (big-endian)
        assert_eq!(u32::from_ne_bytes(b[0..4].try_into().unwrap()), 20);
        assert_eq!(u16::from_ne_bytes([b[4], b[5]]), NFNL_MSG_BATCH_BEGIN);
        assert_eq!(&b[18..20], &(NFNL_SUBSYS_NFTABLES as u16).to_be_bytes());
        let ty = u16::from_ne_bytes([b[24], b[25]]);
        assert_eq!(ty, ((NFNL_SUBSYS_NFTABLES as u16) << 8) | NFT_MSG_NEWTABLE);
        assert_eq!(b[36], NFPROTO_IPV4);
        let msgs = decode_msgs(&b);
        assert_eq!(msgs.len(), 3);
        assert_eq!(msgs[2].ty, NFNL_MSG_BATCH_END);
    }

    #[test]
    fn elem_key_building() {
        let ip = u32::from_be_bytes([192, 168, 1, 10]);
        let key = elem_key_ip(ip);
        let parsed = parse_attrs(&key.0);
        // The IP is nested under NFTA_SET_ELEM_KEY -> NFTA_DATA_VALUE
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].0, NFTA_SET_ELEM_KEY);
        // Parse the inner data to get the IP
        let inner_data = parsed[0].1;
        let inner_parsed = parse_attrs(inner_data);
        assert_eq!(attr_be32(&inner_parsed, NFTA_DATA_VALUE), Some(ip));
    }

    #[test]
    fn elem_userdata_comment() {
        let ud = elem_userdata("test comment");
        let parsed = parse_attrs(&ud.0);
        assert_eq!(
            attr_str(&parsed, NFTA_SET_ELEM_USERDATA),
            Some("test comment".into())
        );
    }
}
