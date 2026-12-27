#pragma once

#include "core/Error.hpp"
#include "kernel/UniqueFd.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <vector>

namespace stelleri::kernel {

/// FreeBSD netgraph(4) control-socket wrapper. This header knows the
/// kernel mechanism only -- nodes, hooks, NGM_* control messages and
/// the typed payloads of the common node types -- and nothing about
/// YANG; the plugin maps datastore data onto these calls. No ngctl,
/// no shell: every operation is a struct ng_mesg sent on a
/// PF_NETGRAPH/NG_CONTROL socket (netgraph/ng_message.h,
/// netgraph/ng_socket.h), with replies matched by token.

struct NetgraphNodeInfo {
    std::string name; // empty when unnamed
    std::string type;
    std::uint32_t id = 0;
    std::uint32_t hooks = 0;

    bool operator==(const NetgraphNodeInfo&) const = default;
};

struct NetgraphHookInfo {
    std::string hook;
    std::string peerHook;
    NetgraphNodeInfo peer;

    bool operator==(const NetgraphHookInfo&) const = default;
};

struct NetgraphTypeInfo {
    std::string name;
    std::uint32_t hooks = 0;

    bool operator==(const NetgraphTypeInfo&) const = default;
};

/// Name/hook/type validity per netgraph(4): 1..31 characters, no '.'
/// or ':' (path separators), no whitespace. A hook may contain '/'
/// (a ksocket hook is <family>/<type>/<proto>).
bool validNetgraphName(const std::string& name);
bool validNetgraphHook(const std::string& hook);
bool validNetgraphType(const std::string& type);

/// Control-message paths: "name:" for a named node, "[id]:" by ID,
/// ".:" for the control socket's own node.
std::string netgraphNodePath(const std::string& name);
std::string netgraphIdPath(std::uint32_t id);

/// A hook name the given type accepts for a freshly created node,
/// used as the peer hook of the creating NGM_MKPEER when the node
/// has no configured connection to create it through. Nullopt for
/// types that cannot be created on demand (ether, socket, atm) and for
/// unknown types, whose creation hook only the type itself knows.
std::optional<std::string> netgraphCreationHook(const std::string& type);
/// Whether the type can be created with NGM_MKPEER at all. Ether
/// nodes are created by the kernel per interface and socket nodes by
/// the process holding the socket; both must already exist.
bool netgraphCreatable(const std::string& type);

// Pure payload encoders/parsers (the binary struct layouts of
// ng_message.h and friends), separated from the socket so they can
// be unit tested without a kernel.
std::vector<std::uint8_t> encodeNetgraphMkpeer(const std::string& type,
    const std::string& ourHook, const std::string& peerHook);
std::vector<std::uint8_t> encodeNetgraphConnect(const std::string& peerPath,
    const std::string& ourHook, const std::string& peerHook);
std::vector<std::uint8_t> encodeNetgraphRmhook(const std::string& hook);
std::vector<std::uint8_t> encodeNetgraphName(const std::string& name);
/// struct namelist (NGM_LISTNAMES / NGM_LISTNODES reply payload).
Result<std::vector<NetgraphNodeInfo>> parseNetgraphNodeList(
    std::span<const std::uint8_t> payload);
/// struct hooklist (NGM_LISTHOOKS reply payload): the node itself
/// plus one entry per connected hook.
struct NetgraphHookList {
    NetgraphNodeInfo node;
    std::vector<NetgraphHookInfo> hooks;
};
Result<NetgraphHookList> parseNetgraphHookList(
    std::span<const std::uint8_t> payload);
/// struct typelist (NGM_LISTTYPES reply payload).
Result<std::vector<NetgraphTypeInfo>> parseNetgraphTypeList(
    std::span<const std::uint8_t> payload);

std::optional<std::array<std::uint8_t, 6>> parseMacAddress(const std::string& text);
std::string formatMacAddress(const std::array<std::uint8_t, 6>& address);

/// A socket address for ksocket bind/connect: numeric IP + port.
struct NetgraphSocketAddress {
    std::string address;
    std::uint16_t port = 0;

    bool operator==(const NetgraphSocketAddress&) const = default;
};
/// struct sockaddr_in / sockaddr_in6 bytes for the address.
Result<std::vector<std::uint8_t>> encodeNetgraphSockaddr(
    const NetgraphSocketAddress& address);
Result<NetgraphSocketAddress> decodeNetgraphSockaddr(
    std::span<const std::uint8_t> payload);

// ---- Typed per-node-type payloads ------------------------------------

struct NetgraphEtherState {
    std::string interfaceName;
    std::uint32_t interfaceIndex = 0;
    std::string ethernetAddress;
    bool promiscuous = false;
    bool autoSource = false;
};

struct NetgraphIfaceState {
    std::string interfaceName;
    std::uint32_t interfaceIndex = 0;
};

struct NetgraphBridgeConfig {
    std::uint8_t debugLevel = 0;
    std::uint32_t loopTimeout = 0;
    std::uint32_t maxStaleness = 0;
    std::uint32_t minStableAge = 0;

    bool operator==(const NetgraphBridgeConfig&) const = default;
};

struct NetgraphBridgeHost {
    std::string address;
    std::string hook;
    std::uint16_t age = 0;
    std::uint16_t staleness = 0;
};

struct NetgraphBridgeLinkStats {
    std::uint64_t recvOctets = 0;
    std::uint64_t recvPackets = 0;
    std::uint64_t recvMulticasts = 0;
    std::uint64_t recvBroadcasts = 0;
    std::uint64_t recvUnknown = 0;
    std::uint64_t recvRunts = 0;
    std::uint64_t recvInvalid = 0;
    std::uint64_t xmitOctets = 0;
    std::uint64_t xmitPackets = 0;
    std::uint64_t xmitMulticasts = 0;
    std::uint64_t xmitBroadcasts = 0;
    std::uint64_t loopDrops = 0;
    std::uint64_t loopDetects = 0;
    std::uint64_t memoryFailures = 0;
};

struct NetgraphVlanFilter {
    std::string hook;
    std::uint16_t vid = 0;
    std::uint8_t pcp = 0;
    std::uint8_t cfi = 0;

    bool operator==(const NetgraphVlanFilter&) const = default;
};

struct NetgraphPppoeStatus {
    std::uint32_t packetsIn = 0;
    std::uint32_t packetsOut = 0;
};

enum class NetgraphPppoeRole {
    Client, // NGM_PPPOE_CONNECT
    Listen, // NGM_PPPOE_LISTEN
    Offer, // NGM_PPPOE_OFFER
};

struct NetgraphBpfInstruction {
    std::uint16_t code = 0;
    std::uint8_t jt = 0;
    std::uint8_t jf = 0;
    std::uint32_t k = 0;

    bool operator==(const NetgraphBpfInstruction&) const = default;
};

struct NetgraphBpfProgram {
    std::string hook;
    std::string matchHook; // empty drops matching data
    std::string notMatchHook; // empty drops non-matching data
    std::vector<NetgraphBpfInstruction> instructions;

    bool operator==(const NetgraphBpfProgram&) const = default;
};

struct NetgraphBpfHookStats {
    std::uint64_t recvFrames = 0;
    std::uint64_t recvOctets = 0;
    std::uint64_t recvMatchFrames = 0;
    std::uint64_t recvMatchOctets = 0;
    std::uint64_t xmitFrames = 0;
    std::uint64_t xmitOctets = 0;
};

enum class NetgraphOne2manyXmit {
    RoundRobin = 1, // NG_ONE2MANY_XMIT_ROUNDROBIN
    All = 2, // NG_ONE2MANY_XMIT_ALL
    Failover = 3, // NG_ONE2MANY_XMIT_FAILOVER
};

enum class NetgraphOne2manyFail {
    Manual = 1, // NG_ONE2MANY_FAIL_MANUAL
    Notify = 2, // NG_ONE2MANY_FAIL_NOTIFY
};

struct NetgraphOne2manyConfig {
    NetgraphOne2manyXmit xmitAlg = NetgraphOne2manyXmit::RoundRobin;
    NetgraphOne2manyFail failAlg = NetgraphOne2manyFail::Manual;
    /// enabledLinks[] by link index; missing entries are disabled.
    std::vector<bool> enabledLinks;

    bool operator==(const NetgraphOne2manyConfig&) const = default;
};

struct NetgraphOne2manyLinkStats {
    std::uint64_t recvOctets = 0;
    std::uint64_t recvPackets = 0;
    std::uint64_t xmitOctets = 0;
    std::uint64_t xmitPackets = 0;
    std::uint64_t memoryFailures = 0;
};

struct NetgraphTeeHookStats {
    std::uint64_t inOctets = 0;
    std::uint64_t inFrames = 0;
    std::uint64_t outOctets = 0;
    std::uint64_t outFrames = 0;
};

struct NetgraphTeeStats {
    NetgraphTeeHookStats right;
    NetgraphTeeHookStats left;
    NetgraphTeeHookStats right2left;
    NetgraphTeeHookStats left2right;
};


struct NetgraphEifaceState {
    std::string interfaceName;
    /// Link-level addresses from NGM_EIFACE_GET_IFADDRS (the
    /// sockaddr_dl entries of the interface address list), as MAC
    /// strings. Empty when the kernel reports none.
    std::vector<std::string> linkAddresses;
};

/// ng_hole per-hook discard statistics (struct ng_hole_hookstat).
struct NetgraphHoleHookStats {
    std::uint64_t frames = 0;
    std::uint64_t octets = 0;
};

/// ng_etf statistics (struct ng_etfstat).
struct NetgraphEtfStats {
    std::uint32_t packetsIn = 0; // in from downstream
    std::uint32_t packetsOut = 0; // out towards downstream
};

/// ng_ppp (ng_ppp.h). This is the kernel data plane only: LCP,
/// IPCP/IPV6CP, CCP and authentication are negotiated by the
/// controlling daemon over the bypass hook and are not parameters
/// of this node. Multilink here is the bundle data-plane config
/// (mrru, short sequence numbers, round-robin) applied after that
/// negotiation, not LCP multilink negotiation itself.
enum class NetgraphPppCompression : std::uint8_t {
    None = 0, // NG_PPP_COMPRESS_NONE / NG_PPP_DECOMPRESS_NONE
    Simple = 1, // NG_PPP_COMPRESS_SIMPLE / NG_PPP_DECOMPRESS_SIMPLE
    Full = 2, // NG_PPP_COMPRESS_FULL / NG_PPP_DECOMPRESS_FULL
};

struct NetgraphPppLinkConfig {
    bool enableLink = false;
    bool enableProtoComp = false;
    bool enableAcfComp = false;
    std::uint16_t mru = 0;
    std::uint32_t latencyMs = 0;
    std::uint32_t bandwidth = 0; // bytes/sec/10, as in the header

    bool operator==(const NetgraphPppLinkConfig&) const = default;
};

struct NetgraphPppBundleConfig {
    std::uint16_t mrru = 0;
    bool enableMultilink = false;
    bool recvShortSeq = false;
    bool xmitShortSeq = false;
    bool enableRoundRobin = false;
    bool enableIp = false;
    bool enableIpv6 = false;
    bool enableAtalk = false;
    bool enableIpx = false;
    NetgraphPppCompression compression = NetgraphPppCompression::None;
    NetgraphPppCompression decompression = NetgraphPppCompression::None;
    bool enableEncryption = false;
    bool enableDecryption = false;
    bool enableVjCompression = false;
    bool enableVjDecompression = false;

    bool operator==(const NetgraphPppBundleConfig&) const = default;
};

inline constexpr std::size_t kNetgraphPppMaxLinks = 16; // NG_PPP_MAX_LINKS

struct NetgraphPppConfig {
    NetgraphPppBundleConfig bundle;
    std::array<NetgraphPppLinkConfig, kNetgraphPppMaxLinks> links {};

    bool operator==(const NetgraphPppConfig&) const = default;
};

struct NetgraphPppLinkStats {
    std::uint64_t xmitFrames = 0;
    std::uint64_t xmitOctets = 0;
    std::uint64_t recvFrames = 0;
    std::uint64_t recvOctets = 0;
    std::uint64_t badProtos = 0;
    std::uint64_t runts = 0;
    std::uint64_t dupFragments = 0;
    std::uint64_t dropFragments = 0;
};

/// ng_pptpgre session config (struct ng_pptpgre_conf), keyed by cid;
/// the hook is session_<cid as %04x>, or legacy upper.
struct NetgraphPptpgreConfig {
    bool enabled = false;
    bool enableDelayedAck = false;
    bool enableAlwaysAck = false;
    bool enableWindowing = false;
    std::uint16_t cid = 0;
    std::uint16_t peerCid = 0;
    std::uint16_t recvWin = 0;
    std::uint16_t peerPpd = 0; // peer packet delay, 1/10 second

    bool operator==(const NetgraphPptpgreConfig&) const = default;
};

struct NetgraphPptpgreStats {
    std::uint32_t xmitPackets = 0;
    std::uint32_t xmitOctets = 0;
    std::uint32_t xmitLoneAcks = 0;
    std::uint32_t xmitDrops = 0;
    std::uint32_t xmitTooBig = 0;
    std::uint32_t recvPackets = 0;
    std::uint32_t recvOctets = 0;
    std::uint32_t recvRunts = 0;
    std::uint32_t recvBadGre = 0;
    std::uint32_t recvBadAcks = 0;
    std::uint32_t recvBadCid = 0;
    std::uint32_t recvOutOfOrder = 0;
    std::uint32_t recvDuplicates = 0;
    std::uint32_t recvLoneAcks = 0;
    std::uint32_t recvAckTimeouts = 0;
    std::uint32_t memoryFailures = 0;
    std::uint32_t recvReorderOverflow = 0;
    std::uint32_t recvReorderTimeouts = 0;
};

/// ng_l2tp tunnel and session config (ng_l2tp.h).
struct NetgraphL2tpConfig {
    bool enabled = false;
    bool matchId = false;
    std::uint16_t tunnelId = 0;
    std::uint16_t peerId = 0;
    std::uint16_t peerWin = 1;
    std::uint16_t rexmitMax = 0;
    std::uint16_t rexmitMaxToSec = 0;

    bool operator==(const NetgraphL2tpConfig&) const = default;
};

struct NetgraphL2tpSessionConfig {
    std::uint16_t sessionId = 0;
    std::uint16_t peerId = 0;
    bool controlDseq = false;
    bool enableDseq = false;
    bool includeLength = false;

    bool operator==(const NetgraphL2tpSessionConfig&) const = default;
};

struct NetgraphL2tpStats {
    std::uint32_t xmitPackets = 0;
    std::uint32_t xmitOctets = 0;
    std::uint32_t xmitZlbs = 0;
    std::uint32_t xmitDrops = 0;
    std::uint32_t xmitTooBig = 0;
    std::uint32_t xmitInvalid = 0;
    std::uint32_t xmitDataTooBig = 0;
    std::uint32_t xmitRetransmits = 0;
    std::uint32_t recvPackets = 0;
    std::uint32_t recvOctets = 0;
    std::uint32_t recvRunts = 0;
    std::uint32_t recvInvalid = 0;
    std::uint32_t recvWrongTunnel = 0;
    std::uint32_t recvUnknownSid = 0;
    std::uint32_t recvBadAcks = 0;
    std::uint32_t recvOutOfOrder = 0;
    std::uint32_t recvDuplicates = 0;
    std::uint32_t recvDataDrops = 0;
    std::uint32_t recvZlbs = 0;
    std::uint32_t memoryFailures = 0;
};

struct NetgraphL2tpSessionStats {
    std::uint64_t xmitPackets = 0;
    std::uint64_t xmitOctets = 0;
    std::uint64_t recvPackets = 0;
    std::uint64_t recvOctets = 0;
};

/// Initial L2TP control sequence numbers (struct
/// ng_l2tp_seq_config, NGM_L2TP_SET_SEQ). Only valid on a not yet
/// enabled node; ng_l2tp(4) requires xack == nr and ns == rack.
struct NetgraphL2tpSeqConfig {
    std::uint16_t ns = 0; // sequence number to send next
    std::uint16_t nr = 0; // sequence number expected next
    std::uint16_t rack = 0; // last nr received
    std::uint16_t xack = 0; // last nr sent

    bool operator==(const NetgraphL2tpSeqConfig&) const = default;
};

/// ng_cisco cached IPv4 address/netmask (struct ng_cisco_ipaddr).
struct NetgraphCiscoConfig {
    std::string address;
    std::string netmask;

    bool operator==(const NetgraphCiscoConfig&) const = default;
};

struct NetgraphCiscoStats {
    std::uint32_t seqRetries = 0;
    std::uint32_t keepAlivePeriodSec = 0;
};

/// ng_etf ethertype-to-hook filter (struct ng_etffilter). The node
/// has no getter and no delete operation.
struct NetgraphEtfFilter {
    std::string hook;
    std::uint16_t ethertype = 0;

    bool operator==(const NetgraphEtfFilter&) const = default;
};

/// ng_atm interface config state (struct ngm_atm_config). ATM nodes
/// are auto-created per natm interface, persistent, and ignore
/// shutdown.
struct NetgraphAtmState {
    std::string interfaceName;
    std::uint32_t pcr = 0;
    std::uint32_t vpiBits = 0;
    std::uint32_t vciBits = 0;
    std::uint32_t maxVpcs = 0;
    std::uint32_t maxVccs = 0;
};

/// ATM traffic parameters (struct atmio_tparam; the same fields
/// tail struct ngm_atm_cpcs_init). Rates are 24-bit cell rates.
struct NetgraphAtmTrafficParams {
    std::uint32_t pcr = 0; // peak cell rate
    std::uint32_t scr = 0; // VBR sustainable cell rate
    std::uint32_t mbs = 0; // VBR maximum burst size
    std::uint32_t mcr = 0; // minimum cell rate
    std::uint32_t icr = 0; // ABR initial cell rate
    std::uint32_t tbe = 0; // ABR transient buffer exposure
    std::uint8_t nrm = 0; // ABR Nrm
    std::uint8_t trm = 0; // ABR Trm
    std::uint8_t cdf = 0; // ABR cutoff decrease factor

    bool operator==(const NetgraphAtmTrafficParams&) const = default;
};

/// One CPCS/VCC setup for a connected dynamic hook (struct
/// ngm_atm_cpcs_init, NGM_ATM_CPCS_INIT). Flags/aal/traffic are the
/// net/if_atm.h names (ATM_PH_AAL5, ATMIO_AAL_5, ATMIO_TRAFFIC_UBR,
/// ...); the name<->value mapping lives with the encoder below so
/// no caller hard-codes the numeric values.
struct NetgraphAtmCpcsConfig {
    std::string hook;
    std::vector<std::string> flags;
    std::uint16_t vpi = 0;
    std::uint16_t vci = 0;
    std::uint16_t receiveMtu = 0;
    std::uint16_t transmitMtu = 0;
    std::string aal; // ATMIO_AAL_0/34/5/RAW name, empty = 0
    std::string traffic; // ATMIO_TRAFFIC_* name, empty = 0
    NetgraphAtmTrafficParams params;

    bool operator==(const NetgraphAtmCpcsConfig&) const = default;
};

/// One open VCC from the driver table (struct atmio_vcc,
/// NGM_ATM_GET_VCCS). Includes VCCs opened outside netgraph;
/// flags distinguish them (ATM_FLAG_NG for netgraph VCCs, and only
/// then are traffic/params meaningful).
struct NetgraphAtmVcc {
    std::vector<std::string> flags;
    std::uint16_t vpi = 0;
    std::uint16_t vci = 0;
    std::uint16_t receiveMtu = 0;
    std::uint16_t transmitMtu = 0;
    std::string aal;
    std::string traffic;
    NetgraphAtmTrafficParams params;
};

/// ng_atm statistics (struct ngm_atm_stats, NGM_ATM_GET_STATS).
struct NetgraphAtmStats {
    std::uint64_t inPackets = 0;
    std::uint64_t inErrors = 0;
    std::uint64_t outPackets = 0;
    std::uint64_t outErrors = 0;
};

/// ng_pipe per-direction config (struct ng_pipe_hookcfg subset;
/// fields not modeled here are preserved by the get/merge/set the
/// plugin does, never zeroed).
struct NetgraphPipeHookConfig {
    std::uint64_t bandwidth = 0; // bits/sec, 0 = unlimited
    std::uint64_t ber = 0; // avg interval between bit errors (1/BER)
    std::uint32_t qinSizeLimit = 0;
    std::uint32_t qoutSizeLimit = 0;
    std::uint32_t duplicate = 0; // probability, percent
    bool fifo = false;
    std::uint32_t drr = 0; // 0 off, 1 = 2048 bytes, else bytes
    bool wfq = false;
    bool droptail = false;
    bool drophead = false;

    bool operator==(const NetgraphPipeHookConfig&) const = default;
};

/// ng_pipe config (struct ng_pipe_cfg). Hooks: upper, lower;
/// downstream is upper->lower, upstream lower->upper.
struct NetgraphPipeConfig {
    std::uint64_t bandwidth = 0; // bits/sec (both directions)
    std::uint64_t delayUsec = 0;
    std::uint32_t headerOffset = 0;
    std::uint32_t overhead = 0;
    NetgraphPipeHookConfig downstream;
    NetgraphPipeHookConfig upstream;

    bool operator==(const NetgraphPipeConfig&) const = default;
};

struct NetgraphPipeHookStats {
    std::uint64_t fwdOctets = 0;
    std::uint64_t fwdFrames = 0;
    std::uint64_t inDiscOctets = 0;
    std::uint64_t inDiscFrames = 0;
    std::uint64_t outDiscOctets = 0;
    std::uint64_t outDiscFrames = 0;
};

struct NetgraphPipeStats {
    NetgraphPipeHookStats downstream;
    NetgraphPipeHookStats upstream;
};

/// ng_tcpmss hook config (struct ng_tcpmss_config): packets in on
/// inHook have their TCP MSS option clamped to maxMss and go out
/// outHook. Arbitrary hook names.
struct NetgraphTcpmssConfig {
    std::string inHook;
    std::string outHook;
    std::uint16_t maxMss = 0;

    bool operator==(const NetgraphTcpmssConfig&) const = default;
};

/// ng_tcpmss per-hook statistics (struct ng_tcpmss_hookstat).
struct NetgraphTcpmssHookStats {
    std::uint64_t octets = 0;
    std::uint64_t packets = 0;
    std::uint16_t maxMss = 0;
    std::uint64_t synPackets = 0;
    std::uint64_t fixedPackets = 0;
};

/// PPP bypass-daemon control protocol (STELLERI-PPP/1).
///
/// ng_ppp forwards LCP/IPCP/IPV6CP/CCP/authentication control
/// frames to a controlling daemon over its bypass hook (4-byte
/// prefix: link number and PPP protocol, both network order;
/// bundle frames use NG_PPP_BUNDLE_LINKNUM). stelleri does not
/// negotiate PPP itself and does not manage daemon config files:
/// it pushes the desired session to the daemon over a UNIX stream
/// socket, one request per connection, and the daemon -- the
/// controlling entity for the node while the session exists --
/// owns the bypass hook, the negotiation state machines, timers
/// and retransmits, and applying the negotiated data-plane config
/// (NGM_PPP_SET_CONFIG) once LCP/auth/network phases complete.
/// Links stay disabled in the kernel until then; a connected but
/// disabled link passes traffic via bypass, which is the
/// authentication-phase path ng_ppp(4) documents.
///
/// Request: a header line "STELLERI-PPP/1 <VERB>", then
/// "key=value" lines (values percent-encoded), then "END".
/// Verbs: UPSERT (full desired session; idempotent, keyed by the
/// node field), DELETE (node field only), STATUS (node field
/// only). Reply: "OK" or "ERR <code> <message>", then key=value
/// state lines for UPSERT/STATUS, then "END". The socket path is
/// configuration (ppp/session/daemon-socket); the daemon creates
/// it root-only and checks peer credentials -- the fields are not
/// credentials, and the auth secret field travels only over that
/// socket, never into operational state or logs. An absent socket
/// is an explicit commit failure, never a config-file fallback.
struct PppDaemonField {
    std::string key;
    std::string value;

    bool operator==(const PppDaemonField&) const = default;
};

struct PppDaemonReply {
    bool ok = false;
    std::string errorCode;
    std::string errorMessage;
    std::vector<PppDaemonField> fields;

    std::optional<std::string> field(const std::string& key) const;
};

std::string encodePppDaemonRequest(const std::string& verb,
    const std::vector<PppDaemonField>& fields);
Result<PppDaemonReply> parsePppDaemonReply(const std::string& text);
/// Send one request to the daemon socket and read its reply.
/// Bounded (5s, 64KiB); no retry.
Result<PppDaemonReply> pppDaemonRequest(const std::string& socketPath,
    const std::string& verb, const std::vector<PppDaemonField>& fields);

// Pure encoders/parsers for the typed payloads above.
std::vector<std::uint8_t> encodeNetgraphPppConfig(const NetgraphPppConfig& config);
Result<NetgraphPppConfig> parseNetgraphPppConfig(
    std::span<const std::uint8_t> payload);
std::vector<std::uint8_t> encodeNetgraphEtfFilter(const NetgraphEtfFilter& filter);
Result<std::vector<std::uint8_t>> encodeNetgraphCiscoConfig(
    const NetgraphCiscoConfig& config);
Result<NetgraphCiscoConfig> parseNetgraphCiscoConfig(
    std::span<const std::uint8_t> payload);
std::vector<std::uint8_t> encodeNetgraphL2tpSeq(
    const NetgraphL2tpSeqConfig& config);
Result<NetgraphL2tpSeqConfig> parseNetgraphL2tpSeq(
    std::span<const std::uint8_t> payload);
/// NGM_EIFACE_GET_IFADDRS payload: concatenated sockaddr entries
/// (stride max(sa_len, sizeof(sockaddr)), as the kernel copies
/// them); returns the AF_LINK Ethernet addresses among them.
Result<std::vector<std::string>> parseNetgraphEifaceIfaddrs(
    std::span<const std::uint8_t> payload);
Result<std::vector<std::uint8_t>> encodeNetgraphAtmCpcsInit(
    const NetgraphAtmCpcsConfig& config);
Result<std::vector<NetgraphAtmVcc>> parseNetgraphAtmVccs(
    std::span<const std::uint8_t> payload);
std::vector<std::uint8_t> encodeNetgraphPipeConfig(
    const NetgraphPipeConfig& config);
Result<NetgraphPipeConfig> parseNetgraphPipeConfig(
    std::span<const std::uint8_t> payload);
std::vector<std::uint8_t> encodeNetgraphTcpmssConfig(
    const NetgraphTcpmssConfig& config);

/// One netgraph control socket. The socket itself is a socket node;
/// creating a node is NGM_MKPEER from ".:" (this node) and the
/// temporary hook used for that is disconnected again once the new
/// node is named, so no hook to the control node remains.
class NetgraphSocket {
public:
    static Result<NetgraphSocket> open();

    NetgraphSocket(NetgraphSocket&&) noexcept = default;
    NetgraphSocket& operator=(NetgraphSocket&&) noexcept = default;
    NetgraphSocket(const NetgraphSocket&) = delete;
    NetgraphSocket& operator=(const NetgraphSocket&) = delete;

    /// Reply wait bound. A control message to a busy node queues in
    /// the kernel; on timeout the token is abandoned and a late
    /// reply is discarded by token mismatch on the next exchange.
    void setTimeoutMs(int timeoutMs) { m_timeoutMs = timeoutMs; }

    /// Send one control message; returns the reply payload when
    /// `expectReply`, else an empty payload. The kernel reports
    /// delivery errors (unknown path, hook in use, ...) as the
    /// sendto errno, which is preserved in Error::code.
    Result<std::vector<std::uint8_t>> sendMessage(const std::string& path,
        std::uint32_t cookie, std::uint32_t command,
        std::span<const std::uint8_t> payload, bool expectReply);

    // Generic graph operations (NGM_GENERIC_COOKIE).
    Result<std::vector<NetgraphNodeInfo>> listNodes(); // NGM_LISTNODES
    Result<std::vector<NetgraphTypeInfo>> listTypes(); // NGM_LISTTYPES
    Result<NetgraphNodeInfo> nodeInfo(const std::string& path);
    Result<NetgraphHookList> listHooks(const std::string& path);
    Result<> mkpeer(const std::string& path, const std::string& type,
        const std::string& ourHook, const std::string& peerHook);
    Result<> connect(const std::string& path, const std::string& peerPath,
        const std::string& ourHook, const std::string& peerHook);
    Result<> rmhook(const std::string& path, const std::string& hook);
    Result<> name(const std::string& path, const std::string& name);
    Result<> shutdown(const std::string& path);

    // ether (ng_ether.h)
    Result<NetgraphEtherState> etherState(const std::string& path);
    Result<> etherSetPromiscuous(const std::string& path, bool value);
    Result<> etherSetAutoSource(const std::string& path, bool value);
    Result<> etherSetAddress(const std::string& path, const std::string& mac);
    Result<> etherAddMulticast(const std::string& path, const std::string& mac);
    Result<> etherDeleteMulticast(const std::string& path, const std::string& mac);

    // iface (ng_iface.h)
    Result<NetgraphIfaceState> ifaceState(const std::string& path);
    Result<> ifaceSetPointToPoint(const std::string& path, bool pointToPoint);

    // bridge (ng_bridge.h)
    Result<NetgraphBridgeConfig> bridgeGetConfig(const std::string& path);
    Result<> bridgeSetConfig(const std::string& path,
        const NetgraphBridgeConfig& config);
    Result<> bridgeSetPersistent(const std::string& path, bool persistent);
    Result<std::vector<NetgraphBridgeHost>> bridgeGetTable(const std::string& path);
    /// Statistics for linkN (the argument is the link number).
    Result<NetgraphBridgeLinkStats> bridgeGetLinkStats(const std::string& path,
        std::uint32_t link);

    // vlan (ng_vlan.h)
    Result<std::vector<NetgraphVlanFilter>> vlanGetTable(const std::string& path);
    Result<> vlanAddFilter(const std::string& path, const NetgraphVlanFilter& filter);
    Result<> vlanDeleteFilter(const std::string& path,
        const NetgraphVlanFilter& filter);
    Result<std::uint32_t> vlanGetEncap(const std::string& path);
    Result<> vlanSetEncap(const std::string& path, std::uint32_t flags);

    // pppoe (ng_pppoe.h)
    Result<std::string> pppoeGetMode(const std::string& path);
    Result<> pppoeSetMode(const std::string& path, const std::string& mode);
    Result<> pppoeSetAddress(const std::string& path, const std::string& mac);
    Result<NetgraphPppoeStatus> pppoeGetStatus(const std::string& path);
    Result<> pppoeSession(const std::string& path, NetgraphPppoeRole role,
        const std::string& hook, const std::string& serviceName);

    // socket (ng_socket.h)
    Result<> socketSetLinger(const std::string& path, bool linger);

    // ksocket (ng_ksocket.h)
    Result<> ksocketBind(const std::string& path,
        const NetgraphSocketAddress& address);
    Result<> ksocketConnect(const std::string& path,
        const NetgraphSocketAddress& address);
    Result<> ksocketListen(const std::string& path, std::uint32_t backlog);
    /// NGM_KSOCKET_GETNAME / NGM_KSOCKET_GETPEERNAME; nullopt when the kernel reports no
    /// address (unbound local / unconnected peer).
    Result<std::optional<NetgraphSocketAddress>> ksocketGetName(
        const std::string& path, bool peer);

    // bpf (ng_bpf.h)
    Result<> bpfSetProgram(const std::string& path,
        const NetgraphBpfProgram& program);
    Result<NetgraphBpfProgram> bpfGetProgram(const std::string& path,
        const std::string& hook);
    Result<NetgraphBpfHookStats> bpfGetStats(const std::string& path,
        const std::string& hook);

    // one2many (ng_one2many.h)
    Result<NetgraphOne2manyConfig> one2manyGetConfig(const std::string& path);
    Result<> one2manySetConfig(const std::string& path,
        const NetgraphOne2manyConfig& config);
    /// Link -1 is the "one" link.
    Result<NetgraphOne2manyLinkStats> one2manyGetLinkStats(
        const std::string& path, std::int32_t link);

    // tee (ng_tee.h)
    Result<NetgraphTeeStats> teeGetStats(const std::string& path);

    // eiface (ng_eiface.h); single hook is "ether"
    Result<NetgraphEifaceState> eifaceState(const std::string& path);
    Result<> eifaceSetAddress(const std::string& path, const std::string& mac);

    // ppp (ng_ppp.h)
    Result<NetgraphPppConfig> pppGetConfig(const std::string& path);
    Result<> pppSetConfig(const std::string& path,
        const NetgraphPppConfig& config);
    /// Link 0..15, or 0xffff for the multilink bundle.
    Result<NetgraphPppLinkStats> pppGetLinkStats(const std::string& path,
        std::uint16_t link);

    // pptpgre (ng_pptpgre.h)
    Result<NetgraphPptpgreConfig> pptpgreGetConfig(const std::string& path,
        std::uint16_t cid);
    Result<> pptpgreSetConfig(const std::string& path,
        const NetgraphPptpgreConfig& config);
    Result<NetgraphPptpgreStats> pptpgreGetStats(const std::string& path);

    // l2tp (ng_l2tp.h)
    Result<NetgraphL2tpConfig> l2tpGetConfig(const std::string& path);
    Result<> l2tpSetConfig(const std::string& path,
        const NetgraphL2tpConfig& config);
    Result<NetgraphL2tpSessionConfig> l2tpGetSessionConfig(
        const std::string& path, std::uint16_t sessionId);
    Result<> l2tpSetSessionConfig(const std::string& path,
        const NetgraphL2tpSessionConfig& config);
    Result<NetgraphL2tpStats> l2tpGetStats(const std::string& path);
    Result<NetgraphL2tpSessionStats> l2tpGetSessionStats(
        const std::string& path, std::uint16_t sessionId);

    // cisco (ng_cisco.h)
    Result<NetgraphCiscoConfig> ciscoGetConfig(const std::string& path);
    Result<> ciscoSetConfig(const std::string& path,
        const NetgraphCiscoConfig& config);
    Result<NetgraphCiscoStats> ciscoGetStats(const std::string& path);

    // etf (ng_etf.h): filters are set-only, no getter/delete in
    // the kernel; statistics are readable.
    Result<> etfSetFilter(const std::string& path,
        const NetgraphEtfFilter& filter);
    Result<NetgraphEtfStats> etfGetStats(const std::string& path);

    // hub (ng_hub.h): one-way persistent flag, no getter/unset
    Result<> hubSetPersistent(const std::string& path);

    // hole (ng_hole.h): per-hook discard stats; GET only, the
    // clear variants are never sent by a state read.
    Result<NetgraphHoleHookStats> holeGetStats(const std::string& path,
        const std::string& hook);

    // l2tp initial sequence numbers (not-yet-enabled node only)
    Result<> l2tpSetSeq(const std::string& path,
        const NetgraphL2tpSeqConfig& config);

    // atm (netgraph/atm/ng_atm.h)
    Result<NetgraphAtmState> atmState(const std::string& path);
    Result<> atmCpcsInit(const std::string& path,
        const NetgraphAtmCpcsConfig& config);
    Result<> atmCpcsTerm(const std::string& path, const std::string& hook);
    Result<std::vector<NetgraphAtmVcc>> atmGetVccs(const std::string& path);
    Result<NetgraphAtmStats> atmGetStats(const std::string& path);

    // pipe (ng_pipe.h)
    Result<NetgraphPipeConfig> pipeGetConfig(const std::string& path);
    Result<> pipeSetConfig(const std::string& path,
        const NetgraphPipeConfig& config);
    Result<NetgraphPipeStats> pipeGetStats(const std::string& path);

    // tcpmss (ng_tcpmss.h)
    Result<> tcpmssSetConfig(const std::string& path,
        const NetgraphTcpmssConfig& config);
    Result<NetgraphTcpmssHookStats> tcpmssGetStats(const std::string& path,
        const std::string& hook);

private:
    explicit NetgraphSocket(UniqueFd fd)
        : m_fd(std::move(fd))
    {
    }

    UniqueFd m_fd;
    std::uint32_t m_token = 0;
    int m_timeoutMs = 5000;
};

} // namespace stelleri::kernel
