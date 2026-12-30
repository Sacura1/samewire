// SPDX-License-Identifier: GPL-2.0-only
//
// Samewire's packet engine. Two programs:
//
//   at_tap     runs at each machine's tap, ahead of virtax's own program. It
//              takes what virtax has no answer for (broadcast, multicast and
//              addresses that move between machines) and leaves every other
//              packet to virtax untouched.
//   at_tunnel  runs where such traffic arrives from the other workers.
//
// Which network a packet belongs to is never read from the packet's claims:
// at the tap it follows from the tap, and at the tunnel from the sending
// machine's hardware address, which the sending worker has checked.

#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/in.h>
#include <linux/ip.h>
#include <linux/pkt_cls.h>
#include <linux/udp.h>
#include <stddef.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>

#define MOST_TAPS 512
#define MOST_WORKERS 64
#define NSEC 1000000000ULL

#define PLACE_HERE 1
#define PLACE_THERE 2
#define HOST_WORKER 2

/* ---- virtax's own maps, opened from its pins, only ever read ---- */

struct virtax_net {
    __u64 network;
    __u64 at;
    __u32 place; /* the tap when here, the worker's address when there */
    __u8 kind;
    __u8 moved;
    __u8 pad[2];
};

struct virtax_host {
    __u32 underlay;
    __u8 kind;
    __u8 pad[3];
};

struct virtax_config {
    __u32 gateway;
    __u32 mask;
    __u32 this;
    __u32 underlay;
    __u8 rest[28];
};

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u32);
} virtax_taps SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct virtax_net);
} virtax_nets SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct virtax_host);
} virtax_under SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct virtax_config);
} virtax_config SEC(".maps");

/* ---- Samewire's maps ---- */

/* One virtax network that Samewire is on for: who is on it from here. The
 * entry of network 0, which no network has, names every other worker. */
struct lan {
    __u32 rate;  /* packets a second each machine may send to everyone */
    __u32 burst;
    __u32 broadcast; /* the network's own broadcast address, or 0 */
    __u32 tap_count;
    __u32 worker_count;
    __u32 workers[MOST_WORKERS];
    __u32 taps[MOST_TAPS];
};

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 16384);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __type(key, __u64);
    __type(value, struct lan);
} lans SEC(".maps");

/* The addresses that may move, by network. */
struct allow_key {
    __u32 prefix;
    __u8 network[8]; /* bytes, so that the prefix covers them whole */
    __u32 address;
};

struct allowed {
    __u32 only; /* the one machine that may hold it, or 0 for any */
};

struct {
    __uint(type, BPF_MAP_TYPE_LPM_TRIE);
    __uint(max_entries, 65536);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __type(key, struct allow_key);
    __type(value, struct allowed);
} allow SEC(".maps");

struct moving_key {
    __u64 network;
    __u32 address;
    __u32 pad;
};

struct holder {
    __u32 machine; /* the machine's own virtax address */
    __u32 pad;
    __u64 since;
    __u64 seen;
};

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 65536);
    __type(key, struct moving_key);
    __type(value, struct holder);
} holders SEC(".maps");

struct group_key {
    __u32 tap;
    __u32 group;
};

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 262144);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __type(key, struct group_key);
    __type(value, __u64); /* until when, on the monotonic clock */
} groups SEC(".maps");

struct port {
    __u64 tokens; /* in thousandths of a packet */
    __u64 last;
    __u64 snooped; /* until when its groups are known, so only those are sent to it */
};

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 16384);
    __type(key, __u32);
    __type(value, struct port);
} ports SEC(".maps");

enum counter {
    COUNT_BROADCAST,
    COUNT_MULTICAST,
    COUNT_COPIES,
    COUNT_TO_WORKERS,
    COUNT_FROM_WORKERS,
    COUNT_LIMITED,
    COUNT_MOVING,
    COUNT_CLAIMS,
    COUNT_REFUSED,
    COUNT_UNHELD,
    COUNTERS,
};

struct counts {
    __u64 of[COUNTERS];
};

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_HASH);
    __uint(max_entries, 16384);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __type(key, __u64);
    __type(value, struct counts);
} counters SEC(".maps");

struct engine_settings {
    __u32 tunnel;
    __u32 pad;
};

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct engine_settings);
} settings SEC(".maps");

enum event_kind {
    EVENT_CLAIMED = 1,
    EVENT_REFUSED = 2,
    EVENT_IGMP = 3,
    EVENT_TOOK_OVER = 4,    /* the standby speaks now */
    EVENT_STANDBY_LOST = 5, /* the standby is not waited for any more */
    EVENT_APART = 6,        /* the two differ on a connection */
    EVENT_LOOK = 7,         /* another worker has changed the labels */
    EVENT_ASKS = 8,         /* the standby is to take over, if virtax's control lets it */
};

#define IGMP_ROOM 512

struct event {
    __u64 network;
    __u32 kind;
    __u32 tap;
    __u32 machine;
    __u32 address;
    __u32 before; /* who held it before, or 0 */
    __u32 length;
    __u8 bytes[IGMP_ROOM];
};

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 20);
} events SEC(".maps");

/* Tells bpf2go to make the Go types. */
const struct event *unused_event __attribute__((unused));

/* ---- packets ---- */

struct arp_ipv4 {
    __be16 hardware;
    __be16 protocol;
    __u8 hardware_length;
    __u8 protocol_length;
    __be16 operation;
    __u8 sender_hardware[6];
    __u8 sender[4];
    __u8 target_hardware[6];
    __u8 target[4];
} __attribute__((packed));

#define ARP_REQUEST 1
#define ARP_REPLY 2

static __always_inline __u32 word(const __u8 *at) {
    __u32 value;
    __builtin_memcpy(&value, at, 4);
    return value;
}

/* A machine's hardware address is 02:00 and its virtax address. */
static __always_inline void hardware(__u8 *to, __u32 address) {
    to[0] = 2;
    to[1] = 0;
    __builtin_memcpy(to + 2, &address, 4);
}

static __always_inline int is_hardware_of(const __u8 *at, __u32 address) {
    return at[0] == 2 && at[1] == 0 && word(at + 2) == address;
}

static __always_inline void count(__u64 network, __u32 which, __u64 more) {
    struct counts *counts = bpf_map_lookup_elem(&counters, &network);
    if (counts && which < COUNTERS)
        counts->of[which] += more;
}

static __always_inline struct virtax_config *config(void) {
    __u32 zero = 0;
    return bpf_map_lookup_elem(&virtax_config, &zero);
}

static __always_inline __u32 tunnel(void) {
    __u32 zero = 0;
    struct engine_settings *is = bpf_map_lookup_elem(&settings, &zero);
    return is ? is->tunnel : 0;
}

/* ---- addresses that move ---- */

static __always_inline struct allowed *rule_for(__u64 network, __u32 address) {
    struct allow_key key = {.prefix = 96, .address = address};
    __builtin_memcpy(key.network, &network, 8);
    return bpf_map_lookup_elem(&allow, &key);
}

static __always_inline __u32 holder_of(__u64 network, __u32 address) {
    struct moving_key key = {.network = network, .address = address};
    struct holder *holder = bpf_map_lookup_elem(&holders, &key);
    return holder ? holder->machine : 0;
}

static __always_inline void tell(__u32 kind, __u64 network, __u32 tap, __u32 machine,
                                 __u32 address, __u32 before) {
    struct event *event = bpf_ringbuf_reserve(&events, sizeof(*event), 0);
    if (!event)
        return;
    event->network = network;
    event->kind = kind;
    event->tap = tap;
    event->machine = machine;
    event->address = address;
    event->before = before;
    event->length = 0;
    bpf_ringbuf_submit(event, 0);
}

/* ---- sending ---- */

static __always_inline int name_worker(struct __sk_buff *skb, __u32 worker, __u32 from) {
    struct bpf_tunnel_key key = {
        .tunnel_id = 1,
        .remote_ipv4 = bpf_ntohl(worker),
        .local_ipv4 = bpf_ntohl(from),
        .tunnel_ttl = 64,
    };
    return bpf_skb_set_tunnel_key(skb, &key, sizeof(key), BPF_F_ZERO_CSUM_TX);
}

/* Sends the packet to the machine at `address`, wherever it runs. */
static __always_inline int is_here(__u64 network, __u32 address) {
    struct virtax_net *net = bpf_map_lookup_elem(&virtax_nets, &address);
    return net && net->kind == PLACE_HERE && net->network == network;
}

static __always_inline int deliver(struct __sk_buff *skb, __u64 network, __u32 address,
                                   int from_tunnel) {
    struct virtax_net *net = bpf_map_lookup_elem(&virtax_nets, &address);
    struct virtax_config *is = config();
    if (!net || !is || net->network != network)
        return TC_ACT_SHOT;
    if (net->kind == PLACE_HERE) {
        __u32 tap = net->place;
        __u8 to[12];
        hardware(to, address);
        hardware(to + 6, is->gateway);
        if (bpf_skb_store_bytes(skb, 0, to, sizeof(to), 0))
            return TC_ACT_SHOT;
        return bpf_redirect(tap, 0);
    }
    /* What came through the tunnel never goes back into it. */
    if (net->kind != PLACE_THERE || from_tunnel)
        return TC_ACT_SHOT;
    __u32 out = tunnel();
    if (!out || name_worker(skb, net->place, is->underlay))
        return TC_ACT_SHOT;
    count(network, COUNT_TO_WORKERS, 1);
    return bpf_redirect(out, 0);
}

struct walk {
    struct __sk_buff *skb;
    struct lan *lan;
    __u64 clock;
    __u32 group;  /* the group to ask for, or 0 for everyone */
    __u32 except; /* the tap it came from */
    __u32 underlay;
    __u32 tunnel;
    __u32 sent;
};

static long to_one_tap(__u32 at, struct walk *walk) {
    if (at >= MOST_TAPS)
        return 1;
    __u32 tap = walk->lan->taps[at];
    if (tap == walk->except)
        return 0;
    if (walk->group) {
        struct port *port = bpf_map_lookup_elem(&ports, &tap);
        if (port && port->snooped > walk->clock) {
            struct group_key key = {.tap = tap, .group = walk->group};
            __u64 *until = bpf_map_lookup_elem(&groups, &key);
            if (!until || *until < walk->clock)
                return 0;
        }
    }
    if (bpf_clone_redirect(walk->skb, tap, 0) == 0)
        walk->sent++;
    return 0;
}

static long to_one_worker(__u32 at, struct walk *walk) {
    if (at >= MOST_WORKERS)
        return 1;
    if (name_worker(walk->skb, walk->lan->workers[at], walk->underlay))
        return 0;
    if (bpf_clone_redirect(walk->skb, walk->tunnel, 0) == 0)
        walk->sent++;
    return 0;
}

static __always_inline void to_taps(struct __sk_buff *skb, __u64 network, struct lan *lan,
                                    __u32 group, __u32 except) {
    struct walk walk = {
        .skb = skb,
        .lan = lan,
        .clock = bpf_ktime_get_ns(),
        .group = group,
        .except = except,
    };
    bpf_loop(lan->tap_count & (2 * MOST_TAPS - 1), to_one_tap, &walk, 0);
    count(network, COUNT_COPIES, walk.sent);
}

static __always_inline void to_workers(struct __sk_buff *skb, __u64 network, struct lan *lan) {
    struct virtax_config *is = config();
    __u32 out = tunnel();
    if (!lan->worker_count || !is || !out)
        return;
    struct walk walk = {
        .skb = skb,
        .lan = lan,
        .underlay = is->underlay,
        .tunnel = out,
    };
    bpf_loop(lan->worker_count & (2 * MOST_WORKERS - 1), to_one_worker, &walk, 0);
    count(network, COUNT_TO_WORKERS, walk.sent);
}

/* Whether the machine at `tap` may send one more packet to everyone now. */
static __always_inline int within_rate(__u32 tap, struct lan *lan) {
    struct port *port = bpf_map_lookup_elem(&ports, &tap);
    if (!port)
        return 1;
    __u64 now = bpf_ktime_get_ns();
    __u64 most = (__u64)lan->burst * 1000;
    __u64 passed = now - port->last;
    if (passed > 60 * NSEC)
        passed = 60 * NSEC;
    __u64 tokens = port->tokens + passed * lan->rate / 1000000;
    if (tokens > most)
        tokens = most;
    port->last = now;
    if (tokens < 1000) {
        port->tokens = tokens;
        return 0;
    }
    port->tokens = tokens - 1000;
    return 1;
}

static __always_inline int is_multicast(__u32 address) {
    return (bpf_ntohl(address) >> 28) == 0xe;
}

/* 224.0.0.0/24 reaches everyone on a wire, whatever they have joined. */
static __always_inline __u32 group_of(__u32 address) {
    if (!is_multicast(address) || (bpf_ntohl(address) >> 8) == 0xe00000)
        return 0;
    return address;
}

/* A network's own broadcast address means nothing to a machine whose address
 * is a /32, so it is sent on as the broadcast every machine takes. */
static __always_inline int to_everyone(struct __sk_buff *skb, struct iphdr *ip) {
    __u32 before = ip->daddr, after = 0xffffffff;
    __u32 transport = ETH_HLEN + ip->ihl * 4;
    __u8 protocol = ip->protocol;
    int first = !(ip->frag_off & bpf_htons(0x1fff));
    if (protocol == IPPROTO_UDP && first) {
        __u16 sum = 0;
        if (bpf_skb_load_bytes(skb, transport + offsetof(struct udphdr, check), &sum, 2))
            return -1;
        if (sum && bpf_l4_csum_replace(skb, transport + offsetof(struct udphdr, check), before,
                                       after, BPF_F_PSEUDO_HDR | BPF_F_MARK_MANGLED_0 | 4))
            return -1;
    }
    if (bpf_l3_csum_replace(skb, ETH_HLEN + offsetof(struct iphdr, check), before, after, 4))
        return -1;
    if (bpf_skb_store_bytes(skb, ETH_HLEN + offsetof(struct iphdr, daddr), &after, 4, 0))
        return -1;
    __u8 all[6] = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff};
    return bpf_skb_store_bytes(skb, 0, all, sizeof(all), 0);
}

static __noinline int tell_igmp(struct __sk_buff *skb, __u64 network, __u32 machine,
                                __u32 at) {
    struct event *event = bpf_ringbuf_reserve(&events, sizeof(*event), 0);
    if (!event)
        return 0;
    __u32 length = skb->len > at ? skb->len - at : 0;
    if (length > IGMP_ROOM)
        length = IGMP_ROOM;
    if (length < 8 || bpf_skb_load_bytes(skb, at, event->bytes, length)) {
        bpf_ringbuf_discard(event, 0);
        return 0;
    }
    event->network = network;
    event->kind = EVENT_IGMP;
    event->tap = skb->ifindex;
    event->machine = machine;
    event->address = 0;
    event->before = 0;
    event->length = length;
    bpf_ringbuf_submit(event, 0);
    return 0;
}

#include "standby.h"

/* `machine` says it has `address`. An announcement takes the address over;
 * anything else only keeps it, or takes it when nobody has it. */
static __noinline int claim(__u64 network, __u32 machine, __u32 address, __u32 tap,
                            __u32 announced) {
    struct allowed *rule = rule_for(network, address);
    struct virtax_net *assigned = bpf_map_lookup_elem(&virtax_nets, &address);
    if (!rule || (rule->only && rule->only != machine) ||
        (assigned && assigned->network == network)) {
        count(network, COUNT_REFUSED, 1);
        tell(EVENT_REFUSED, network, tap, machine, address, 0);
        return 0;
    }
    struct moving_key key = {.network = network, .address = address};
    /* Of two that both have it, only the active one is heard. What another
     * worker passes on it has looked at itself. */
    struct pair *pair = bpf_map_lookup_elem(&pairs, &key);
    __u64 clock = bpf_ktime_get_ns();
    if (pair && machine == pair->machine[pair->active & 1])
        pair->spoke[pair->active & 1] = clock;
    else if (pair && tap)
        return 0;
    struct holder *now = bpf_map_lookup_elem(&holders, &key);
    __u32 before = now ? now->machine : 0;
    if (now && now->machine == machine) {
        now->seen = clock;
        return 1;
    }
    if (before && !announced)
        return 0;
    struct holder next = {.machine = machine, .since = clock, .seen = clock};
    if (bpf_map_update_elem(&holders, &key, &next, BPF_ANY))
        return 0;
    count(network, COUNT_CLAIMS, 1);
    tell(EVENT_CLAIMED, network, tap, machine, address, before);
    return 1;
}

/* ---- at a machine's tap ---- */

static __always_inline int arp_at_tap(struct __sk_buff *skb, __u64 network, struct lan *lan,
                                      __u32 own) {
    if (bpf_skb_pull_data(skb, ETH_HLEN + sizeof(struct arp_ipv4)))
        return TCX_NEXT;
    void *data = (void *)(long)skb->data, *end = (void *)(long)skb->data_end;
    struct ethhdr *eth = data;
    struct arp_ipv4 *arp = (void *)(eth + 1);
    if ((void *)(arp + 1) > end)
        return TCX_NEXT;
    __u32 sender = word(arp->sender), target = word(arp->target);
    /* Its own address, and a question with no sender, are virtax's. */
    if (sender == own || sender == 0)
        return TCX_NEXT;
    if (!is_hardware_of(arp->sender_hardware, own) || arp->hardware != bpf_htons(1) ||
        arp->protocol != bpf_htons(ETH_P_IP))
        return TCX_NEXT;
    int request = arp->operation == bpf_htons(ARP_REQUEST);
    if (!request && arp->operation != bpf_htons(ARP_REPLY))
        return TCX_NEXT;
    struct virtax_config *is = config();
    if (!is)
        return TCX_NEXT;
    __u32 gateway = is->gateway;
    if (!within_rate(skb->ifindex, lan)) {
        count(network, COUNT_LIMITED, 1);
        return TC_ACT_SHOT;
    }
    /* An answer to the gateway is one to Samewire's own question. */
    int announced = sender == target || (!request && target != gateway);
    /* A standby claims nothing, but speaks, and has to find the gateway. */
    struct pair *pair = pair_of(network, sender);
    int stands_by = pair && own == pair->machine[!(pair->active & 1)];
    if (stands_by)
        pair->spoke[!(pair->active & 1)] = bpf_ktime_get_ns();
    if (stands_by && (!request || sender == target))
        return TC_ACT_SHOT;
    if (!stands_by && !claim(network, own, sender, skb->ifindex, announced))
        return TC_ACT_SHOT;
    if (!request || sender == target) {
        /* Every worker hears who holds it, also one the network reaches later. */
        __u64 all = 0;
        struct lan *everywhere = bpf_map_lookup_elem(&lans, &all);
        if (everywhere)
            to_workers(skb, network, everywhere);
        return TC_ACT_SHOT;
    }
    /* It asks for a neighbour from the address it holds. Virtax answers such
     * a question only from the machine's own address, so it is answered here
     * the way virtax would: everything is behind the gateway. */
    struct {
        __u8 to[6], from[6];
        __be16 kind;
        struct arp_ipv4 arp;
    } __attribute__((packed)) answer = {
        .kind = bpf_htons(ETH_P_ARP),
        .arp = {
            .hardware = bpf_htons(1),
            .protocol = bpf_htons(ETH_P_IP),
            .hardware_length = 6,
            .protocol_length = 4,
            .operation = bpf_htons(ARP_REPLY),
        },
    };
    hardware(answer.to, own);
    hardware(answer.from, gateway);
    hardware(answer.arp.sender_hardware, gateway);
    __builtin_memcpy(answer.arp.sender, &target, 4);
    hardware(answer.arp.target_hardware, own);
    __builtin_memcpy(answer.arp.target, &sender, 4);
    if (bpf_skb_store_bytes(skb, 0, &answer, sizeof(answer), 0))
        return TC_ACT_SHOT;
    return bpf_redirect(skb->ifindex, 0);
}

SEC("tcx/ingress")
int at_tap(struct __sk_buff *skb) {
    __u32 tap = skb->ifindex;
    __u32 *own_at = bpf_map_lookup_elem(&virtax_taps, &tap);
    if (!own_at)
        return TCX_NEXT;
    __u32 own = *own_at;
    struct virtax_net *mine = bpf_map_lookup_elem(&virtax_nets, &own);
    if (!mine)
        return TCX_NEXT;
    __u64 network = mine->network;
    struct lan *lan = bpf_map_lookup_elem(&lans, &network);
    if (!lan)
        return TCX_NEXT;

    if (bpf_skb_pull_data(skb, ETH_HLEN + sizeof(struct iphdr)))
        return TCX_NEXT;
    void *data = (void *)(long)skb->data, *end = (void *)(long)skb->data_end;
    struct ethhdr *eth = data;
    struct iphdr *ip = (void *)(eth + 1);
    if ((void *)(ip + 1) > end || !is_hardware_of(eth->h_source, own))
        return TCX_NEXT;
    if (eth->h_proto == bpf_htons(ETH_P_ARP))
        return arp_at_tap(skb, network, lan, own);
    if (eth->h_proto != bpf_htons(ETH_P_IP) || ip->version != 4 || ip->ihl < 5)
        return TCX_NEXT;

    __u32 from = ip->saddr, to = ip->daddr;
    /* A sender with neither its own address nor one it holds is virtax's to
     * refuse, and one with no address yet is virtax's to answer. */
    struct virtax_config *is = config();
    if (!is)
        return TCX_NEXT;
    struct pair *pair = from != own ? pair_of(network, from) : 0;
    if (pair && !(pair_stands(pair, is->underlay) &&
                  (own == pair->machine[0] || own == pair->machine[1])))
        pair = 0;
    if (from != own && !pair && holder_of(network, from) != own)
        return TCX_NEXT;
    int many = is_multicast(to);
    int own_broadcast = to == (is->gateway | ~is->mask) || (lan->broadcast && to == lan->broadcast);
    if (many || own_broadcast || to == 0xffffffff) {
        if (!within_rate(tap, lan)) {
            count(network, COUNT_LIMITED, 1);
            return TC_ACT_SHOT;
        }
        if (ip->protocol == IPPROTO_IGMP) {
            tell_igmp(skb, network, own, ETH_HLEN + ip->ihl * 4);
            return TC_ACT_SHOT;
        }
        if (own_broadcast && to_everyone(skb, ip))
            return TC_ACT_SHOT;
        count(network, many ? COUNT_MULTICAST : COUNT_BROADCAST, 1);
        to_taps(skb, network, lan, group_of(to), tap);
        to_workers(skb, network, lan);
        return TC_ACT_SHOT;
    }

    if (pair) {
        /* One of two that hold an address speaks from it. */
        count(network, COUNT_MOVING, 1);
        if (pair->keeper == is->underlay)
            return by_pair(skb, network, from, own, 0);
        return to_keeper(skb, pair, is->underlay, MARK_ACTIVE, for_the_client(skb, network, own, 0));
    }
    if (from != own)
        for_the_client(skb, network, own, 1);
    pair = pair_of(network, to);
    if (pair && pair_stands(pair, is->underlay)) {
        count(network, COUNT_MOVING, 1);
        if (pair->keeper == is->underlay)
            return to_pair(skb, network, to, own);
        return to_keeper(skb, pair, is->underlay, MARK_KEEPER, 0);
    }
    __u32 holder = holder_of(network, to);
    if (holder) {
        count(network, COUNT_MOVING, 1);
        /* The worker it is on knows its numbers, and nobody else: what may be
         * left here is of a machine that had the address before. */
        if (is_here(network, holder) && for_the_holder(skb, network, holder))
            return TC_ACT_SHOT;
        return deliver(skb, network, holder, 0);
    }
    if (from != own) {
        struct virtax_net *net = bpf_map_lookup_elem(&virtax_nets, &to);
        if (net && net->network == network) {
            count(network, COUNT_MOVING, 1);
            return deliver(skb, network, to, 0);
        }
        return TCX_NEXT;
    }
    /* An address that may move and that nobody has now is nowhere: it is not
     * looked for outside the network. */
    if (rule_for(network, to)) {
        struct virtax_net *net = bpf_map_lookup_elem(&virtax_nets, &to);
        if (!net || net->network != network) {
            count(network, COUNT_UNHELD, 1);
            return TC_ACT_SHOT;
        }
    }
    return TCX_NEXT;
}

/* ---- from the other workers ---- */

SEC("tcx/ingress")
int at_tunnel(struct __sk_buff *skb) {
    struct bpf_tunnel_key key = {};
    if (bpf_skb_get_tunnel_key(skb, &key, sizeof(key), 0))
        return TC_ACT_SHOT;
    __u32 remote = bpf_htonl(key.remote_ipv4);
    struct virtax_host *host = bpf_map_lookup_elem(&virtax_under, &remote);
    if (!host || host->kind != HOST_WORKER)
        return TC_ACT_SHOT;

    if (bpf_skb_pull_data(skb, ETH_HLEN + sizeof(struct iphdr)))
        return TC_ACT_SHOT;
    void *data = (void *)(long)skb->data, *end = (void *)(long)skb->data_end;
    struct ethhdr *eth = data;
    struct iphdr *ip = (void *)(eth + 1);
    if ((void *)(ip + 1) > end)
        return TC_ACT_SHOT;
    if (eth->h_proto == bpf_htons(ETH_P_SAMEWIRE)) {
        struct virtax_config *is = config();
        if (from_daemon(skb, remote) && is && !name_worker(skb, remote, is->underlay))
            return bpf_redirect(skb->ifindex, 0);
        return TC_ACT_SHOT;
    }
    __u8 marked = eth->h_dest[0] == 2 ? eth->h_dest[1] : 0;
    __u32 given = word(eth->h_dest + 2);
    __u32 sender = word(eth->h_source + 2);
    if (!is_hardware_of(eth->h_source, sender))
        return TC_ACT_SHOT;
    struct virtax_net *net = bpf_map_lookup_elem(&virtax_nets, &sender);
    if (!net)
        return TC_ACT_SHOT;
    __u64 network = net->network;
    struct lan *lan = bpf_map_lookup_elem(&lans, &network);
    if (!lan)
        return TC_ACT_SHOT;
    count(network, COUNT_FROM_WORKERS, 1);

    if (eth->h_proto == bpf_htons(ETH_P_ARP)) {
        if (bpf_skb_pull_data(skb, ETH_HLEN + sizeof(struct arp_ipv4)))
            return TC_ACT_SHOT;
        data = (void *)(long)skb->data;
        end = (void *)(long)skb->data_end;
        struct arp_ipv4 *arp = data + ETH_HLEN;
        struct virtax_config *is = config();
        if ((void *)(arp + 1) > end || !is)
            return TC_ACT_SHOT;
        __u32 address = word(arp->sender), target = word(arp->target);
        claim(network, sender, address, 0,
              address == target ||
                  (arp->operation == bpf_htons(ARP_REPLY) && target != is->gateway));
        return TC_ACT_SHOT;
    }
    if (eth->h_proto != bpf_htons(ETH_P_IP))
        return TC_ACT_SHOT;
    __u32 to = ip->daddr;
    if (is_multicast(to) || to == 0xffffffff) {
        to_taps(skb, network, lan, group_of(to), 0);
        return TC_ACT_SHOT;
    }
    struct virtax_config *is = config();
    if (!is)
        return TC_ACT_SHOT;
    if (marked == MARK_ACTIVE) {
        __u32 address = ip->saddr;
        return by_pair(skb, network, address, sender, given);
    }
    struct pair *pair = marked == MARK_GIVEN ? 0 : pair_of(network, to);
    if (pair && pair->keeper == is->underlay)
        return to_pair(skb, network, to, sender);
    /* Sent here by a worker that does not know of the pair yet. */
    if (pair && marked != MARK_KEEPER && pair_stands(pair, is->underlay))
        return to_keeper(skb, pair, is->underlay, MARK_KEEPER, 0);
    __u32 holder = holder_of(network, to);
    if (pair && !holder)
        holder = pair->machine[0];
    if (holder && for_the_holder(skb, network, holder))
        return TC_ACT_SHOT;
    return deliver(skb, network, holder ? holder : to, 1);
}

char LICENSE[] SEC("license") = "GPL";
