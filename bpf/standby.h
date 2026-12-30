/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Standby: two machines that hold one address, of which one answers.
 *
 * All that is sent to the address is given to both machines, so both do the
 * same work and have the same connections. Only what the active one says goes
 * out. When it dies, the other one is let speak, in the middle of every open
 * TCP connection, and neither the clients nor the programs in it notice.
 *
 * What makes that hold:
 *
 *  - A client is told that its bytes have arrived only when both machines have
 *    them. Until then it keeps them, and its own TCP sends them again.
 *  - The standby is told that its bytes have arrived when the client has them,
 *    whoever sent them, and never before it has sent them itself.
 *  - The two number their bytes differently (each picks its own start, and
 *    their clocks differ). `skew` turns a machine's numbers into those the
 *    client knows. All else here is in the client's numbers.
 *  - A connection is opened, closed or refused when both do so.
 *  - What the two say is compared, byte for byte. A connection on which they
 *    differ is the active one's alone from there on, and is told of.
 *
 * All of it is done on the worker of the standby: what is lost with the active
 * machine's worker is nothing that is needed.
 */

#define SEQ_AFTER(a, b) ((__s32)((__u32)(a) - (__u32)(b)) > 0)
#define SEQ_LEAST(a, b) (SEQ_AFTER(a, b) ? (b) : (a))
#define SEQ_MOST(a, b) (SEQ_AFTER(a, b) ? (a) : (b))

#define MOST_FLOWS 65536
#define CELL 512
#define BLOCK 4096
#define RING 32
#define MOST_SUMS (65536 / BLOCK + 2)
#define TAIL 1024 /* how much of the last a machine has said is kept */
#define CHUNK 64

/* When something is sent again because one of the two has not answered it, and
 * the other has: after how many times that one is given up, and how long after
 * the first of them. Each is asked five times a second whether it is there. One
 * that has been silent for longer than UNHEARD is dead. One that still speaks
 * has perhaps only lost a packet: TCP waits for three seconds when it knows
 * nothing of the way yet. */
#define UNHEARD (500 * 1000000ULL)
#define TRIES_DEAD 2
#define DEAD_AFTER (300 * 1000000ULL)
#define TRIES_ALIVE 4
#define ALIVE_AFTER (4000 * 1000000ULL)
/* A SYN comes again after a second, and then after two more. */
#define OPENS_AFTER (1500 * 1000000ULL)
/* What is sent again at once, as after a loss, is one try. */
#define TRIES_APART (100 * 1000000ULL)
/* For how long one may keep a connection open that the other has closed. */
#define CLOSE_AGREES (2500 * 1000000ULL)

enum pair_mode {
    PAIR_READY = 1, /* the standby is being made: nothing is confirmed to a client any more */
    PAIR_LIVE = 2,
    PAIR_ALONE = 3, /* one of them is gone */
};

struct pair {
    __u32 machine[2];
    __u32 active; /* 0 or 1: the standby is made as 1 */
    __u32 mode;
    __u32 keeper; /* the worker that does it all: the standby's */
    __u32 lost;   /* elsewhere: that worker is silent, and is gone round for good */
    __u64 made;   /* changes with each pair there has been for the address */
    /* When the keeper last said that it is there. At the keeper: when the
     * active machine's worker did. */
    __u64 heard;
    __u64 spoke[2]; /* at the keeper: when each machine was last heard */
    __u32 asks;     /* no side goes on without the other before it is settled which */
    __u32 wants;    /* at the keeper: it would */
    /* While the standby is made the same again, and when it then has to take
     * over as it was: the pair that it was the standby of until then. */
    __u64 before;
};

/* The keeper's daemon says five times a second that it is there, and its
 * programs do when they are asked. */
#define KEEPER_SILENT (3 * NSEC / 2)
/* And the active machine's says so as long as it hears that. */
#define OTHER_SILENT (250 * 1000000ULL)

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1024);
    __type(key, struct moving_key);
    __type(value, struct pair);
} pairs SEC(".maps");

/* Addresses and ports as they lie in a packet. */
struct flow_key {
    __u64 network;
    __u32 address; /* the one that moves */
    __u32 client;
    __u16 port;
    __u16 client_port;
    __u32 machine; /* in `skew`; 0 in `flows` */
};

#define SKEW_OVER 1  /* the machine has ended or reset the connection */
#define SKEW_GOT 4 /* `got` says something */
#define SKEW_SHOWN 2 /* `stamp` says something */
#define SKEW_COPIED 8 /* those of the machine it was copied from: until it is heard itself */

#define SKEW_LOST 16 /* it differed from the one that died on it: the client is told that it is over */

/* What to add to a machine's numbers to have the client's. */
struct skew {
    __u32 seq;
    __u32 clock;
    __u32 sent;  /* the end of what it has sent, in the client's numbers */
    __u32 stamp; /* the last time it showed the client */
    __u32 is;
    __u64 seen;
    __u32 got; /* how far the client has said it has all */
    __u32 made; /* the pair, by the end of when it was made, for whose standby they were copied */
};

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, MOST_FLOWS);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __type(key, struct flow_key);
    __type(value, struct skew);
} skews SEC(".maps");

#define SIDE_KNOWN 1  /* it has been heard on this connection */
#define SIDE_OPENS 2  /* it has answered the SYN */
#define SIDE_ENDS 4   /* it has sent its last byte */
#define SIDE_BREAKS 8 /* it has reset the connection */
#define SIDE_GOES_ON 16 /* it has said something after its SYN: it has the client's answer to that */

/* A running sum of all a machine has said, in blocks at places both agree on. */
struct said {
    __u32 at;    /* summed up to here */
    __u32 from;  /* where this block's sum began */
    __u32 cell;
    __u32 mix;
    __u32 begun;
};

/* The last a machine has said on a connection, from `low` to `end`, each byte at
 * its place in the client's numbers. The sums need a whole block, and what two
 * machines say in little is to be compared as well. */
struct tail {
    __u32 low;
    __u32 end;
    __u8 bytes[TAIL + CHUNK];
};

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 2 * MOST_FLOWS);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __type(key, struct flow_key);
    __type(value, struct tail);
} tails SEC(".maps");

/* One that has taken over and has not yet said all that the client heard from
 * the dead one: whose tail that is to be compared with. */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, MOST_FLOWS);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __type(key, struct flow_key);
    __type(value, __u32);
} owed SEC(".maps");

struct side {
    __u32 is;
    __u32 sent; /* the end of what it has sent */
    __u32 got;  /* what it has confirmed */
    __u32 start;
    __u32 stamp;
    __u32 window;
    __u32 end; /* the place of its FIN */
    __u32 tries;
    __u64 since; /* the first of them */
    __u64 tried; /* the last */
    __u64 stamped;
    __u64 ended;
    struct said said;
    __u64 ring[RING]; /* a block's number, and its sum */
};

#define FLOW_OPENED 1 /* it began while there was a pair */
#define FLOW_APART 2  /* the two differ: it is the active one's alone */
#define FLOW_CLIENT 4 /* the client has been heard */
#define FLOW_OVER 8
#define FLOW_TOLD 16 /* `confirmed` says something */
#define FLOW_GOT 32  /* `client_got` does: a SYN confirms nothing */
#define FLOW_GIVEN 64  /* `given` does */
#define FLOW_SHOWN 128 /* `shown` does */
#define FLOW_DIFFERED 256 /* the standby as it was before it is made the same again differs */
#define FLOW_FELL 512 /* the standby's `got` is from the pair before */
#define FLOW_NUMBERED 1024 /* and its `start` and `sent` are what the active one's numbers were at its end */

struct flow {
    struct bpf_spin_lock lock;
    __u32 is;
    __u64 made;
    __u64 seen;
    __u64 behind; /* since when the standby has not said more than the active one had */
    __u32 client_sent;
    __u32 client_got;
    __u32 client_window;
    __u32 client_stamp;
    __u32 confirmed; /* what the client was told has arrived */
    __u32 told;      /* what the standby was told has arrived */
    __u32 opened;    /* the end of the client's SYN */
    __u32 whose;     /* of the two, whose it is when they differ */
    __u32 window;    /* how much more the client was last told it may send */
    __u32 given;     /* the end of what the client was given */
    __u32 shown;     /* the last time it was shown */
    struct side side[2];
};

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, MOST_FLOWS);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __type(key, struct flow_key);
    __type(value, struct flow);
} flows SEC(".maps");

#define MOST_HEAD 60
#define MOST_BLOCKS 4

/* A TCP segment, taken apart. */
struct segment {
    struct flow_key key;
    __u32 seq, end, ack;
    __u32 stamp, echo;
    __u32 length; /* of its payload */
    __u32 head;   /* of its TCP header */
    __u32 at;     /* its TCP header, from the start of the packet */
    __u16 window;
    __u16 flags;
    __u8 stamps_at; /* 0 when it has none */
    __u8 sack_at, sack_length;
    __u32 blocks[2 * MOST_BLOCKS]; /* what it says it has beyond a gap */
};

#define TCP_FIN 1
#define TCP_SYN 2
#define TCP_RST 4
#define TCP_PSH 8
#define TCP_ACK 16

struct bare {
    __u32 from, to;
    __be16 from_port, to_port;
    __u32 seq, ack, stamp, echo;
    __u16 window;
    __u8 flags;
    __u8 stamps;
};

struct made {
    struct iphdr ip;
    __be16 from_port, to_port;
    __be32 seq, ack;
    __u8 length, flags;
    __be16 window, sum, urgent;
    __u8 options[4];
    __be32 stamp, echo;
} __attribute__((packed));

/* A service whose every connection has something random in it, as with TLS, is
 * one whose new connections can have no standby. To find that out costs each a
 * fifth of a second, so it is remembered for as long as there is the pair. */
struct service {
    __u64 network;
    __u32 address;
    __u32 port;
};

struct service_is {
    __u64 made;
    __u32 opened;
    __u32 apart;
    __u32 passed; /* opened without asking the standby */
    __u32 unused;
};

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 1024);
    __type(key, struct service);
    __type(value, struct service_is);
} services SEC(".maps");

#define PASSED_IN 32 /* one of so many is tried again */

/* One a processor: too large for the stack. */
struct room {
    struct {
        __u32 add, limit, to, kept, count;
    } sacks;
    /* What `from_pair` finds out, `decide` decides, and `say_pair` sends. One after
     * the other: within one another the kernel has too little stack for them. */
    struct {
        __u64 network;
        __u32 address, client, target, machine;
        __u32 what, confirm, window, shown, other_got;
        __u32 active, bare_ack, summed, differs;
    } saying;
    struct flow_key tail_key;
    struct tail tail; /* a new one: always empty */
    struct flow_key speaker;
    struct bpf_tunnel_key tunnel;
    struct {
        __u32 my_start, my_stamp, other_start, other_stamp;
    } opening;
    struct service service;
    struct service_is service_is;
    struct flow_key own, apart;
    struct segment segment;
    __u8 now[64];  /* the TCP header as it is in the packet */
    __u8 want[64]; /* and as it is to be */
    __u8 piece[CELL + 8];
    struct said said;
    __u32 sums[MOST_SUMS];
    __u32 sums_at[MOST_SUMS];
    __u32 sum_count;
    struct bare bare, self;
    __u8 made[sizeof(struct made)] __attribute__((aligned(4)));
    __u8 ip[sizeof(struct iphdr)] __attribute__((aligned(4)));
    struct skew speaking, standing;
    __u8 blank[sizeof(struct flow)] __attribute__((aligned(8)));
};

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct room);
} rooms SEC(".maps");

#define GIVE_UP 1
#define IS_DEAD 2

/* Something is sent again because this side, which last spoke at `spoke`, has
 * not answered it: is it to be given up? */
static __always_inline int silent(struct side *side, __u64 clock, __u64 spoke, int opens) {
    if (!side->tries)
        side->since = clock;
    if (!side->tries || clock - side->tried > TRIES_APART) {
        side->tries++;
        side->tried = clock;
    }
    int dead = (__s64)(clock - spoke) > (__s64)UNHEARD;
    if (opens)
        return dead || clock - side->since >= OPENS_AFTER ? IS_DEAD : 0;
    if (side->tries < (dead ? TRIES_DEAD : TRIES_ALIVE) ||
        clock - side->since < (dead ? DEAD_AFTER : ALIVE_AFTER))
        return 0;
    return dead ? IS_DEAD : GIVE_UP;
}

static __always_inline struct pair *pair_of(__u64 network, __u32 address) {
    struct moving_key key = {.network = network, .address = address};
    return bpf_map_lookup_elem(&pairs, &key);
}

static __always_inline struct room *the_room(void) {
    __u32 zero = 0;
    return bpf_map_lookup_elem(&rooms, &zero);
}

/* Whether the pair is to be asked, seen from this worker. */
static __always_inline int pair_stands(struct pair *pair, __u32 here) {
    if (pair->keeper == here)
        return 1;
    if (pair->lost)
        return 0;
    /* What is given to a silent keeper is lost, and so nothing is said that
     * the other side does not know of. The daemon ends this. */
    if (pair->asks && (pair->mode == PAIR_LIVE || pair->before))
        return 1;
    if ((__s64)(bpf_ktime_get_ns() - pair->heard) < (__s64)KEEPER_SILENT)
        return 1;
    pair->lost = 1;
    return 0;
}

/* A place in a header, which the verifier is to see stays in it. */
static __always_inline __u32 within(__u32 at) {
    barrier_var(at);
    at &= 63;
    barrier_var(at);
    return at;
}

static __always_inline __u32 word_in(const __u8 *head, __u32 at) {
    return (__u32)head[within(at)] << 24 | (__u32)head[within(at + 1)] << 16 |
           (__u32)head[within(at + 2)] << 8 | head[within(at + 3)];
}

struct options {
    struct room *room;
    __u32 at, head;
};

static long one_option(__u32 i, struct options *walk) {
    struct room *room = walk->room;
    struct segment *is = &room->segment;
    __u32 at = walk->at;
    if (at + 1 >= walk->head)
        return 1;
    __u8 kind = room->now[within(at)], length = room->now[within(at + 1)];
    if (kind == 0)
        return 1;
    if (kind == 1) {
        walk->at = at + 1;
        return 0;
    }
    if (length < 2 || at + length > walk->head)
        return 1;
    if (kind == 8 && length == 10) {
        is->stamps_at = at;
        is->stamp = word_in(room->now, at + 2);
        is->echo = word_in(room->now, at + 6);
    } else if (kind == 5) {
        is->sack_at = at;
        is->sack_length = length;
        for (__u32 n = 0; n < 2 * MOST_BLOCKS; n++)
            is->blocks[n] = 6 + 4 * n <= length ? word_in(room->now, at + 2 + 4 * n) : 0;
    }
    walk->at = at + length;
    return 0;
}

/* Reads the header in `now`. As this is not static the kernel looks at it once,
 * and not for every way that leads here, of which it would give up. */
__noinline int read_header(void) {
    struct room *room = the_room();
    if (!room)
        return 0;
    struct segment *is = &room->segment;
    __be32 value;
    __builtin_memcpy(&value, room->now + 4, 4);
    is->seq = bpf_ntohl(value);
    __builtin_memcpy(&value, room->now + 8, 4);
    is->ack = bpf_ntohl(value);
    is->flags = room->now[13];
    is->window = (__u16)room->now[14] << 8 | room->now[15];
    is->end = is->seq + is->length + !!(is->flags & TCP_SYN) + !!(is->flags & TCP_FIN);
    is->stamps_at = is->sack_at = is->sack_length = 0;
    is->stamp = is->echo = 0;
    struct options options = {.room = room, .at = 20, .head = is->head};
    if (is->head > 20)
        bpf_loop(40, one_option, &options, 0);
    __builtin_memcpy(room->want, room->now, sizeof(room->want));
    return 0;
}

/* Takes the TCP header at `at` apart. 0 when it is one. */
static __noinline int take_apart(struct __sk_buff *skb, __u32 at, __u32 whole) {
    struct room *room = the_room();
    if (!room)
        return -1;
    __builtin_memset(room->now, 0, sizeof(room->now));
    if (bpf_skb_load_bytes(skb, at, room->now, 20))
        return -1;
    __u32 head = (room->now[12] >> 4) * 4;
    if (head < 20 || head > MOST_HEAD || at + head > whole)
        return -1;
    if (head > 20 && bpf_skb_load_bytes(skb, at + 20, room->now + 20, head - 20))
        return -1;
    room->segment.at = at;
    room->segment.head = head;
    room->segment.length = whole - at - head;
    read_header();
    return 0;
}

/* ---- changing a header that stays ---- */

static __always_inline void want_word(struct room *room, __u32 at, __u32 value) {
    room->want[within(at)] = value >> 24;
    room->want[within(at + 1)] = value >> 16;
    room->want[within(at + 2)] = value >> 8;
    room->want[within(at + 3)] = value;
}

static __always_inline void want_stamps(struct room *room, __u32 stamp, __u32 echo) {
    __u32 at = room->segment.stamps_at;
    if (at < 20 || at > 50)
        return;
    want_word(room, at + 2, stamp);
    want_word(room, at + 6, echo);
}

/* What a machine says it has beyond a gap, or a client: `add` to its numbers.
 * With `limit`, no more is said than that the other machine has too, which has
 * all up to `to`; and nothing of what came twice, as both are sent what one of
 * them has lost, and the client would take it for haste of its own.
 * This is for one block, the `n`th. As it is not static the kernel looks at it
 * once, and not for every way to it. */
__noinline int want_block(__u32 n) {
    struct room *room = the_room();
    if (!room)
        return 0;
    __u32 at = room->segment.sack_at, kept = room->sacks.kept;
    if (n >= room->sacks.count || kept >= MOST_BLOCKS || at < 20 || at > MOST_HEAD)
        return 0;
    n &= MOST_BLOCKS - 1;
    barrier_var(n);
    n &= MOST_BLOCKS - 1;
    __u32 from = room->segment.blocks[2 * n], end = room->segment.blocks[2 * n + 1];
    if (room->sacks.limit) {
        if (SEQ_AFTER(end, room->sacks.to))
            end = room->sacks.to;
        if (SEQ_AFTER(room->segment.ack, from) || !SEQ_AFTER(end, from))
            return 0;
    }
    want_word(room, at + 2 + 8 * kept, from + room->sacks.add);
    want_word(room, at + 6 + 8 * kept, end + room->sacks.add);
    room->sacks.kept = kept + 1;
    return 0;
}

/* The rest of the option says nothing. */
__noinline int want_no_block(__u32 n) {
    struct room *room = the_room();
    if (!room)
        return 0;
    __u32 at = room->segment.sack_at, kept = room->sacks.kept;
    if (n >= room->sacks.count || at < 20 || at > MOST_HEAD)
        return 0;
    room->want[within(at)] = kept ? 5 : 1;
    room->want[within(at + 1)] = kept ? 2 + 8 * kept : 1;
    if (n >= kept) {
        want_word(room, at + 2 + 8 * n, 0x01010101);
        want_word(room, at + 6 + 8 * n, 0x01010101);
    }
    return 0;
}

static __always_inline void want_blocks(struct room *room, __u32 add, __u32 limit, __u32 to) {
    __u32 count = ((__u32)room->segment.sack_length - 2) / 8;
    room->sacks.count = count <= MOST_BLOCKS && room->segment.sack_at + 2 + 8 * count <= MOST_HEAD ? count : 0;
    room->sacks.add = add;
    room->sacks.limit = limit;
    room->sacks.to = to;
    room->sacks.kept = 0;
    /* With nothing to decide here, there is one way through it to be looked at. */
    want_block(0);
    want_block(1);
    want_block(2);
    want_block(3);
    want_no_block(0);
    want_no_block(1);
    want_no_block(2);
    want_no_block(3);
}

/* Puts the header that is wanted into the packet. */
static __noinline int put_wanted(struct __sk_buff *skb) {
    struct room *room = the_room();
    if (!room)
        return -1;
    __u32 at = room->segment.at, head = room->segment.head;
    if (at > 200 || head < 20 || head > MOST_HEAD)
        return -1;
    /* The sum is changed by what differs, and the packet's own is kept. */
    __builtin_memcpy(room->want + 16, room->now + 16, 2);
    __s64 differs = bpf_csum_diff((void *)room->now, MOST_HEAD, (void *)room->want, MOST_HEAD, 0);
    if (differs < 0)
        return -1;
    if (bpf_skb_store_bytes(skb, at, room->want, head, BPF_F_RECOMPUTE_CSUM))
        return -1;
    if (differs && bpf_l4_csum_replace(skb, at + 16, 0, differs, 0))
        return -1;
    __builtin_memcpy(room->now, room->want, sizeof(room->now));
    return bpf_skb_load_bytes(skb, at + 16, room->now + 16, 2);
}

/* ---- a packet that is a header alone ---- */


static __always_inline __u16 fold(__u64 sum) {
    sum = (sum & 0xffffffff) + (sum >> 32);
    sum = (sum & 0xffff) + (sum >> 16);
    sum = (sum & 0xffff) + (sum >> 16);
    sum = (sum & 0xffff) + (sum >> 16);
    return sum;
}

static __always_inline __u64 pseudo(__u32 from, __u32 to, __u32 length) {
    return (__u64)from + to + bpf_htons(IPPROTO_TCP) + bpf_htons(length);
}

/* Makes the packet at hand, a TCP one, into the one in the room: `bare`, or `self`. */
static __noinline int make_bare(struct __sk_buff *skb, __u32 own) {
    struct room *room = the_room();
    __be16 sum;
    if (!room)
        return -1;
    struct bare *is = own ? &room->self : &room->bare;
    struct iphdr *ip = (void *)room->ip;
    if (bpf_skb_load_bytes(skb, ETH_HLEN, ip, sizeof(*ip)) || ip->ihl != 5 ||
        bpf_skb_load_bytes(skb, ETH_HLEN + 20 + 16, &sum, 2))
        return -1;
    /* A machine leaves the sum to the card, and has only the addresses' part
     * there. Then the new one is to have no more either. */
    int left_open = sum == fold(pseudo(ip->saddr, ip->daddr, bpf_ntohs(ip->tot_len) - 20));
    __u32 head = is->stamps ? 32 : 20;
    struct made *made = (void *)room->made;
    __builtin_memset(made, 0, sizeof(*made));
    made->ip.version = 4;
    made->ip.ihl = 5;
    made->ip.tot_len = bpf_htons(20 + head);
    made->ip.frag_off = bpf_htons(0x4000);
    made->ip.ttl = 64;
    made->ip.protocol = IPPROTO_TCP;
    made->ip.saddr = is->from;
    made->ip.daddr = is->to;
    made->from_port = is->from_port;
    made->to_port = is->to_port;
    made->seq = bpf_htonl(is->seq);
    made->ack = bpf_htonl(is->ack);
    made->length = head / 4 << 4;
    made->flags = is->flags;
    made->window = bpf_htons(is->window);
    if (is->stamps) {
        made->options[0] = made->options[1] = 1;
        made->options[2] = 8;
        made->options[3] = 10;
        made->stamp = bpf_htonl(is->stamp);
        made->echo = bpf_htonl(is->echo);
    }
    made->ip.check = ~fold(bpf_csum_diff(0, 0, (void *)made, 20, 0));
    __u64 all = pseudo(is->from, is->to, head);
    made->sum = left_open ? fold(all)
                         : (__u16)~fold(all + (__u32)bpf_csum_diff(0, 0, (void *)made + 20, 32, 0));
    if (bpf_skb_change_tail(skb, ETH_HLEN + 20 + head, 0))
        return -1;
    if (is->stamps)
        return bpf_skb_store_bytes(skb, ETH_HLEN, made, 52, 0);
    return bpf_skb_store_bytes(skb, ETH_HLEN, made, 40, 0);
}

/* ---- comparing what the two say ---- */

struct summing {
    struct __sk_buff *skb;
    struct room *room;
    __u32 end;
    __u32 seq; /* of the payload's first byte */
    __u32 at;  /* where that lies */
    __u32 failed;
};

static __always_inline __u32 sum_add(__u32 a, __u32 b) {
    __u32 sum = a + b;
    return sum + (sum < b);
}

static long sum_one(__u32 i, struct summing *is) {
    struct said *said = &is->room->said;
    __u32 left = is->end - said->at;
    if ((__s32)left <= 0)
        return 1;
    __u32 take = CELL - (said->at & (CELL - 1));
    if (take > left)
        take = left;
    __u32 odd = said->at & 1;
    if (take < 1 || take > CELL)
        return 1;
    __u8 *piece = is->room->piece;
    piece[0] = 0;
    if (bpf_skb_load_bytes(is->skb, is->at + (said->at - is->seq), piece + odd, take)) {
        is->failed = 1;
        return 1;
    }
    __u32 all = take + odd;
    if (all > CELL + 1)
        return 1;
    piece[all] = piece[all + 1] = piece[all + 2] = piece[all + 3] = 0;
    __u32 whole = (all + 3) & 0x3fc;
    if (whole > CELL + 4)
        return 1;
    __s64 sum = bpf_csum_diff(0, 0, (void *)piece, whole, 0);
    said->cell = sum_add(said->cell, (__u32)sum);
    said->at += take;
    if (said->at & (CELL - 1))
        return 0;
    __u16 cell = fold(said->cell);
    said->mix = (said->mix + (cell == 0xffff ? 0 : cell) + 1) * 0x9e3779b1;
    said->cell = 0;
    if (said->at & (BLOCK - 1))
        return 0;
    __u32 n = is->room->sum_count;
    if (n < MOST_SUMS) {
        is->room->sums_at[n] = said->at / BLOCK - 1;
        /* One that was not summed from its start says nothing. */
        is->room->sums[n] = said->from == said->at - BLOCK ? said->mix | 1 : 0;
        is->room->sum_count = n + 1;
    }
    said->mix = 0;
    said->from = said->at;
    return 0;
}

/* Sums what is new in the segment at hand, into the room. */
static __noinline int sum_segment(struct __sk_buff *skb, __u32 seq) {
    struct room *room = the_room();
    if (!room)
        return 0;
    room->sum_count = 0;
    struct segment *segment = &room->segment;
    if (!segment->length || segment->length > 65535)
        return 0;
    if (!room->said.begun || SEQ_AFTER(seq, room->said.at)) {
        /* The first that is heard, or something was missed: from here on. */
        room->said.at = room->said.from = seq;
        room->said.cell = room->said.mix = 0;
        room->said.begun = 1;
    }
    struct summing is = {
        .skb = skb, .room = room, .seq = seq, .end = seq + segment->length,
        .at = segment->at + segment->head,
    };
    if (SEQ_AFTER(is.end, room->said.at))
        bpf_loop(65536 / CELL + 2, sum_one, &is, 0);
    return !is.failed;
}

/* Under the flow's lock: notes the sums, and says whether the two differ. */
static __always_inline int differs(struct room *room, struct side *mine, struct side *other) {
    int apart = 0;
    for (__u32 i = 0; i < MOST_SUMS; i++) {
        if (i >= room->sum_count)
            break;
        __u32 block = room->sums_at[i], sum = room->sums[i];
        mine->ring[block % RING] = (__u64)block << 32 | sum;
        __u64 theirs = other->ring[block % RING];
        if (sum && (__u32)theirs && theirs >> 32 == block && (__u32)theirs != sum)
            apart = 1;
    }
    if (!mine->said.begun || SEQ_AFTER(room->said.at, mine->said.at))
        mine->said = room->said;
    if (mine->said.begun && other->said.begun && mine->said.at == other->said.at &&
        mine->said.from == other->said.from) {
        __u16 a = fold(mine->said.cell), b = fold(other->said.cell);
        if (mine->said.mix != other->said.mix || (a % 0xffff) != (b % 0xffff))
            apart = 1;
    }
    return apart;
}

struct noting {
    struct __sk_buff *skb;
    struct room *room;
    struct tail *tail;
    __u32 at, end;
    __u32 lies; /* where the byte `at` does, in the packet */
    __u32 result;
};

/* In this order, for the processor that reads it at the same time. */
static __always_inline void set_now(__u32 *at, __u32 value) {
    barrier();
    *(volatile __u32 *)at = value;
    barrier();
}

static __always_inline __u32 next_chunk(struct noting *is) {
    __u32 left = is->end - is->at, take = CHUNK - (is->at & (CHUNK - 1));
    if ((__s32)left <= 0)
        return 0;
    return take < left ? take : left;
}

static long keep_chunk(__u32 i, struct noting *is) {
    __u32 take = next_chunk(is), place = is->at & (TAIL - 1);
    if (take < 1 || take > CHUNK)
        return 1;
    if (bpf_skb_load_bytes(is->skb, is->lies, &is->tail->bytes[place], take)) {
        is->result = 1;
        return 1;
    }
    is->at += take;
    is->lies += take;
    return 0;
}

static long compare_chunk(__u32 i, struct noting *is) {
    __u32 take = next_chunk(is), place = is->at & (TAIL - 1);
    if (take < 1 || take > CHUNK)
        return 1;
    __u8 *piece = is->room->piece;
    if (bpf_skb_load_bytes(is->skb, is->lies, piece, take))
        return 1;
    for (__u32 k = 0; k < CHUNK; k++) {
        if (k >= take)
            break;
        if (piece[k] != is->tail->bytes[place + k]) {
            is->result = 1;
            return 1;
        }
    }
    is->at += take;
    is->lies += take;
    return 0;
}

/* Whether the segment at hand has a byte that is not the one that the other
 * machine has said in that place. */
static __noinline int tells_other(struct __sk_buff *skb, __u32 machine) {
    struct room *room = the_room();
    if (!room)
        return 0;
    struct segment *is = &room->segment;
    room->tail_key = is->key;
    room->tail_key.machine = machine;
    struct tail *theirs = bpf_map_lookup_elem(&tails, &room->tail_key);
    if (!theirs || is->length < 1 || is->length > 65535)
        return 0;
    __u32 from = SEQ_MOST(is->seq, theirs->low), end = SEQ_LEAST(is->seq + is->length, theirs->end);
    if (!SEQ_AFTER(end, from) || end - from > TAIL)
        return 0;
    struct noting noting = {
        .skb = skb, .room = room, .tail = theirs, .at = from, .end = end,
        .lies = is->at + is->head + (from - is->seq),
    };
    bpf_loop(TAIL / CHUNK + 1, compare_chunk, &noting, 0);
    /* Unless that was written over in the meantime. */
    return noting.result && !SEQ_AFTER(*(volatile __u32 *)&theirs->low, from);
}

/* Keeps what is new in the segment at hand as the last its machine has said. */
static __noinline int keep_tail(struct __sk_buff *skb, __u32 machine) {
    struct room *room = the_room();
    if (!room)
        return 0;
    struct segment *is = &room->segment;
    if (is->length < 1 || is->length > 65535)
        return 0;
    room->tail_key = is->key;
    room->tail_key.machine = machine;
    struct tail *mine = bpf_map_lookup_elem(&tails, &room->tail_key);
    if (!mine) {
        room->tail.low = room->tail.end = is->seq;
        bpf_map_update_elem(&tails, &room->tail_key, &room->tail, BPF_NOEXIST);
        mine = bpf_map_lookup_elem(&tails, &room->tail_key);
        if (!mine)
            return 0;
    }
    __u32 end = is->seq + is->length;
    if (SEQ_AFTER(is->seq, mine->end)) {
        /* Something was missed. */
        set_now(&mine->low, is->seq);
        mine->end = is->seq;
    }
    if (!SEQ_AFTER(end, mine->end))
        return 0;
    __u32 from = SEQ_MOST(mine->end, end - TAIL);
    if (SEQ_AFTER(end - TAIL, mine->low))
        set_now(&mine->low, end - TAIL);
    struct noting noting = {
        .skb = skb, .room = room, .tail = mine, .at = from, .end = end,
        .lies = is->at + is->head + (from - is->seq),
    };
    bpf_loop(TAIL / CHUNK + 1, keep_chunk, &noting, 0);
    if (noting.result)
        set_now(&mine->low, end);
    set_now(&mine->end, end);
    return 0;
}

/* The client has heard something else from the machine that died. It is told
 * that this connection is over, at the byte it waits for. */
static __always_inline void break_it(struct room *room, __u32 seq) {
    want_word(room, 4, seq);
    room->want[13] = TCP_RST | TCP_ACK;
}

/* Whether one that has taken over says something else than the dead one had. */
static __noinline int owes_other(struct __sk_buff *skb, __u32 machine) {
    struct room *room = the_room();
    if (!room)
        return 0;
    struct segment *is = &room->segment;
    room->own = is->key;
    room->own.machine = machine;
    __u32 *whose = bpf_map_lookup_elem(&owed, &room->own);
    if (!whose || is->length < 1)
        return 0;
    if (tells_other(skb, *whose))
        return 1;
    struct tail *theirs = bpf_map_lookup_elem(&tails, &room->tail_key);
    if (!theirs || !SEQ_AFTER(theirs->end, is->seq + is->length)) {
        bpf_map_delete_elem(&tails, &room->tail_key);
        bpf_map_delete_elem(&owed, &room->own);
    }
    return 0;
}

/* ---- the machines' own numbers ---- */

/* What a machine with a skew is given: the client's numbers made its own. */
static __always_inline void as_its_own(struct room *room, struct skew *skew) {
    struct segment *is = &room->segment;
    __u32 ack = SEQ_LEAST(is->ack, skew->sent);
    want_word(room, 4, is->seq);
    if (is->flags & TCP_ACK)
        want_word(room, 8, ack - skew->seq);
    if (is->stamps_at)
        want_stamps(room, is->stamp, is->echo - skew->clock);
    if (is->sack_at)
        want_blocks(room, -skew->seq, 0, 0);
}

/* Remembers how far the client has come: with a machine that has taken over that
 * may be further than the machine is. */
static __always_inline void hears(struct skew *skew, struct segment *is) {
    if ((is->flags & (TCP_ACK | TCP_SYN)) != TCP_ACK)
        return;
    if (!(skew->is & SKEW_GOT) || SEQ_AFTER(is->ack, skew->got))
        skew->got = is->ack;
    skew->is |= SKEW_GOT;
}

/* What it says: its numbers made the client's. With 1, `put_wanted` is still to
 * be called: not from here, as calls within calls have little stack. */
static __noinline int as_the_clients(struct __sk_buff *skb, __u32 machine) {
    struct room *room = the_room();
    if (!room)
        return -1;
    struct segment *is = &room->segment;
    room->speaker = is->key;
    room->speaker.machine = machine;
    struct skew *skew = bpf_map_lookup_elem(&skews, &room->speaker);
    if (!skew)
        return 0;
    is->seq += skew->seq;
    is->end += skew->seq;
    if (SEQ_AFTER(is->end, skew->sent))
        skew->sent = is->end;
    skew->seen = bpf_ktime_get_ns();
    if (is->flags & (TCP_FIN | TCP_RST))
        skew->is |= SKEW_OVER;
    /* The client does not look at what is said from a place it is past, not even
     * at what has arrived. It would send that again without end. */
    if (is->end == is->seq && skew->is & SKEW_GOT && SEQ_AFTER(skew->got, is->seq))
        want_word(room, 4, skew->got);
    else
        want_word(room, 4, is->seq);
    if (is->stamps_at) {
        __u32 stamp = is->stamp + skew->clock;
        /* Time does not go back for the client. */
        if (skew->is & SKEW_SHOWN && SEQ_AFTER(skew->stamp, stamp))
            stamp = skew->stamp;
        skew->is |= SKEW_SHOWN;
        skew->stamp = is->stamp = stamp;
        want_stamps(room, stamp, is->echo);
    }
    return 1;
}

/* ---- places ---- */

/* The tunnel's other end is told by the packet's first two bytes what it is.
 * With 02:00 it is for whom its address names. */
#define MARK_ACTIVE 0x11 /* from the active machine, for the standby's worker: and its skew */
#define MARK_GIVEN 0x12  /* for the active machine, after the standby's worker has seen it */

#define MARK_KEEPER 0x13 /* for an address with a pair: for the standby's worker, and no further */

static __always_inline int mark(struct __sk_buff *skb, __u8 what, __u32 with) {
    __u8 to[6] = {2, what};
    __builtin_memcpy(to + 2, &with, 4);
    return bpf_skb_store_bytes(skb, 0, to, sizeof(to), 0);
}

/* Sends a clone of the packet to a machine of the network, here or elsewhere. */
static __noinline int send_clone(struct __sk_buff *skb, __u64 network, __u32 address, __u32 what) {
    struct virtax_net *net = bpf_map_lookup_elem(&virtax_nets, &address);
    struct virtax_config *is = config();
    if (!net || !is || net->network != network)
        return -1;
    if (net->kind == PLACE_HERE) {
        __u32 tap = net->place;
        __u8 to[12];
        hardware(to, address);
        hardware(to + 6, is->gateway);
        if (bpf_skb_store_bytes(skb, 0, to, sizeof(to), 0))
            return -1;
        return bpf_clone_redirect(skb, tap, 0);
    }
    __u32 out = tunnel();
    struct room *room = the_room();
    if (!out || !room || mark(skb, what, 0))
        return -1;
    __builtin_memset(&room->tunnel, 0, sizeof(room->tunnel));
    room->tunnel.tunnel_id = 1;
    room->tunnel.remote_ipv4 = bpf_ntohl(net->place);
    room->tunnel.local_ipv4 = bpf_ntohl(is->underlay);
    room->tunnel.tunnel_ttl = 64;
    if (bpf_skb_set_tunnel_key(skb, &room->tunnel, sizeof(room->tunnel), BPF_F_ZERO_CSUM_TX))
        return -1;
    return bpf_clone_redirect(skb, out, 0);
}

/* Sends the packet to the worker that keeps the pair. */
static __always_inline int to_keeper(struct __sk_buff *skb, struct pair *pair, __u32 here, __u8 what,
                                     __u32 with) {
    __u32 out = tunnel();
    if (!out || mark(skb, what, with) || name_worker(skb, pair->keeper, here))
        return TC_ACT_SHOT;
    return bpf_redirect(out, 0);
}

/* For what crosses the tunnel, the machine it is from. */
static __always_inline int from_machine(struct __sk_buff *skb, __u32 machine) {
    __u8 from[6];
    hardware(from, machine);
    return bpf_skb_store_bytes(skb, 6, from, sizeof(from), 0);
}

static __always_inline void tell_pair(__u32 kind, struct flow_key *key, __u32 machine, __u32 before) {
    tell(kind, key->network, 0, machine, key->address, before);
}

static __always_inline struct service_is *service_of(struct room *room, struct flow_key *of, __u64 made) {
    struct service *key = &room->service;
    __builtin_memset(key, 0, sizeof(*key));
    key->network = of->network;
    key->address = of->address;
    key->port = of->port;
    struct service_is *is = bpf_map_lookup_elem(&services, key);
    if (is && is->made == made)
        return is;
    __builtin_memset(&room->service_is, 0, sizeof(room->service_is));
    room->service_is.made = made;
    bpf_map_update_elem(&services, key, &room->service_is, BPF_ANY);
    return bpf_map_lookup_elem(&services, key);
}

/* Whether a new connection to it is not even tried with the standby. */
static __always_inline int never_agrees(struct room *room, struct flow_key *of, __u64 made) {
    struct service_is *is = service_of(room, of, made);
    if (!is)
        return 0;
    if (is->apart >= 2 && is->apart * 2 >= is->opened && ++is->passed % PASSED_IN)
        return 1;
    is->opened++;
    return 0;
}

/* The active one is not to be waited for any more: the other one speaks. */
static __always_inline int leave(struct pair *pair, struct flow_key *key, __u32 active) {
    if (pair->mode != PAIR_LIVE || pair->active != active)
        return 1;
    /* It is the machine that has died when its worker is there. When that is
     * silent as well, it may be the way to it, and both live. */
    if (pair->asks && !is_here(key->network, pair->machine[active & 1]) &&
        (__s64)(bpf_ktime_get_ns() - pair->heard) > (__s64)OTHER_SILENT) {
        if (!pair->wants) {
            pair->wants = 1;
            tell_pair(EVENT_ASKS, key, pair->machine[!active], pair->machine[active & 1]);
        }
        return 0;
    }
    pair->active = !active;
    pair->mode = PAIR_ALONE;
    tell_pair(EVENT_TOOK_OVER, key, pair->machine[!active], pair->machine[active & 1]);
    return 1;
}

/* The standby is not to be waited for any more. */
static __always_inline void drop_standby(struct pair *pair, struct flow_key *key, __u32 active) {
    if (pair->mode != PAIR_LIVE || pair->active != active)
        return;
    pair->mode = PAIR_ALONE;
    tell_pair(EVENT_STANDBY_LOST, key, pair->machine[!active], 0);
}

/* On this connection the two are not the same: it goes on without a standby. */
static __always_inline void now_apart(struct room *room, struct pair *pair, struct flow_key *of, __u32 active) {
    room->apart = *of;
    room->apart.machine = pair->machine[!active];
    bpf_map_delete_elem(&skews, &room->apart);
    struct service_is *service = service_of(room, of, pair->made);
    if (service)
        service->apart++;
    tell_pair(EVENT_APART, of, of->client, 0);
}

static __always_inline struct flow *new_flow(struct room *room, struct flow_key *key, __u64 made,
                                             __u32 is, __u32 opened) {
    struct flow *blank = (void *)room->blank;
    __builtin_memset(room->blank, 0, sizeof(room->blank));
    blank->made = made;
    blank->seen = bpf_ktime_get_ns();
    blank->is = is;
    blank->opened = opened;
    bpf_map_update_elem(&flows, key, room->blank, BPF_ANY);
    return bpf_map_lookup_elem(&flows, key);
}

static __always_inline struct flow *flow_of(struct room *room, struct flow_key *key, struct pair *pair,
                                            int make) {
    struct flow *flow = bpf_map_lookup_elem(&flows, key);
    if (flow && flow->made == pair->made)
        return flow;
    if (!make)
        return 0;
    __u32 is = 0, got = 0, start = 0, sent = 0;
    if (flow && pair->before && flow->made == pair->before) {
        /* The standby may yet have to take over as it was then. */
        if (flow->is & FLOW_APART) {
            is = FLOW_DIFFERED;
        } else if (flow->side[1].is & SIDE_KNOWN) {
            is = FLOW_FELL;
            got = flow->side[1].got;
        }
        /* Or as the active one, before its worker has given it the numbers. */
        if (flow->side[0].is & SIDE_KNOWN) {
            is |= FLOW_NUMBERED;
            start = flow->is & FLOW_OPENED ? 0 : flow->side[0].start;
            sent = flow->side[0].sent;
        }
    }
    flow = new_flow(room, key, pair->made, is, 0);
    if (flow && is & FLOW_FELL)
        flow->side[1].got = got;
    if (flow && is & FLOW_NUMBERED) {
        flow->side[1].start = start;
        flow->side[1].sent = sent;
    }
    return flow;
}

/* Whether a connection was the other machine's alone, and not `mine`'s. */
static __always_inline int is_others(struct pair *pair, struct flow *flow, __u32 mine) {
    return (flow->is & FLOW_APART && flow->whose != mine) ||
           (flow->is & FLOW_DIFFERED && pair->before && pair->mode == PAIR_ALONE && mine);
}

/* ---- from the client ---- */

#define TO_ACTIVE 1
#define TO_STANDBY 2
#define ASK_STANDBY 4
#define NOW_LEAVE 8
#define NOW_DROP 16
#define NOW_ALONE 32 /* this connection has no standby any more */

/* A packet for an address that has a pair, on the standby's worker. */
static __noinline int to_pair(struct __sk_buff *skb, __u64 network, __u32 address, __u32 sender) {
    struct pair *pair = pair_of(network, address);
    struct room *room = the_room();
    struct iphdr *ip = room ? (void *)room->ip : 0;
    if (!pair || !room || !ip || bpf_skb_load_bytes(skb, ETH_HLEN, ip, sizeof(*ip)))
        return TC_ACT_SHOT;
    __u32 client = ip->saddr;
    __u32 active = pair->active & 1, mode = pair->mode;
    __u32 speaks = pair->machine[active], other = pair->machine[!active];
    __u32 whole = ETH_HLEN + bpf_ntohs(ip->tot_len);
    /* What is not TCP has no thread to lose: both get it, and one answers. */
    if (ip->protocol != IPPROTO_TCP || ip->ihl != 5 || (ip->frag_off & bpf_htons(0x3fff)) ||
        take_apart(skb, ETH_HLEN + 20, whole)) {
        if (mode == PAIR_LIVE)
            send_clone(skb, network, other, 0);
        from_machine(skb, sender);
        send_clone(skb, network, speaks, MARK_GIVEN);
        return TC_ACT_SHOT;
    }
    struct segment *is = &room->segment;
    __builtin_memset(&is->key, 0, sizeof(is->key));
    is->key.network = network;
    is->key.address = address;
    is->key.client = client;
    __builtin_memcpy(&is->key.port, room->now + 2, 2);
    __builtin_memcpy(&is->key.client_port, room->now, 2);

    int opens = (is->flags & (TCP_SYN | TCP_ACK)) == TCP_SYN;
    /* The standby that is being made would not have it. The client asks again. */
    if (opens && mode == PAIR_READY)
        return TC_ACT_SHOT;
    struct flow_key key = is->key;
    struct flow *flow = bpf_map_lookup_elem(&flows, &is->key);
    if (opens) {
        /* The same SYN once more, or a new connection. */
        if (!flow || flow->made != pair->made || !(flow->is & FLOW_OPENED) || flow->opened != is->end) {
            key.machine = pair->machine[0];
            bpf_map_delete_elem(&skews, &key);
            bpf_map_delete_elem(&tails, &key);
            key.machine = pair->machine[1];
            bpf_map_delete_elem(&skews, &key);
            bpf_map_delete_elem(&tails, &key);
            bpf_map_delete_elem(&owed, &key);
            int passed = mode == PAIR_LIVE && never_agrees(room, &is->key, pair->made);
            flow = new_flow(room, &is->key, pair->made, FLOW_OPENED | (passed ? FLOW_APART : 0), is->end);
            if (flow)
                flow->whose = active;
        }
    } else {
        flow = flow_of(room, &is->key, pair, 1);
    }
    __u64 clock = bpf_ktime_get_ns();
    __u32 what = TO_ACTIVE, ask = is->seq, heard = is->ack;
    key.machine = speaks;
    struct skew *own = bpf_map_lookup_elem(&skews, &key);
    int lost = own && own->is & SKEW_LOST;
    key.machine = other;
    struct skew *skew = bpf_map_lookup_elem(&skews, &key);
    if (lost || (flow && is_others(pair, flow, active))) {
        /* It was the other one's alone, and that one is gone. */
        room->bare = (struct bare){
            .from = address, .to = client, .from_port = is->key.port, .to_port = is->key.client_port,
            .seq = is->ack, .ack = is->end, .flags = TCP_RST | TCP_ACK,
        };
        __u32 at = holder_of(network, client);
        if (!(is->flags & TCP_RST) && !make_bare(skb, 0) && !from_machine(skb, speaks))
            send_clone(skb, network, at ? at : client, 0);
        return TC_ACT_SHOT;
    }
    if (flow) {
        struct side *a = &flow->side[active], *s = &flow->side[!active];
        __u64 spoke_a = pair->spoke[active], spoke_s = pair->spoke[!active];
        bpf_spin_lock(&flow->lock);
        flow->seen = clock;
        int again = flow->is & FLOW_CLIENT && is->end != is->seq && !SEQ_AFTER(is->end, flow->client_sent);
        if (!(flow->is & FLOW_CLIENT)) {
            flow->is |= FLOW_CLIENT;
            flow->client_sent = is->end;
            /* What came before this byte the client was told of, or it comes again. */
            if (!(flow->is & FLOW_OPENED) && !(s->is & SIDE_KNOWN) &&
                (!(a->is & SIDE_KNOWN || flow->is & FLOW_FELL) || SEQ_AFTER(s->got, is->seq)))
                s->got = is->seq;
        }
        if (SEQ_AFTER(is->end, flow->client_sent))
            flow->client_sent = is->end;
        if (is->flags & TCP_ACK) {
            if (!(flow->is & FLOW_GOT) || SEQ_AFTER(is->ack, flow->client_got))
                flow->client_got = is->ack;
            flow->is |= FLOW_GOT;
            flow->client_window = is->window;
            /* What it heard of the other one alone would be news to this one. */
            if (a->is & SIDE_KNOWN)
                heard = SEQ_LEAST(is->ack, a->sent);
        }
        if (is->stamps_at)
            flow->client_stamp = is->stamp;
        if (is->flags & TCP_RST)
            flow->is |= FLOW_OVER;
        if (mode == PAIR_LIVE && !(flow->is & FLOW_APART)) {
            if (opens || (skew && s->is & SIDE_KNOWN))
                what |= TO_STANDBY;
            else if (a->is & SIDE_KNOWN || flow->is & FLOW_OPENED)
                what |= ASK_STANDBY; /* before that `decide` does, once the active one is heard */
            ask = s->got;
            if (again) {
                /* It is sent again because one of them has not confirmed it. */
                int answered_a = a->is & (SIDE_KNOWN | SIDE_OPENS) && !SEQ_AFTER(is->end, a->got);
                int answered_s = s->is & (SIDE_KNOWN | SIDE_OPENS) && !SEQ_AFTER(is->end, s->got);
                if (answered_s && !answered_a && silent(a, clock, spoke_a, opens))
                    what |= NOW_LEAVE;
                if (answered_a && !answered_s && (opens || s->is & SIDE_KNOWN)) {
                    int gone = silent(s, clock, spoke_s, opens);
                    if (gone == IS_DEAD) {
                        what |= NOW_DROP;
                    } else if (gone) {
                        flow->is |= FLOW_APART;
                        flow->whose = active;
                        what = TO_ACTIVE | NOW_ALONE;
                    }
                }
            }
        }
        bpf_spin_unlock(&flow->lock);
        if (what & NOW_LEAVE && leave(pair, &is->key, active)) {
            active = pair->active & 1;
            speaks = pair->machine[active];
            other = pair->machine[!active];
            what = TO_ACTIVE;
        } else if (what & NOW_DROP) {
            drop_standby(pair, &is->key, active);
            what = TO_ACTIVE;
        } else if (what & NOW_ALONE) {
            now_apart(room, pair, &is->key, active);
        }
    }
    if (skew) {
        hears(skew, is);
        room->standing = *skew;
    }
    /* Both are to send again what is lost in the same way. */

    key.machine = speaks;
    skew = bpf_map_lookup_elem(&skews, &key);
    if (skew) {
        hears(skew, &room->segment);
        room->speaking = *skew;
        as_its_own(room, &room->speaking);
    } else if (is->flags & TCP_ACK) {
        want_word(room, 8, heard);
    }
    if (put_wanted(skb) || from_machine(skb, sender))
        return TC_ACT_SHOT;
    send_clone(skb, network, speaks, MARK_GIVEN);
    if (what & TO_STANDBY) {
        if (!opens) {
            as_its_own(room, &room->standing);
            if (put_wanted(skb))
                return TC_ACT_SHOT;
        }
        send_clone(skb, network, other, 0);
        return TC_ACT_SHOT;
    }
    if (what & ASK_STANDBY && !opens) {
        /* It has not been heard on this connection, so it is not known where
         * it is in it. A byte it has long had makes it say so. */
        room->bare = (struct bare){
            .from = client, .to = address, .from_port = is->key.client_port, .to_port = is->key.port,
            .seq = ask - 1, .ack = is->ack, .window = is->window, .flags = TCP_ACK,
            .stamps = !!is->stamps_at, .stamp = is->stamp, .echo = is->echo,
        };
        if (!make_bare(skb, 0))
            send_clone(skb, network, other, 0);
    }
    return TC_ACT_SHOT;
}

/* ---- from the two machines ---- */

#define SAY 1        /* to the client, as it is */
#define SAY_BARE 2   /* to the client, only what has arrived */
#define TELL_SELF 4  /* to the standby, that its bytes have arrived */
#define SAY_END 8    /* and that the machine has ended */
#define SAY_BREAK 16
#define NO_END 32    /* not yet that it has ended */
#define SAY_OPEN 64
#define NOW_APART 128
#define MEET 256     /* the standby is asked how far it is */
#define TO_SAY 1000
#define LIMIT_SACK 0x10000 /* to what the other one has too */

/* A packet from one of a pair, on the standby's worker. `given` is what the
 * active one's worker has added to its numbers. */
static __noinline int from_pair(struct __sk_buff *skb, __u64 network, __u32 address, __u32 machine, __u32 given) {
    struct room *room = the_room();
    struct iphdr *ip = room ? (void *)room->ip : 0;
    if (!room || !ip || bpf_skb_load_bytes(skb, ETH_HLEN, ip, sizeof(*ip)))
        return TC_ACT_SHOT;
    struct pair *pair = pair_of(network, address);
    if (!pair)
        return TC_ACT_SHOT;
    __u32 active = pair->active & 1, mode = pair->mode;
    __u32 mine = pair->machine[0] == machine ? 0 : 1;
    /* What a standby says that is about to be held still and made the same
     * again is only kept: it may have to take over as it was. */
    int old = mine != active && mode == PAIR_READY && pair->before;
    if (pair->machine[mine] != machine || (mine != active && mode != PAIR_LIVE && !old))
        return TC_ACT_SHOT;
    __u32 client = ip->daddr, target = holder_of(network, client);
    if (!target)
        target = client;
    __u32 whole = ETH_HLEN + bpf_ntohs(ip->tot_len);
    if (ip->protocol != IPPROTO_TCP || ip->ihl != 5 || (ip->frag_off & bpf_htons(0x3fff)) ||
        take_apart(skb, ETH_HLEN + 20, whole)) {
        if (mine == active) {
            from_machine(skb, machine);
            send_clone(skb, network, target, 0);
        }
        return TC_ACT_SHOT;
    }
    struct segment *is = &room->segment;
    __builtin_memset(&is->key, 0, sizeof(is->key));
    is->key.network = network;
    is->key.address = address;
    is->key.client = client;
    __builtin_memcpy(&is->key.port, room->now, 2);
    __builtin_memcpy(&is->key.client_port, room->now + 2, 2);

    int opens = is->flags & TCP_SYN;
    if (old && (opens || !is->length))
        return TC_ACT_SHOT;
    struct flow *flow = flow_of(room, &is->key, pair, mine == active || old);
    if (!flow) {
        /* No room for one more, or nothing the standby should say. */
        if (mine != active)
            return TC_ACT_SHOT;
        from_machine(skb, machine);
        send_clone(skb, network, target, 0);
        return TC_ACT_SHOT;
    }
    struct side *me = &flow->side[mine], *other = &flow->side[!mine];
    __u64 clock = bpf_ktime_get_ns();
    pair->spoke[mine] = clock;
    struct flow_key *key = &room->own;
    *key = is->key;
    key->machine = machine;

    /* The standby's own numbers, from the first time it is heard. */
    struct skew *has = bpf_map_lookup_elem(&skews, key);
    if (mine != active && !opens && !(is->flags & TCP_RST) && (!has || has->is & SKEW_COPIED)) {
        if (!(other->is & SIDE_KNOWN) || flow->is & FLOW_OPENED)
            return TC_ACT_SHOT;
        /* It was copied with this connection in it, and numbers as the one
         * it was copied from. Only its clock stood still for a while. */
        struct skew *skew = &room->standing;
        __builtin_memset(skew, 0, sizeof(*skew));
        skew->seq = flow->side[active].start;
        skew->seen = clock;
        skew->sent = is->end + skew->seq;
        if (is->stamps_at)
            skew->clock = other->stamp + (__u32)((clock - other->stamped) / 1000000) - is->stamp;
        bpf_map_update_elem(&skews, key, skew, BPF_ANY);
    }
    if (is_others(pair, flow, mine))
        return TC_ACT_SHOT;
    int changed = as_the_clients(skb, machine);
    if (changed < 0 || (changed && put_wanted(skb)))
        return TC_ACT_SHOT;
    if (mine == active && !(me->is & SIDE_KNOWN) && !(flow->is & FLOW_OPENED)) {
        struct skew *skew = bpf_map_lookup_elem(&skews, key);
        me->start = skew ? skew->seq : given;
    }

    room->saying.differs = 0;
    if (is->length && !(flow->is & FLOW_OVER)) {
        keep_tail(skb, machine);
        /* The active one alone may be the one that was there from the start: it
         * is right, whatever the standby had said. */
        if (mode != PAIR_ALONE || mine)
            room->saying.differs = tells_other(skb, pair->machine[!mine]);
        if (mode == PAIR_ALONE && (room->saying.differs || (mine == active && owes_other(skb, machine)))) {
            struct skew *skew = bpf_map_lookup_elem(&skews, key);
            break_it(room, skew && skew->is & SKEW_GOT ? skew->got : is->seq);
            if (!put_wanted(skb) && !from_machine(skb, machine))
                send_clone(skb, network, target, 0);
            return TC_ACT_SHOT;
        }
    }

    if (old) {
        if (room->saying.differs) {
            bpf_spin_lock(&flow->lock);
            flow->is |= FLOW_DIFFERED;
            bpf_spin_unlock(&flow->lock);
        }
        return TC_ACT_SHOT;
    }

    /* What it says is summed before the lock is taken: one machine's packets
     * of one connection come one after the other. */
    int summed = 0;
    if (mode == PAIR_LIVE && !(flow->is & (FLOW_APART | FLOW_OVER)) && is->length) {
        bpf_spin_lock(&flow->lock);
        room->said = me->said;
        bpf_spin_unlock(&flow->lock);
        if (flow->is & FLOW_OPENED && !room->said.begun) {
            room->said.at = room->said.from = is->seq;
            room->said.begun = 1;
        }
        summed = sum_segment(skb, is->seq);
    }
    room->saying.network = network;
    room->saying.address = address;
    room->saying.client = client;
    room->saying.target = target;
    room->saying.machine = machine;
    room->saying.summed = summed;
    return TO_SAY;
}

/* Decides what is to be said of the packet `from_pair` has taken apart, to whom.
 * It needs nothing of the packet itself, so it need not be static, and then the
 * kernel looks at it once and not for every way that leads here. */
__noinline int decide(void) {
    struct room *room = the_room();
    if (!room)
        return TC_ACT_SHOT;
    struct pair *pair = pair_of(room->saying.network, room->saying.address);
    struct segment *is = &room->segment;
    struct flow *flow = bpf_map_lookup_elem(&flows, &is->key);
    if (!pair || !flow || flow->made != pair->made)
        return TC_ACT_SHOT;
    __u32 active = pair->active & 1, mode = pair->mode, machine = room->saying.machine;
    __u32 mine = pair->machine[0] == machine ? 0 : 1;
    if (pair->machine[mine] != machine || (mine != active && mode != PAIR_LIVE))
        return TC_ACT_SHOT;
    struct side *me = &flow->side[mine], *other = &flow->side[!mine];
    __u64 clock = bpf_ktime_get_ns(), spoke_other = pair->spoke[!mine];
    struct flow_key *key = &room->own;
    int opens = is->flags & TCP_SYN, summed = room->saying.summed;

    struct bare *bare = &room->bare, *self = &room->self;
    __builtin_memset(bare, 0, sizeof(*bare));
    __builtin_memset(self, 0, sizeof(*self));
    __u32 what = 0, confirm = 0, window = 0, shown = 0;
    int bare_ack = is->end == is->seq && !(is->flags & (TCP_SYN | TCP_FIN | TCP_RST));

    bpf_spin_lock(&flow->lock);
    flow->seen = clock;
    int alone = mode != PAIR_LIVE || flow->is & FLOW_APART;
    if (is->flags & TCP_RST) {
        me->is |= SIDE_BREAKS;
        if (!me->ended)
            me->ended = clock;
        if (alone || other->is & (SIDE_BREAKS | SIDE_ENDS)) {
            what |= mine == active || !alone ? SAY_BREAK : 0;
            flow->is |= FLOW_OVER;
        } else if (mine != active && !(flow->is & FLOW_OPENED) && !(me->is & SIDE_KNOWN)) {
            /* It was not copied with this connection, which goes on without. */
            flow->is |= FLOW_APART;
            flow->whose = active;
        } else if (flow->is & FLOW_OPENED && other->is & SIDE_OPENS && !(me->is & SIDE_OPENS)) {
            /* One refuses what the other has taken: its service is not there. */
            what |= mine == active ? NOW_LEAVE << 8 : NOW_DROP << 8;
        } else if (mine != active) {
            /* Its end of this one is broken, and that is all that is known. The
             * active one often breaks it too, a moment later. */
            flow->is |= FLOW_APART;
            flow->whose = active;
        } else if (++me->tries >= TRIES_ALIVE && clock - me->ended > CLOSE_AGREES) {
            what |= NOW_LEAVE << 8;
        }
    } else if (opens && mode == PAIR_READY && pair->before) {
        /* The standby as it was has numbers of its own for it. The client asks again. */
    } else if (opens && me->is & SIDE_KNOWN) {
        /* The client has not said that it heard. */
        if (mine == active)
            what |= SAY;
    } else if (opens) {
        int again = me->is & SIDE_OPENS && me->sent == is->end;
        me->is |= SIDE_OPENS;
        /* The answer to a SYN from before the pair may pass only now. The copy
         * has this connection too, and `start` is what `from_pair` has set. */
        if (flow->is & FLOW_OPENED)
            me->start = is->seq;
        me->sent = is->end;
        me->got = is->ack;
        me->stamp = is->stamp;
        me->stamped = clock;
        me->window = is->window;
        if (alone) {
            what |= mine == active ? SAY : 0;
            me->is |= SIDE_KNOWN;
        } else if (!(flow->is & FLOW_OPENED)) {
            what = 0;
        } else if (other->is & SIDE_OPENS) {
            /* Both have taken it: the client hears so, and hears once. */
            me->is |= SIDE_KNOWN;
            other->is |= SIDE_KNOWN;
            me->tries = other->tries = 0;
            what |= SAY_OPEN;
            flow->confirmed = is->ack;
            flow->is |= FLOW_TOLD;
            room->opening.my_start = me->start, room->opening.my_stamp = me->stamp;
            room->opening.other_start = other->start;
            /* To the very stamp: Linux takes the client's answer to a SYN only
             * with one it has sent, however little later it is by now. */
            room->opening.other_stamp = other->stamp;
            struct side *a = mine == active ? me : other, *s = mine == active ? other : me;
            /* From here on in the client's numbers, the active one's. */
            s->sent = a->sent;
            flow->told = a->sent;
            flow->given = a->sent;
            flow->shown = a->stamp;
            flow->is |= FLOW_GIVEN | FLOW_SHOWN;
        } else if (other->is & SIDE_BREAKS || (again && silent(other, clock, spoke_other, 1))) {
            /* The other one does not answer, or refuses. */
            what |= mine == active ? NOW_DROP << 8 | SAY : NOW_LEAVE << 8;
            me->is |= SIDE_KNOWN;
        }
    } else {
        int known = me->is & SIDE_KNOWN;
        int missed = known && bare_ack && is->ack == me->got &&
                     (is->window == me->window || is->sack_at);
        __u32 last = is->seq + is->length, was = known ? me->sent : is->seq;
        if (mine == active && !(flow->is & FLOW_GIVEN)) {
            flow->given = is->seq;
            flow->is |= FLOW_GIVEN;
        }
        if (!known || SEQ_AFTER(is->end, me->sent)) {
            me->sent = is->end;
            me->tries = 0;
        } else if (is->end != is->seq && mine != active && !alone && SEQ_AFTER(is->end, other->sent)) {
            /* The standby says again what the active one never said. When that
             * lives and has not got all that this one has, it is the client
             * who has to say something again. */
            if ((!SEQ_AFTER(is->ack, other->got) || clock - spoke_other > UNHEARD) &&
                silent(other, clock, spoke_other, 0))
                what |= NOW_LEAVE << 8;
        }
        if (!known && !(flow->is & FLOW_OPENED) && mine == active && !(other->is & SIDE_KNOWN) &&
            (!(flow->is & (FLOW_CLIENT | FLOW_FELL)) || SEQ_AFTER(other->got, is->ack)))
            other->got = is->ack; /* as far as a copy of it has all */
        /* What the standby says is of use only from here on, for its numbers are
         * those of the active one. It is asked once: to a second question within
         * half a second Linux says nothing. */
        if (!known && mine == active && mode == PAIR_LIVE && !(flow->is & (FLOW_OPENED | FLOW_APART | FLOW_OVER)) &&
            !(other->is & SIDE_KNOWN)) {
            what |= MEET;
            room->saying.other_got = other->got;
        }
        if (!known && mine != active)
            flow->told = is->seq;
        /* First heard while the standby is made the same again: that has not sent
         * more than this, and may have to take over before it says anything. */
        if (!known && mine == active && mode == PAIR_READY && pair->before && !(flow->is & (FLOW_NUMBERED | FLOW_OPENED))) {
            flow->is |= FLOW_NUMBERED;
            other->start = me->start;
            other->sent = is->seq;
        }
        if (!known || SEQ_AFTER(is->ack, me->got)) {
            me->got = is->ack;
            me->tries = 0;
        }
        me->is |= SIDE_KNOWN | SIDE_GOES_ON;
        me->window = is->window;
        me->stamp = is->stamp;
        me->stamped = clock;
        if (!alone && !(flow->is & FLOW_OVER) && ((summed && differs(room, me, other)) || room->saying.differs))
            what |= NOW_APART;
        if (what & NOW_APART) {
            flow->is |= FLOW_APART;
            flow->whose = active;
            alone = 1;
        }
        if (mode == PAIR_READY && pair->before && room->saying.differs)
            flow->is |= FLOW_DIFFERED;
        /* The client gets the active one's bytes and no others, at once: the
         * standby's may turn out to differ. But one that says nothing more
         * while the active one does is not waited for on this connection. */
        if (!alone && mine != active) {
            if (SEQ_AFTER(me->sent, was) || !SEQ_AFTER(other->sent, me->sent))
                flow->behind = 0;
        } else if (!alone && other->is & SIDE_KNOWN && SEQ_AFTER(me->sent, other->sent)) {
            if (!flow->behind)
                flow->behind = clock;
            else if (clock - flow->behind > CLOSE_AGREES &&
                     (!(flow->is & FLOW_GOT) || SEQ_AFTER(other->sent, flow->client_got))) {
                /* It may not say more before the client has what it has said, and
                 * that was lost on the active one's way too. */
                flow->behind = clock;
            } else if (clock - flow->behind > CLOSE_AGREES) {
                what |= NOW_APART;
                flow->is |= FLOW_APART;
                flow->whose = active;
                alone = 1;
            }
        }
        int both = !alone;
        if (mode == PAIR_READY && !(flow->is & FLOW_OPENED))
            both = 1;
        confirm = both ? SEQ_LEAST(me->got, other->got) : me->got;
        if (both) {
            what |= LIMIT_SACK;
            room->saying.other_got = other->got;
        }
        if (flow->is & FLOW_TOLD)
            confirm = SEQ_MOST(confirm, flow->confirmed);
        /* No more than the slower one has room for. Both scale it alike. */
        window = me->window;
        if (!alone && other->is & SIDE_KNOWN && other->window < window)
            window = other->window;
        int ends = is->flags & TCP_FIN;
        if (ends) {
            me->is |= SIDE_ENDS;
            me->end = is->end;
            if (!me->ended)
                me->ended = clock;
        }
        if (mine == active) {
            /* That nothing more has arrived is not said again when it is the
             * standby that is waited for: the client would take it for loss. */
            if (!(bare_ack && both && SEQ_AFTER(me->got, other->got) && flow->is & FLOW_TOLD &&
                  confirm == flow->confirmed))
                what |= SAY;
            if (ends && both && mode == PAIR_LIVE && !(other->is & (SIDE_ENDS | SIDE_BREAKS))) {
                what |= NO_END;
                if (clock - me->ended > CLOSE_AGREES)
                    what |= NOW_LEAVE << 8;
                if (!is->length && confirm == flow->confirmed)
                    what &= ~SAY;
            }
            /* The client has all this: only what has arrived is news to it. */
            if (is->length && !ends && flow->is & FLOW_GOT && flow->is & FLOW_GIVEN &&
                !SEQ_AFTER(is->end, flow->client_got)) {
                what = (what & ~SAY) | SAY_BARE | TELL_SELF;
                self->ack = SEQ_LEAST(flow->client_got, me->sent);
                flow->confirmed = confirm;
                flow->is |= FLOW_TOLD;
            }
        } else if (!alone) {
            if (SEQ_AFTER(confirm, flow->confirmed) && other->is & SIDE_KNOWN) {
                what |= SAY_BARE;
            }
            /* It says once more how far it is, as something after that has come:
             * the client learns so what is lost, before its patience ends. */
            if (missed && confirm == me->got && flow->is & FLOW_TOLD && confirm == flow->confirmed)
                what |= SAY; /* with what it has of the rest */
            /* The client waits for room, and there is some again. */
            if (window / 2 > flow->window && other->is & SIDE_KNOWN)
                what |= SAY_BARE;
            if (ends && other->is & SIDE_ENDS && other->end == is->end)
                what |= SAY_BARE | SAY_END;
            if (ends && !(other->is & (SIDE_ENDS | SIDE_BREAKS)) && clock - me->ended > CLOSE_AGREES) {
                what |= NOW_APART;
                flow->is |= FLOW_APART;
                flow->whose = active;
            }
            __u32 arrived = SEQ_LEAST(flow->client_got, me->sent);
            if (flow->is & FLOW_GOT && is->end != is->seq &&
                (SEQ_AFTER(arrived, flow->told) || !SEQ_AFTER(is->end, arrived))) {
                flow->told = arrived;
                what |= TELL_SELF;
                self->ack = arrived;
            }
        }
        /* As long as the active one may not have the client's answer to its SYN,
         * nothing else is said to the client: in all that it sends then it would
         * name a later time than that of the SYN, and would be refused for it. */
        if (mine != active && !alone && flow->is & FLOW_OPENED && !(other->is & SIDE_GOES_ON))
            what &= ~(SAY | SAY_BARE | SAY_END);
        if (what & (SAY | SAY_BARE)) {
            flow->confirmed = confirm;
            flow->is |= FLOW_TOLD;
            flow->window = window;
        }
        if (what & SAY && is->length && (!(flow->is & FLOW_GIVEN) || SEQ_AFTER(last, flow->given))) {
            flow->given = last;
            flow->is |= FLOW_GIVEN;
        }
        shown = is->stamp;
        if (mine != active && !(what & SAY))
            shown = other->stamp + (__u32)((clock - other->stamped) / 1000000);
        if (flow->is & FLOW_SHOWN && SEQ_AFTER(flow->shown, shown))
            shown = flow->shown; /* time does not go back for the client */
        if (what & (SAY | SAY_BARE)) {
            flow->shown = shown;
            flow->is |= FLOW_SHOWN;
        }
        bare->seq = what & SAY_END ? is->end - 1 : flow->given;
        if (!(what & SAY_END) && !(flow->is & FLOW_GIVEN))
            bare->seq = other->sent;
        /* From a place that the client is past it would not look at what has arrived. */
        if (!(what & SAY_END) && flow->is & FLOW_GOT && SEQ_AFTER(flow->client_got, bare->seq))
            bare->seq = flow->client_got;
        bare->ack = confirm;
        bare->stamp = shown;
        bare->window = window;
        self->window = flow->client_window;
        self->stamp = flow->client_stamp;
    }
    bpf_spin_unlock(&flow->lock);

    if (what & NOW_APART)
        now_apart(room, pair, &is->key, active);
    if (what & (NOW_LEAVE << 8))
        leave(pair, &is->key, active);
    if (what & (NOW_DROP << 8))
        drop_standby(pair, &is->key, active);

    if (what & SAY_OPEN) {
        __u32 a_start = mine == active ? room->opening.my_start : room->opening.other_start;
        __u32 s_start = mine == active ? room->opening.other_start : room->opening.my_start;
        struct skew *skew = &room->standing;
        __builtin_memset(skew, 0, sizeof(*skew));
        skew->seq = a_start - s_start;
        skew->sent = a_start + 1;
        skew->seen = clock;
        skew->clock = mine == active ? room->opening.my_stamp - room->opening.other_stamp : room->opening.other_stamp - room->opening.my_stamp;
        key->machine = pair->machine[!active];
        if (bpf_map_update_elem(&skews, key, skew, BPF_ANY)) {
            /* No room for its numbers: a connection without a standby. */
            bpf_spin_lock(&flow->lock);
            flow->is |= FLOW_APART;
            flow->whose = active;
            bpf_spin_unlock(&flow->lock);
        }
        if (mine != active) {
            want_word(room, 4, a_start);
            if (is->stamps_at)
                want_stamps(room, room->opening.other_stamp, is->echo);
        }
    }
    room->saying.what = what;
    room->saying.confirm = confirm;
    room->saying.window = window;
    room->saying.shown = shown;
    room->saying.active = mine == active;
    room->saying.bare_ack = bare_ack;
    return TO_SAY;
}

/* Sends what was decided. */
static __noinline int say_pair(struct __sk_buff *skb) {
    struct room *room = the_room();
    if (!room)
        return TC_ACT_SHOT;
    struct segment *is = &room->segment;
    struct bare *bare = &room->bare, *self = &room->self;
    __u32 what = room->saying.what, opens = is->flags & TCP_SYN, active = room->saying.active;
    if (what & SAY_OPEN) {
        if (!active && put_wanted(skb))
            return TC_ACT_SHOT;
        from_machine(skb, room->saying.machine);
        send_clone(skb, room->saying.network, room->saying.target, 0);
        return TC_ACT_SHOT;
    }
    if (what & (SAY | SAY_BREAK)) {
        if (what & SAY) {
            if (is->flags & TCP_ACK && !opens)
                want_word(room, 8, room->saying.confirm);
            if (is->flags & TCP_ACK && !opens && room->saying.window < is->window) {
                room->want[14] = room->saying.window >> 8;
                room->want[15] = room->saying.window;
            }
            if (what & LIMIT_SACK && is->sack_at)
                want_blocks(room, 0, 1, room->saying.other_got);
            if (what & NO_END)
                room->want[13] &= ~TCP_FIN;
            if (!active && room->saying.bare_ack)
                want_word(room, 4, bare->seq); /* as if the active one said it */
            if (is->stamps_at && !opens && !(is->flags & TCP_RST))
                want_stamps(room, room->saying.shown, is->echo);
            if (put_wanted(skb))
                return TC_ACT_SHOT;
        }
        from_machine(skb, room->saying.machine);
        send_clone(skb, room->saying.network, room->saying.target, 0);
        return TC_ACT_SHOT;
    }
    if (what & SAY_BARE) {
        bare->from = room->saying.address;
        bare->to = room->saying.client;
        bare->from_port = is->key.port;
        bare->to_port = is->key.client_port;
        bare->flags = TCP_ACK | (what & SAY_END ? TCP_FIN : 0);
        bare->stamps = !!is->stamps_at;
        bare->echo = self->stamp;
        if (make_bare(skb, 0))
            return TC_ACT_SHOT;
        from_machine(skb, room->saying.machine);
        send_clone(skb, room->saying.network, room->saying.target, 0);
    }
    if (what & TELL_SELF) {
        struct flow_key *key = &room->own;
        *key = is->key;
        key->machine = room->saying.machine;
        struct skew *skew = bpf_map_lookup_elem(&skews, key);
        if (!skew && !active)
            return TC_ACT_SHOT;
        self->from = room->saying.client;
        self->to = room->saying.address;
        self->from_port = is->key.client_port;
        self->to_port = is->key.port;
        self->seq = is->ack;
        self->ack -= skew ? skew->seq : 0;
        self->flags = TCP_ACK;
        self->stamps = !!is->stamps_at;
        self->echo = is->stamp - (skew ? skew->clock : 0);
        /* What a client here got is no longer from the machine: elsewhere it would be refused. */
        if (!make_bare(skb, 1) && !from_machine(skb, room->saying.machine))
            send_clone(skb, room->saying.network, room->saying.machine, active ? MARK_GIVEN : 0);
    }
    return TC_ACT_SHOT;
}

/* A byte it has long had makes the standby say how far it is. */
static __noinline int meet(struct __sk_buff *skb) {
    struct room *room = the_room();
    if (!room || !(room->saying.what & MEET))
        return 0;
    struct pair *pair = pair_of(room->saying.network, room->saying.address);
    if (!pair)
        return 0;
    struct segment *is = &room->segment;
    room->bare = (struct bare){
        .from = room->saying.client, .to = room->saying.address, .from_port = is->key.client_port, .to_port = is->key.port,
        .seq = room->saying.other_got - 1, .ack = is->seq, .window = is->window, .flags = TCP_ACK,
    };
    if (!make_bare(skb, 0))
        send_clone(skb, room->saying.network, pair->machine[!(pair->active & 1)], 0);
    return 0;
}

static __always_inline int by_pair(struct __sk_buff *skb, __u64 network, __u32 address, __u32 machine, __u32 given) {
    if (from_pair(skb, network, address, machine, given) != TO_SAY || decide() != TO_SAY)
        return TC_ACT_SHOT;
    say_pair(skb);
    meet(skb);
    return TC_ACT_SHOT;
}

/* ---- after a pair ---- */

/* One that has taken over still numbers its older connections its own way.
 * These two are for when there is no pair any more, or it is kept elsewhere. */
static __always_inline int has_skew(struct __sk_buff *skb, __u64 network, __u32 machine, int says,
                                    __u32 *seq) {
    struct iphdr ip;
    __be16 ports[2];
    if (bpf_skb_load_bytes(skb, ETH_HLEN, &ip, sizeof(ip)) || ip.protocol != IPPROTO_TCP ||
        ip.ihl != 5 || (ip.frag_off & bpf_htons(0x3fff)) ||
        bpf_skb_load_bytes(skb, ETH_HLEN + 20, ports, 4))
        return 0;
    struct flow_key key = {.network = network, .machine = machine};
    key.address = says ? ip.saddr : ip.daddr;
    key.client = says ? ip.daddr : ip.saddr;
    key.port = says ? ports[0] : ports[1];
    key.client_port = says ? ports[1] : ports[0];
    struct skew *skew = bpf_map_lookup_elem(&skews, &key);
    if (!skew)
        return 0;
    if (seq)
        *seq = skew->seq;
    struct room *room = the_room();
    if (!room || take_apart(skb, ETH_HLEN + 20, ETH_HLEN + bpf_ntohs(ip.tot_len)))
        return 0;
    room->segment.key = key;
    if ((room->segment.flags & (TCP_SYN | TCP_ACK)) == TCP_SYN) {
        bpf_map_delete_elem(&skews, &key);
        bpf_map_delete_elem(&owed, &key);
        return 0;
    }
    return 1;
}

/* The client has all of these bytes and does not look at what else is in the
 * packet: what has arrived it is told by one more, which this one becomes. The
 * bytes go to it all the same, as its answer to them is news to the machine. */
static __noinline int tell_arrived(struct __sk_buff *skb, __u64 network) {
    struct room *room = the_room();
    if (!room)
        return 0;
    struct segment *is = &room->segment;
    struct skew *skew = bpf_map_lookup_elem(&skews, &room->speaker);
    if (!skew || !(skew->is & SKEW_GOT) || !is->length || SEQ_AFTER(is->end, skew->got) ||
        (is->flags & (TCP_ACK | TCP_SYN | TCP_FIN | TCP_RST)) != TCP_ACK)
        return 0;
    __u32 client = is->key.client, at = holder_of(network, client);
    if (pair_of(network, client))
        return 0;
    room->bare = (struct bare){
        .from = is->key.address, .to = client, .from_port = is->key.port, .to_port = is->key.client_port,
        .seq = skew->got, .ack = is->ack, .stamp = is->stamp, .echo = is->echo,
        .window = is->window, .flags = TCP_ACK, .stamps = !!is->stamps_at,
    };
    if (!send_clone(skb, network, at ? at : client, 0))
        make_bare(skb, 0);
    return 0;
}

static __noinline int for_the_client(struct __sk_buff *skb, __u64 network, __u32 machine, int alone) {
    __u32 seq = 0;
    if (has_skew(skb, network, machine, 1, &seq) && as_the_clients(skb, machine) > 0) {
        struct room *room = the_room();
        if (room && owes_other(skb, machine)) {
            struct skew *skew = bpf_map_lookup_elem(&skews, &room->own);
            break_it(room, skew && skew->is & SKEW_GOT ? skew->got : room->segment.seq);
            alone = 0;
        }
        if (!put_wanted(skb) && alone)
            tell_arrived(skb, network);
    }
    return seq;
}

#define IS_LOST 1 /* the packet is not for the holder */

static __noinline int for_the_holder(struct __sk_buff *skb, __u64 network, __u32 machine) {
    if (!has_skew(skb, network, machine, 0, 0))
        return 0;
    struct room *room = the_room();
    if (!room)
        return 0;
    struct flow_key key = room->segment.key;
    struct skew *skew = bpf_map_lookup_elem(&skews, &key);
    if (!skew)
        return 0;
    if (skew->is & SKEW_LOST) {
        struct segment *is = &room->segment;
        __u32 at = holder_of(network, key.client);
        skew->is |= SKEW_OVER;
        skew->seen = bpf_ktime_get_ns();
        room->bare = (struct bare){
            .from = key.address, .to = key.client, .from_port = key.port, .to_port = key.client_port,
            .seq = is->ack, .ack = is->end, .flags = TCP_RST | TCP_ACK,
        };
        if (!(is->flags & TCP_RST) && !make_bare(skb, 0) && !from_machine(skb, machine))
            send_clone(skb, network, at ? at : key.client, 0);
        return IS_LOST;
    }
    hears(skew, &room->segment);
    room->speaking = *skew;
    as_its_own(room, &room->speaking);
    put_wanted(skb);
    return 0;
}

/* ---- between the workers' daemons ---- */

#define ETH_P_SAMEWIRE 0x88b5 /* one of the two that are free for one's own use */
#define SAYS_KEEPER 1         /* this worker keeps the pair */
#define SAYS_LOOK 2           /* the labels have changed */
#define SAYS_HERE 6           /* the active machine's worker hears the keeper */
#define SAYS_NUMBERS 5        /* a machine has moved, and these are its numbers in one connection */
#define SAYS_ENDED 4          /* it keeps the pair no more: the others are to let go of it too */
#define SAYS_AWAY 3           /* the keeper's daemon starts again, and says nothing meanwhile */
#define SAYS_ASK 7            /* is the pair still kept? */
#define SAYS_STANDS 8         /* the answer, by the program itself: its daemon may be starting again */
#define AWAY_FOR (8 * NSEC)

struct message {
    __u8 to[6], from[6];
    __be16 kind;
    __u16 says;
    __u32 address;
    __u64 network;
    __u64 made;
} __attribute__((packed));

struct numbers {
    __u8 to[6], from[6];
    __be16 kind;
    __u16 says;
    struct flow_key key;
    struct skew skew;
} __attribute__((packed));

/* Run by the daemon, with a message for the packet: gives it to every other worker. */
SEC("tc")
int to_daemons(struct __sk_buff *skb) {
    __u64 all = 0;
    struct lan *everywhere = bpf_map_lookup_elem(&lans, &all);
    if (everywhere)
        to_workers(skb, 0, everywhere);
    return 0;
}

static __noinline int from_mover(struct __sk_buff *skb) {
    struct flow_key key;
    struct skew skew;
    if (bpf_skb_load_bytes(skb, offsetof(struct numbers, key), &key, sizeof(key)) ||
        bpf_skb_load_bytes(skb, offsetof(struct numbers, skew), &skew, sizeof(skew)) ||
        !is_here(key.network, key.machine))
        return 0;
    __u64 how = BPF_NOEXIST;
    struct pair *pair = skew.made ? pair_of(key.network, key.address) : 0;
    if (skew.made && (!pair || (__u32)pair->made != skew.made))
        return 0;
    if (pair && pair->mode == PAIR_READY) {
        /* The standby is not known here yet, and what is kept for its address is another's. */
        how = BPF_ANY;
    } else if (pair && pair->machine[!(pair->active & 1)] == key.machine) {
        struct flow_key of = key;
        of.machine = 0;
        struct flow *flow = bpf_map_lookup_elem(&flows, &of);
        /* A standby that differs on it is not to have it, and in a new one its numbers are its own. */
        if (flow && flow->made == pair->made && flow->is & (FLOW_APART | FLOW_OPENED))
            return 0;
    }
    /* It is said several times, and what is known since is newer. */
    skew.seen = bpf_ktime_get_ns();
    bpf_map_update_elem(&skews, &key, &skew, how);
    return 0;
}

/* 1 when the message has been made an answer, to be sent back. */
static __noinline int from_daemon(struct __sk_buff *skb, __u32 worker) {
    struct message message;
    if (bpf_skb_load_bytes(skb, 0, &message, sizeof(message)))
        return 0;
    if (message.says == SAYS_LOOK) {
        tell(EVENT_LOOK, 0, 0, 0, 0, 0);
        return 0;
    }
    if (message.says == SAYS_NUMBERS)
        return from_mover(skb);
    struct pair *pair = pair_of(message.network, message.address);
    if (message.says == SAYS_ASK || message.says == SAYS_HERE) {
        struct virtax_config *is = config();
        if (!pair || !is || pair->keeper != is->underlay || pair->made != message.made)
            return 0;
        if (message.says == SAYS_ASK) {
            __u16 answer = SAYS_STANDS;
            return !bpf_skb_store_bytes(skb, offsetof(struct message, says), &answer, sizeof(answer), 0);
        }
        pair->heard = bpf_ktime_get_ns();
        pair->wants = 0;
        return 0;
    }
    if (!pair || pair->keeper != worker || pair->made != message.made)
        return 0;
    __u64 clock = bpf_ktime_get_ns();
    if (message.says == SAYS_STANDS) {
        if ((__s64)(clock - pair->heard) > 0)
            pair->heard = clock;
        return 0;
    }
    pair->heard = message.says == SAYS_ENDED ? 0 : clock + (message.says == SAYS_AWAY ? AWAY_FOR : 0);
    return 0;
}
