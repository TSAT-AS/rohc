/*
 * This library is free software; you can redistribute it and/or
 * modify it under the terms of the GNU Lesser General Public
 * License as published by the Free Software Foundation; either
 * version 2.1 of the License, or (at your option) any later version.
 *
 * This library is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
 * Lesser General Public License for more details.
 *
 * You should have received a copy of the GNU Lesser General Public
 * License along with this library; if not, write to the Free Software
 * Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA  02110-1301  USA
 */

/**
 * @file   test_tcp_scenarios.c
 * @brief  TCP profile over a two-way link: typical flows, with and
 *         without feedback, with loss, Context Replication and odd buffers
 *
 * The test builds synthetic IPv4/TCP flows (Linux-like: timestamps option,
 * sequential IP-ID, DF set), sends them through a compressor/decompressor pair
 * per direction and checks that every delivered packet is rebuilt bit-exact.
 * Feedback produced by a decompressor is piggybacked on the next packet that
 * travels the other way, as an application over a two-way link does it.
 *
 * Flows:
 *  - poll:   one long-lived connection, 12-byte request, 29-byte reply, ACK
 *  - short:  new connection per transaction, 200-byte request, 1000-byte reply
 *  - bulk:   download of 1448-byte segments, one ACK per two segments
 *
 * Link configurations:
 *  - O-mode decompressor, 4 repetitions (the library default): the one the
 *    checks are written for
 *  - U-mode decompressor, 4 repetitions: no negative feedback
 *  - O-mode with 2 repetitions and U-mode with 1 repetition: reported for
 *    information, their results do not fail the test
 *
 * The program uses the public API only, so the same source can be built against
 * another version of the library to compare.
 *
 * Usage: test_tcp_scenarios [-v] [-c]
 *   -v  print one line per packet
 *   -c  run the checked configurations only
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <stdbool.h>
#include <stdarg.h>
#include <arpa/inet.h>

#include <rohc.h>
#include <rohc_comp.h>
#include <rohc_decomp.h>

#define BUF_LEN       4096U
#define FB_LEN        1024U
#define PKT_TYPES_NR  64U
#define LINK_HDR_LEN  4U     /* link-layer header counted per packet */

#define TCP_FIN  0x01U
#define TCP_SYN  0x02U
#define TCP_PSH  0x08U
#define TCP_ACK  0x10U

#define CLIENT 0
#define SERVER 1


/* ------------------------------------------------------------------------ */
/* counters                                                                 */
/* ------------------------------------------------------------------------ */

struct stats
{
	unsigned long pkts;        /* packets handed to the compressor */
	unsigned long ip_bytes;    /* IP packets, uncompressed */
	unsigned long hdr_bytes;   /* IP + TCP headers, uncompressed */
	unsigned long rohc_bytes;  /* ROHC packets, without piggybacked feedback */
	unsigned long fb_bytes;    /* feedback piggybacked on those packets */
	unsigned long lost;        /* packets dropped by the link */
	unsigned long fails;       /* delivered, but not decompressed */
	unsigned long corrupt;     /* decompressed without error, but different */
	unsigned long harmful;     /* of which: TCP part differs and its checksum
	                              is valid, so the end host would accept it */
	unsigned long not_tcp;     /* compressed with another profile than TCP */
	unsigned long first_run;   /* decompression failures in a row after the
	                              first loss, before the first success */
	bool in_first_run;
	bool first_run_done;
	unsigned long types[PKT_TYPES_NR];
};


/* ------------------------------------------------------------------------ */
/* the two-way ROHC link                                                    */
/* ------------------------------------------------------------------------ */

struct side
{
	struct rohc_comp *comp;
	struct rohc_decomp *decomp;
	uint8_t fb[FB_LEN];        /* feedback waiting for a packet to ride on */
	size_t fb_len;
};

struct link
{
	struct side side[2];
	struct stats *st;          /* current counters, one per direction */
	unsigned int drop[2];      /* nr of next packets to lose, per direction */
	size_t align;              /* offset of every buffer from an aligned address */
	uint32_t now_ms;
	rohc_packet_t last_type[2];
	bool last_ok[2];
};

struct mode
{
	const char *name;
	rohc_mode_t decomp_mode;
	size_t repetitions;
	bool checked;              /* false: reported only, does not fail the test */
};

static const struct mode modes[] = {
	{ "O-mode, 4 repetitions", ROHC_O_MODE, 4, true },
	{ "U-mode, 4 repetitions", ROHC_U_MODE, 4, true },
	{ "O-mode, 2 repetitions", ROHC_O_MODE, 2, false },
	{ "U-mode, 1 repetition",  ROHC_U_MODE, 1, false },
};
#define MODES_MAX (sizeof(modes) / sizeof(modes[0]))
static size_t modes_nr = MODES_MAX;   /* 2 with -c: the checked ones come first */
#define MODE_O  0
#define MODE_U4 1
#define MODE_O2 2
#define MODE_U1 3

static bool verbose = false;
static unsigned int checks_failed = 0;
static unsigned int checks_run = 0;
static uint32_t lcg_state = 12345U;


static int gen_random_num(const struct rohc_comp *const comp,
                          void *const user_context)
{
	(void) comp;
	(void) user_context;
	lcg_state = lcg_state * 1103515245U + 12345U;
	return (int) ((lcg_state >> 8) & 0x7fffffffU);
}


static void check(const bool ok, const char *const format, ...)
	__attribute__((format(printf, 2, 3)));

static void check(const bool ok, const char *const format, ...)
{
	va_list args;

	checks_run++;
	if(!ok)
	{
		checks_failed++;
	}
	printf("  [%s] ", ok ? " ok " : "FAIL");
	va_start(args, format);
	vprintf(format, args);
	va_end(args);
	printf("\n");
}


/** Report a result that is not part of the pass/fail verdict */
static void report(const bool ok, const char *const format, ...)
	__attribute__((format(printf, 2, 3)));

static void report(const bool ok, const char *const format, ...)
{
	va_list args;

	printf("  [%s] ", ok ? "info" : "INFO: NOT OK");
	va_start(args, format);
	vprintf(format, args);
	va_end(args);
	printf("\n");
}


/**
 * Create the compressor and the decompressor of one side
 *
 * tcp_only: enable the TCP profile only, instead of Uncompressed, IP-only and TCP
 */
static bool side_create(struct side *const s,
                        const struct mode *const mode,
                        const bool tcp_only)
{
	memset(s, 0, sizeof(struct side));

	s->comp = rohc_comp_new2(ROHC_SMALL_CID, ROHC_SMALL_CID_MAX,
	                         gen_random_num, NULL);
	if(s->comp == NULL)
	{
		return false;
	}
	if(!(tcp_only ?
	     rohc_comp_enable_profile(s->comp, ROHC_PROFILE_TCP) :
	     rohc_comp_enable_profiles(s->comp, ROHC_PROFILE_UNCOMPRESSED,
	                               ROHC_PROFILE_IP, ROHC_PROFILE_TCP, -1)) ||
	   !rohc_comp_set_optimistic_approach(s->comp, mode->repetitions))
	{
		return false;
	}

	s->decomp = rohc_decomp_new2(ROHC_SMALL_CID, ROHC_SMALL_CID_MAX,
	                             mode->decomp_mode);
	if(s->decomp == NULL)
	{
		return false;
	}
	if(!(tcp_only ?
	     rohc_decomp_enable_profile(s->decomp, ROHC_PROFILE_TCP) :
	     rohc_decomp_enable_profiles(s->decomp, ROHC_PROFILE_UNCOMPRESSED,
	                                 ROHC_PROFILE_IP, ROHC_PROFILE_TCP, -1)))
	{
		return false;
	}
	return true;
}


static void side_destroy(struct side *const s)
{
	if(s->comp != NULL)
	{
		rohc_comp_free(s->comp);
		s->comp = NULL;
	}
	if(s->decomp != NULL)
	{
		rohc_decomp_free(s->decomp);
		s->decomp = NULL;
	}
}


static bool link_create2(struct link *const lnk,
                         const struct mode *const mode,
                         const bool tcp_only)
{
	size_t i;

	memset(lnk, 0, sizeof(struct link));
	for(i = 0; i < 2; i++)
	{
		if(!side_create(&lnk->side[i], mode, tcp_only))
		{
			return false;
		}
	}
	return true;
}


static bool link_create(struct link *const lnk, const struct mode *const mode)
{
	return link_create2(lnk, mode, false);
}


static void link_destroy(struct link *const lnk)
{
	size_t i;

	for(i = 0; i < 2; i++)
	{
		side_destroy(&lnk->side[i]);
	}
}


static uint16_t csum16(const uint8_t *const data, const size_t len, uint32_t sum);

/** Whether the TCP checksum of an IPv4/TCP packet is valid */
static bool tcp_csum_ok(const uint8_t *const pkt, const size_t len)
{
	const size_t ihl = (size_t) (pkt[0] & 0x0fU) * 4U;
	uint32_t sum = 0;
	size_t i;

	if(len < 40 || ihl < 20 || ihl + 20 > len)
	{
		return false;
	}
	for(i = 12; i < 20; i += 2)
	{
		sum += ((uint32_t) pkt[i] << 8) | pkt[i + 1];
	}
	sum += 6U + (uint32_t) (len - ihl);
	return csum16(pkt + ihl, len - ihl, sum) == 0;
}


/**
 * @brief Send one IP packet over the link, from side \e from to the other side
 *
 * @return  true if the packet was delivered and rebuilt bit-exact
 */
static bool link_send(struct link *const lnk,
                      const int from,
                      const uint8_t *const pkt,
                      const size_t pkt_len,
                      const size_t hdr_len)
{
	static uint8_t in_mem[BUF_LEN + 8];
	static uint8_t rohc_mem[BUF_LEN + 8];
	static uint8_t out_mem[BUF_LEN + 8];
	static uint8_t rcvd_fb_mem[FB_LEN];
	static uint8_t send_fb_mem[FB_LEN];
	const int to = 1 - from;
	struct side *const tx = &lnk->side[from];
	struct side *const rx = &lnk->side[to];
	struct stats *const st = &lnk->st[from];
	const struct rohc_ts now = { .sec = lnk->now_ms / 1000U,
	                             .nsec = (lnk->now_ms % 1000U) * 1000000U };
	uint8_t *const in = in_mem + lnk->align;
	struct rohc_buf ip = rohc_buf_init_full(in, pkt_len, now);
	struct rohc_buf rohc = rohc_buf_init_empty(rohc_mem + lnk->align, BUF_LEN);
	struct rohc_buf out = rohc_buf_init_empty(out_mem + lnk->align, BUF_LEN);
	struct rohc_buf rcvd_fb = rohc_buf_init_empty(rcvd_fb_mem, FB_LEN);
	struct rohc_buf send_fb = rohc_buf_init_empty(send_fb_mem, FB_LEN);
	rohc_comp_last_packet_info2_t info;
	rohc_status_t status;
	size_t fb_len;
	bool ok;

	memcpy(in, pkt, pkt_len);
	lnk->last_ok[from] = false;
	lnk->last_type[from] = ROHC_PACKET_UNKNOWN;

	/* piggyback the feedback that waits on the sending side */
	fb_len = tx->fb_len;
	if(fb_len > 0)
	{
		const struct rohc_buf fb = rohc_buf_init_full(tx->fb, fb_len, now);
		rohc_buf_append_buf(&rohc, fb);
		rohc_buf_pull(&rohc, fb_len);
	}

	status = rohc_compress4(tx->comp, ip, &rohc);
	if(status != ROHC_STATUS_OK)
	{
		printf("  compression failed: %s\n", rohc_strerror(status));
		st->pkts++;
		st->fails++;
		return false;
	}
	tx->fb_len = 0;

	info.version_major = 0;
	info.version_minor = 0;
	if(rohc_comp_get_last_packet_info2(tx->comp, &info))
	{
		lnk->last_type[from] = info.packet_type;
		if(info.packet_type < PKT_TYPES_NR)
		{
			st->types[info.packet_type]++;
		}
		if(info.profile_id != ROHC_PROFILE_TCP)
		{
			st->not_tcp++;
		}
	}

	st->pkts++;
	st->ip_bytes += pkt_len;
	st->hdr_bytes += hdr_len;
	st->rohc_bytes += rohc.len;
	st->fb_bytes += fb_len;
	rohc_buf_push(&rohc, fb_len);

	if(verbose)
	{
		printf("    t=%8u ms %s IP %4zu B -> ROHC %4zu B + feedback %2zu B  %s",
		       lnk->now_ms, from == CLIENT ? "C->S" : "S->C", pkt_len,
		       rohc.len - fb_len, fb_len,
		       rohc_get_packet_descr(lnk->last_type[from]));
	}

	/* the link loses the packet, with the feedback it carries */
	if(lnk->drop[from] > 0)
	{
		lnk->drop[from]--;
		st->lost++;
		if(!st->first_run_done)
		{
			st->in_first_run = true;
		}
		if(verbose)
		{
			printf("  LOST\n");
		}
		return false;
	}

	status = rohc_decompress3(rx->decomp, rohc, &out, &rcvd_fb, &send_fb);

	/* feedback for the compressor of the receiving side */
	if(rcvd_fb.len > 0)
	{
		if(!rohc_comp_deliver_feedback2(rx->comp, rcvd_fb))
		{
			printf("  failed to deliver feedback to the compressor\n");
		}
	}
	/* feedback the receiving side has to send back */
	if(send_fb.len > 0 && rx->fb_len + send_fb.len <= FB_LEN)
	{
		memcpy(rx->fb + rx->fb_len, rohc_buf_data(send_fb), send_fb.len);
		rx->fb_len += send_fb.len;
	}

	ok = (status == ROHC_STATUS_OK && out.len == pkt_len &&
	      memcmp(rohc_buf_data(out), pkt, pkt_len) == 0);
	if(status != ROHC_STATUS_OK)
	{
		st->fails++;
		if(st->in_first_run)
		{
			st->first_run++;
		}
	}
	else
	{
		if(!ok)
		{
			const uint8_t *const got = rohc_buf_data(out);
			st->corrupt++;
			if(tcp_csum_ok(got, out.len) &&
			   (out.len != pkt_len || memcmp(got + 20, pkt + 20, pkt_len - 20) != 0))
			{
				st->harmful++;
			}
		}
		if(st->in_first_run)
		{
			st->in_first_run = false;
			st->first_run_done = true;
		}
	}
	if(verbose)
	{
		printf("  %s\n", ok ? "ok" : (status != ROHC_STATUS_OK ?
		                            rohc_strerror(status) : "DIFFERENT"));
	}

	lnk->last_ok[from] = ok;
	return ok;
}


/* ------------------------------------------------------------------------ */
/* synthetic TCP                                                            */
/* ------------------------------------------------------------------------ */

struct endpoint
{
	uint32_t ip;
	uint16_t port;
	uint32_t seq;       /* next sequence number to send */
	uint32_t ack;       /* next sequence number expected from the peer */
	uint16_t ip_id;
	uint16_t window;
	uint8_t ttl;
	uint32_t ts_base;   /* TSval = ts_base + time in ms */
	uint32_t ts_recent; /* last TSval received from the peer */
};

struct conn
{
	struct endpoint ep[2];
	bool ts;            /* TCP timestamps option, as Linux hosts use it */
};


static uint16_t csum16(const uint8_t *const data, const size_t len, uint32_t sum)
{
	size_t i;

	for(i = 0; i + 1 < len; i += 2)
	{
		sum += ((uint32_t) data[i] << 8) | data[i + 1];
	}
	if(i < len)
	{
		sum += (uint32_t) data[i] << 8;
	}
	while((sum >> 16) != 0)
	{
		sum = (sum & 0xffffU) + (sum >> 16);
	}
	return (uint16_t) ~sum;
}

static void put16(uint8_t *const p, const uint16_t v)
{
	p[0] = (uint8_t) (v >> 8);
	p[1] = (uint8_t) (v & 0xffU);
}

static void put32(uint8_t *const p, const uint32_t v)
{
	p[0] = (uint8_t) (v >> 24);
	p[1] = (uint8_t) (v >> 16);
	p[2] = (uint8_t) (v >> 8);
	p[3] = (uint8_t) v;
}


static void conn_init(struct conn *const k,
                      const uint16_t client_port,
                      const uint16_t server_port,
                      const uint32_t salt)
{
	memset(k, 0, sizeof(struct conn));
	k->ts = true;
	k->ep[CLIENT].ip = 0xc0a80a15U;  /* 192.168.10.21 */
	k->ep[CLIENT].port = client_port;
	k->ep[CLIENT].seq = 0x1a2b3c4dU + salt * 2654435761U;
	k->ep[CLIENT].ip_id = (uint16_t) (0x4a00U + salt * 977U);
	k->ep[CLIENT].window = 502;
	k->ep[CLIENT].ttl = 63;
	k->ep[CLIENT].ts_base = 0x10000000U + salt * 40503U;
	k->ep[SERVER].ip = 0x0a140005U;  /* 10.20.0.5 */
	k->ep[SERVER].port = server_port;
	k->ep[SERVER].seq = 0x7f6e5d4cU + salt * 40499U;
	k->ep[SERVER].ip_id = (uint16_t) (0x9c00U + salt * 1319U);
	k->ep[SERVER].window = 509;
	k->ep[SERVER].ttl = 63;
	k->ep[SERVER].ts_base = 0x60000000U + salt * 69069U;
}


/**
 * @brief Build the next segment of a connection and send it over the link
 *
 * The TCP endpoints always progress as if the segment was delivered: the test
 * looks at how ROHC recovers, it does not model TCP retransmissions.
 */
static bool tcp_send(struct link *const lnk,
                     struct conn *const k,
                     const int from,
                     const uint8_t flags,
                     const size_t payload_len)
{
	uint8_t pkt[BUF_LEN];
	uint8_t pseudo[12];
	struct endpoint *const src = &k->ep[from];
	struct endpoint *const dst = &k->ep[1 - from];
	const bool syn = !!(flags & TCP_SYN);
	const size_t opts_len = k->ts ? (syn ? 20 : 12) : (syn ? 4 : 0);
	const size_t tcp_hdr_len = 20 + opts_len;
	const size_t tcp_len = tcp_hdr_len + payload_len;
	const size_t tot_len = 20 + tcp_len;
	const uint32_t tsval = src->ts_base + lnk->now_ms;
	uint8_t *const ip = pkt;
	uint8_t *const tcp = pkt + 20;
	uint8_t *o = tcp + 20;
	uint32_t sum;
	size_t i;

	/* IPv4 header */
	ip[0] = 0x45;
	ip[1] = 0x00;
	put16(ip + 2, (uint16_t) tot_len);
	put16(ip + 4, src->ip_id);
	put16(ip + 6, 0x4000); /* DF */
	ip[8] = src->ttl;
	ip[9] = 6;
	put16(ip + 10, 0);
	put32(ip + 12, src->ip);
	put32(ip + 16, dst->ip);
	put16(ip + 10, csum16(ip, 20, 0));

	/* TCP header */
	put16(tcp, src->port);
	put16(tcp + 2, dst->port);
	put32(tcp + 4, src->seq);
	put32(tcp + 8, (flags & TCP_ACK) ? src->ack : 0);
	tcp[12] = (uint8_t) ((tcp_hdr_len / 4) << 4);
	tcp[13] = flags;
	put16(tcp + 14, syn ? 64240 : src->window);
	put16(tcp + 16, 0);
	put16(tcp + 18, 0);

	/* TCP options, in the order Linux writes them */
	if(!k->ts)
	{
		if(syn)
		{
			o[0] = 2; o[1] = 4; put16(o + 2, 1460);   /* MSS only */
		}
	}
	else if(syn)
	{
		o[0] = 2; o[1] = 4; put16(o + 2, 1460);   /* MSS */
		o[4] = 4; o[5] = 2;                       /* SACK permitted */
		o[6] = 8; o[7] = 10;                      /* timestamps */
		put32(o + 8, tsval);
		put32(o + 12, (flags & TCP_ACK) ? src->ts_recent : 0);
		o[16] = 1;                                /* NOP */
		o[17] = 3; o[18] = 3; o[19] = 7;          /* window scale */
	}
	else
	{
		o[0] = 1; o[1] = 1;                       /* NOP, NOP */
		o[2] = 8; o[3] = 10;                      /* timestamps */
		put32(o + 4, tsval);
		put32(o + 8, src->ts_recent);
	}

	/* payload: text-like and deterministic */
	for(i = 0; i < payload_len; i++)
	{
		tcp[tcp_hdr_len + i] = (uint8_t) (0x20 + ((src->seq + i * 7U) % 0x5fU));
	}

	/* TCP checksum */
	put32(pseudo, src->ip);
	put32(pseudo + 4, dst->ip);
	pseudo[8] = 0;
	pseudo[9] = 6;
	put16(pseudo + 10, (uint16_t) tcp_len);
	sum = 0;
	for(i = 0; i < 12; i += 2)
	{
		sum += ((uint32_t) pseudo[i] << 8) | pseudo[i + 1];
	}
	put16(tcp + 16, csum16(tcp, tcp_len, sum));

	/* the endpoints move on */
	src->ip_id++;
	src->seq += (uint32_t) payload_len;
	if(flags & (TCP_SYN | TCP_FIN))
	{
		src->seq++;
	}
	dst->ack = src->seq;
	dst->ts_recent = tsval;

	return link_send(lnk, from, pkt, tot_len, 20 + tcp_hdr_len);
}


static void tcp_open(struct link *const lnk, struct conn *const k)
{
	tcp_send(lnk, k, CLIENT, TCP_SYN, 0);
	lnk->now_ms += 600;
	tcp_send(lnk, k, SERVER, TCP_SYN | TCP_ACK, 0);
	lnk->now_ms += 600;
	tcp_send(lnk, k, CLIENT, TCP_ACK, 0);
}

static void tcp_close(struct link *const lnk, struct conn *const k)
{
	tcp_send(lnk, k, CLIENT, TCP_FIN | TCP_ACK, 0);
	lnk->now_ms += 600;
	tcp_send(lnk, k, SERVER, TCP_FIN | TCP_ACK, 0);
	lnk->now_ms += 600;
	tcp_send(lnk, k, CLIENT, TCP_ACK, 0);
}


/* ------------------------------------------------------------------------ */
/* flows                                                                    */
/* ------------------------------------------------------------------------ */

/** One poll: 12-byte request, 29-byte reply, ACK. 3 packets, 197 bytes of IP */
static void flow_poll_once(struct link *const lnk, struct conn *const k)
{
	tcp_send(lnk, k, CLIENT, TCP_PSH | TCP_ACK, 12);
	lnk->now_ms += 620;
	tcp_send(lnk, k, SERVER, TCP_PSH | TCP_ACK, 29);
	lnk->now_ms += 640;
	tcp_send(lnk, k, CLIENT, TCP_ACK, 0);
}

/** One transaction on a new connection: 10 packets, 1736 bytes of IP */
static void flow_short_once(struct link *const lnk, struct conn *const k)
{
	tcp_open(lnk, k);
	lnk->now_ms += 5;
	tcp_send(lnk, k, CLIENT, TCP_PSH | TCP_ACK, 200);
	lnk->now_ms += 600;
	tcp_send(lnk, k, SERVER, TCP_ACK, 0);
	lnk->now_ms += 30;
	tcp_send(lnk, k, SERVER, TCP_PSH | TCP_ACK, 1000);
	lnk->now_ms += 600;
	tcp_send(lnk, k, CLIENT, TCP_ACK, 0);
	lnk->now_ms += 5;
	tcp_close(lnk, k);
}

/**
 * @brief Download: the server sends \e segs segments, the client ACKs every
 *        second one and opens its window during the first ACKs
 *
 * @param loss_at   Segment after which the forward link loses packets
 *                  (0 for no loss)
 * @param loss_nr   Number of packets lost in a row
 * @param loss_dir  The direction that loses them
 */
static void flow_bulk(struct link *const lnk,
                      struct conn *const k,
                      const unsigned int segs,
                      const unsigned int loss_at,
                      const unsigned int loss_nr,
                      const int loss_dir)
{
	unsigned int i;

	for(i = 1; i <= segs; i++)
	{
		if(loss_at != 0 && i == loss_at)
		{
			lnk->drop[loss_dir] = loss_nr;
		}
		tcp_send(lnk, k, SERVER, (i % 8 == 0) ? (TCP_PSH | TCP_ACK) : TCP_ACK, 1448);
		lnk->now_ms += 181; /* 1500 bytes at 64 kbit/s */
		if(i % 2 == 0)
		{
			if(i <= 80)
			{
				k->ep[CLIENT].window += 45;
			}
			tcp_send(lnk, k, CLIENT, TCP_ACK, 0);
		}
	}
}


/* ------------------------------------------------------------------------ */
/* reporting                                                                */
/* ------------------------------------------------------------------------ */

static unsigned long sum2(const unsigned long a, const unsigned long b)
{
	return a + b;
}

static unsigned long wire_before(const struct stats *const st)
{
	return st[0].ip_bytes + st[1].ip_bytes +
	       LINK_HDR_LEN * (st[0].pkts + st[1].pkts);
}

static unsigned long wire_after(const struct stats *const st)
{
	return st[0].rohc_bytes + st[1].rohc_bytes +
	       st[0].fb_bytes + st[1].fb_bytes +
	       LINK_HDR_LEN * (st[0].pkts + st[1].pkts);
}

/** Bytes that replace the IP and TCP headers of one direction, feedback included */
static unsigned long hdr_after1(const struct stats *const st)
{
	return st->rohc_bytes + st->fb_bytes - (st->ip_bytes - st->hdr_bytes);
}

static unsigned long hdr_after(const struct stats *const st)
{
	return hdr_after1(&st[0]) + hdr_after1(&st[1]);
}

/** Packets that the link delivered but that were not rebuilt bit-exact */
static unsigned long undelivered(const struct stats *const st)
{
	return st->fails + st->corrupt;
}

static bool clean(const struct stats *const st)
{
	return (undelivered(&st[0]) + undelivered(&st[1]) +
	        st[0].not_tcp + st[1].not_tcp) == 0;
}

static void print_types(const struct stats *const st)
{
	size_t dir;
	size_t t;

	for(dir = 0; dir < 2; dir++)
	{
		printf("      %s packet types:", dir == CLIENT ? "C->S" : "S->C");
		for(t = 0; t < PKT_TYPES_NR; t++)
		{
			if(st[dir].types[t] > 0)
			{
				printf(" %s x%lu,", rohc_get_packet_descr((rohc_packet_t) t),
				       st[dir].types[t]);
			}
		}
		printf("\n");
	}
}

static void print_row(const char *const mode,
                      const struct stats *const st,
                      const unsigned long units,
                      const char *const unit)
{
	const unsigned long pkts = sum2(st[0].pkts, st[1].pkts);
	const unsigned long before = wire_before(st);
	const unsigned long after = wire_after(st);

	printf("  %-22s headers %4.1f -> %4.1f B per packet, on the wire %9.1f -> "
	       "%9.1f B per %s (%+5.1f %%), of which feedback %lu B\n",
	       mode,
	       (double) sum2(st[0].hdr_bytes, st[1].hdr_bytes) / (double) pkts,
	       (double) hdr_after(st) / (double) pkts,
	       (double) before / (double) units, (double) after / (double) units,
	       unit, 100.0 * ((double) after - (double) before) / (double) before,
	       sum2(st[0].fb_bytes, st[1].fb_bytes));
	if(verbose)
	{
		print_types(st);
	}
}

/** A result counts for the verdict only in the configurations marked as checked */
#define VERDICT(m, ok, ...) \
	do { \
		if(modes[(m)].checked) { check((ok), __VA_ARGS__); } \
		else { report((ok), __VA_ARGS__); } \
	} while(0)


/* ------------------------------------------------------------------------ */
/* tests                                                                    */
/* ------------------------------------------------------------------------ */

#define POLLS_NR   200U
#define SHORTS_NR  20U
#define BULK_SEGS  700U

static double poll_wire[2][MODES_MAX];   /* [with timestamps][mode] */
static double short_wire[MODES_MAX];
static double bulk_hdr_fwd[MODES_MAX];
static double bulk_ret[MODES_MAX];
static bool flows_clean[MODES_MAX];


static void test_poll(const size_t m, const bool ts)
{
	struct link lnk;
	struct conn k;
	struct stats setup[2];
	struct stats steady[2];
	unsigned int i;

	memset(setup, 0, sizeof(setup));
	memset(steady, 0, sizeof(steady));
	if(!link_create(&lnk, &modes[m]))
	{
		check(false, "poll: create the link");
		return;
	}
	conn_init(&k, 40000, 502, 1);
	k.ts = ts;

	lnk.st = setup;
	tcp_open(&lnk, &k);
	lnk.st = steady;
	for(i = 0; i < POLLS_NR; i++)
	{
		lnk.now_ms += 5000;
		flow_poll_once(&lnk, &k);
	}

	print_row(modes[m].name, steady, POLLS_NR, "poll");
	poll_wire[ts ? 1 : 0][m] = (double) wire_after(steady) / POLLS_NR;
	flows_clean[m] = flows_clean[m] && clean(setup) && clean(steady);
	VERDICT(m, clean(setup) && clean(steady),
	        "%s: %lu packets, %lu not rebuilt bit-exact, %lu not compressed "
	        "with the TCP profile", modes[m].name,
	        sum2(steady[0].pkts, steady[1].pkts) + 3,
	        undelivered(&setup[0]) + undelivered(&setup[1]) +
	        undelivered(&steady[0]) + undelivered(&steady[1]),
	        setup[0].not_tcp + setup[1].not_tcp +
	        steady[0].not_tcp + steady[1].not_tcp);
	link_destroy(&lnk);
}


static void test_short(const size_t m)
{
	struct link lnk;
	struct stats st[2];
	unsigned int i;

	memset(st, 0, sizeof(st));
	if(!link_create(&lnk, &modes[m]))
	{
		check(false, "short: create the link");
		return;
	}
	lnk.st = st;
	for(i = 0; i < SHORTS_NR; i++)
	{
		struct conn k;
		conn_init(&k, (uint16_t) (41000 + i), 80, 100 + i);
		lnk.now_ms += 20000;
		flow_short_once(&lnk, &k);
	}

	print_row(modes[m].name, st, SHORTS_NR, "transaction");
	short_wire[m] = (double) wire_after(st) / SHORTS_NR;
	flows_clean[m] = flows_clean[m] && clean(st);
	VERDICT(m, clean(st),
	        "%s: %lu packets of %u connections, %lu not rebuilt bit-exact, "
	        "%lu not compressed with the TCP profile", modes[m].name,
	        sum2(st[0].pkts, st[1].pkts), SHORTS_NR,
	        undelivered(&st[0]) + undelivered(&st[1]),
	        st[0].not_tcp + st[1].not_tcp);
	link_destroy(&lnk);
}


static void test_bulk(const size_t m)
{
	struct link lnk;
	struct conn k;
	struct stats setup[2];
	struct stats st[2];

	memset(setup, 0, sizeof(setup));
	memset(st, 0, sizeof(st));
	if(!link_create(&lnk, &modes[m]))
	{
		check(false, "bulk: create the link");
		return;
	}
	conn_init(&k, 42000, 443, 7);
	lnk.st = setup;
	tcp_open(&lnk, &k);
	tcp_send(&lnk, &k, CLIENT, TCP_PSH | TCP_ACK, 100);
	lnk.now_ms += 600;
	lnk.st = st;
	flow_bulk(&lnk, &k, BULK_SEGS, 0, 0, SERVER);

	print_row(modes[m].name, st, 1, "download");
	bulk_hdr_fwd[m] = (double) hdr_after1(&st[SERVER]) / (double) st[SERVER].pkts;
	bulk_ret[m] = (double) (st[CLIENT].rohc_bytes + st[CLIENT].fb_bytes) /
	              (double) st[CLIENT].pkts;
	printf("      forward: %.1f B of header per segment (was 52), return: "
	       "%.1f B per ACK (was 52)\n", bulk_hdr_fwd[m], bulk_ret[m]);
	flows_clean[m] = flows_clean[m] && clean(setup) && clean(st);
	VERDICT(m, clean(setup) && clean(st),
	        "%s: %lu packets, %lu not rebuilt bit-exact, %lu not compressed "
	        "with the TCP profile", modes[m].name,
	        sum2(st[0].pkts, st[1].pkts) + 4,
	        undelivered(&setup[0]) + undelivered(&setup[1]) +
	        undelivered(&st[0]) + undelivered(&st[1]),
	        setup[0].not_tcp + setup[1].not_tcp + st[0].not_tcp + st[1].not_tcp);
	link_destroy(&lnk);
}


struct loss_result
{
	unsigned long undelivered; /* delivered by the link, not rebuilt bit-exact */
	unsigned long wrong;       /* of which: decompressed without error but wrong */
	unsigned long harmful;     /* of which: wrong TCP part with a valid checksum */
	unsigned long other_dir;   /* not rebuilt in the direction without loss */
	bool ok_at_end;            /* the last packets are rebuilt again */
};

/**
 * @brief Lose packets in a row during a long download and count the packets
 *        that are not rebuilt afterwards
 *
 * The download goes on for 4000 segments after the loss, long enough to see a
 * periodic refresh in U-mode (an IR packet every 1700 packets).
 */
static bool run_loss(const size_t m,
                     const unsigned int loss_nr,
                     const int loss_dir,
                     struct loss_result *const res)
{
	struct link lnk;
	struct conn k;
	struct stats setup[2];
	struct stats st[2];

	memset(setup, 0, sizeof(setup));
	memset(st, 0, sizeof(st));
	memset(res, 0, sizeof(struct loss_result));
	if(!link_create(&lnk, &modes[m]))
	{
		return false;
	}
	conn_init(&k, 43000, 443, 9);
	lnk.st = setup;
	tcp_open(&lnk, &k);
	tcp_send(&lnk, &k, CLIENT, TCP_PSH | TCP_ACK, 100);
	lnk.now_ms += 600;
	lnk.st = st;
	flow_bulk(&lnk, &k, 4100, 100, loss_nr, loss_dir);

	res->undelivered = undelivered(&st[loss_dir]);
	res->wrong = st[loss_dir].corrupt;
	res->harmful = st[0].harmful + st[1].harmful;
	res->other_dir = undelivered(&st[1 - loss_dir]);
	res->ok_at_end = lnk.last_ok[CLIENT] && lnk.last_ok[SERVER];
	link_destroy(&lnk);
	return true;
}


static void test_loss(void)
{
	static const unsigned int bursts[] = { 1, 3, 8, 30 };
	size_t m;
	size_t b;
	int dir;

	printf("\nLoss during a download: packets the link delivered, but that were "
	       "not rebuilt\n(in brackets: of which decompressed without error but "
	       "wrong, a 3-bit CRC lets some through)\n");
	for(dir = SERVER; dir >= CLIENT; dir--)
	{
		const char *const what = (dir == SERVER ? "segments" : "ACKs");

		for(b = 0; b < sizeof(bursts) / sizeof(bursts[0]); b++)
		{
			struct loss_result res[MODES_MAX];
			unsigned long harmful = 0;

			printf("  %2u %s lost in a row:\n", bursts[b], what);
			for(m = 0; m < modes_nr; m++)
			{
				if(!run_loss(m, bursts[b], dir, &res[m]))
				{
					check(false, "loss: create the link");
					return;
				}
				printf("      %-22s %5lu (%lu), other direction %lu, %s at the end\n",
				       modes[m].name, res[m].undelivered, res[m].wrong,
				       res[m].other_dir, res[m].ok_at_end ? "working" : "BROKEN");
				harmful += res[m].harmful;
			}

			check(harmful == 0,
			      "%u %s lost: no wrongly rebuilt TCP segment has a valid TCP "
			      "checksum, so the end host rejects them", bursts[b], what);

			check(res[MODE_O].ok_at_end && res[MODE_O].undelivered <= 24 &&
			      res[MODE_O].other_dir == 0,
			      "%u %s lost, O-mode: context repaired within 24 packets "
			      "(%lu not rebuilt), other direction unaffected",
			      bursts[b], what, res[MODE_O].undelivered);
			check(res[MODE_U4].ok_at_end,
			      "%u %s lost, U-mode: working again after at most one refresh "
			      "period (%lu not rebuilt)", bursts[b], what,
			      res[MODE_U4].undelivered);
			if(bursts[b] <= 3)
			{
				check(res[MODE_O].undelivered == 0 && res[MODE_U4].undelivered == 0,
				      "%u %s lost: 4 repetitions ride it out in both modes",
				      bursts[b], what);
			}
		}
	}
}


/**
 * @brief Context Replication: a second connection between the same hosts is
 *        started from the context of the first one
 *
 * With \e lose_first, the first IR-CR is lost and the base context changes
 * (its TTL) before the IR-CR is repeated: the case fixed upstream after 2.3.1.
 */
static void test_replication(const bool lose_first)
{
	struct link lnk;
	struct conn k1;
	struct conn k2;
	struct stats st[2];
	rohc_packet_t first_type;
	bool ok = true;
	unsigned int i;

	memset(st, 0, sizeof(st));
	if(!link_create(&lnk, &modes[MODE_O]))
	{
		check(false, "replication: create the link");
		return;
	}
	lnk.st = st;
	conn_init(&k1, 44000, 502, 21);
	conn_init(&k2, 44001, 502, 22);

	/* connection 1 gets established and acknowledged */
	tcp_open(&lnk, &k1);
	for(i = 0; i < 5; i++)
	{
		lnk.now_ms += 5000;
		flow_poll_once(&lnk, &k1);
	}
	ok = ok && clean(st);

	/* connection 2 starts */
	lnk.now_ms += 1000;
	if(lose_first)
	{
		lnk.drop[CLIENT] = 1;
	}
	tcp_send(&lnk, &k2, CLIENT, TCP_SYN, 0);
	first_type = lnk.last_type[CLIENT];

	if(lose_first)
	{
		/* the base context changes, then the SYN is sent again */
		lnk.now_ms += 500;
		k1.ep[CLIENT].ttl++;
		ok = tcp_send(&lnk, &k1, CLIENT, TCP_PSH | TCP_ACK, 12) && ok;
		lnk.now_ms += 500;
		k2.ep[CLIENT].seq--;
		k2.ep[CLIENT].ip_id--;
		ok = tcp_send(&lnk, &k2, CLIENT, TCP_SYN, 0) && ok;
	}
	else
	{
		ok = ok && lnk.last_ok[CLIENT];
	}

	/* both connections carry on */
	lnk.now_ms += 600;
	ok = tcp_send(&lnk, &k2, SERVER, TCP_SYN | TCP_ACK, 0) && ok;
	lnk.now_ms += 600;
	ok = tcp_send(&lnk, &k2, CLIENT, TCP_ACK, 0) && ok;
	for(i = 0; i < 5; i++)
	{
		lnk.now_ms += 2500;
		flow_poll_once(&lnk, &k2);
		lnk.now_ms += 2500;
		flow_poll_once(&lnk, &k1);
	}
	ok = ok && (undelivered(&st[0]) + undelivered(&st[1])) == 0;

	if(!lose_first)
	{
		check(first_type == ROHC_PACKET_IR_CR,
		      "the second connection starts with an IR-CR packet (got %s)",
		      rohc_get_packet_descr(first_type));
		check(ok, "both connections rebuilt bit-exact");
	}
	else
	{
		check(ok, "IR-CR lost, base context changed, IR-CR repeated: both "
		      "connections rebuilt bit-exact (%lu packets not rebuilt)",
		      undelivered(&st[0]) + undelivered(&st[1]));
	}
	link_destroy(&lnk);
}


/** IP packets and ROHC packets that do not start on an aligned address */
/**
 * One side loses all its contexts (it restarted) in the middle of a polled
 * connection. The other side goes on with compressed headers that refer to a
 * context the restarted side does not have. In O-mode the restarted side
 * answers with a STATIC-NACK, which makes the other side send full headers.
 *
 * Returns the number of polls after the restart before a poll gets through in
 * both directions, or -1 if none of 100 does.
 */
static int run_restart(const bool tcp_only, bool *const clean_afterwards)
{
	struct link lnk;
	struct conn k;
	struct stats st[2];
	int first_ok = -1;
	unsigned int i;

	*clean_afterwards = false;
	if(!link_create2(&lnk, &modes[MODE_O], tcp_only))
	{
		return -1;
	}
	memset(st, 0, sizeof(st));
	lnk.st = st;
	conn_init(&k, 46000, 502, 37);
	tcp_open(&lnk, &k);
	for(i = 0; i < 50; i++)
	{
		lnk.now_ms += 5000;
		flow_poll_once(&lnk, &k);
	}
	if(!clean(st))
	{
		link_destroy(&lnk);
		return -1;
	}

	/* the server side restarts */
	side_destroy(&lnk.side[SERVER]);
	if(!side_create(&lnk.side[SERVER], &modes[MODE_O], tcp_only))
	{
		link_destroy(&lnk);
		return -1;
	}

	for(i = 0; i < 100 && first_ok < 0; i++)
	{
		memset(st, 0, sizeof(st));
		lnk.now_ms += 5000;
		flow_poll_once(&lnk, &k);
		if(undelivered(&st[CLIENT]) + undelivered(&st[SERVER]) == 0)
		{
			first_ok = (int) i;
		}
	}
	if(first_ok >= 0)
	{
		memset(st, 0, sizeof(st));
		for(i = 0; i < 50; i++)
		{
			lnk.now_ms += 5000;
			flow_poll_once(&lnk, &k);
		}
		*clean_afterwards =
			(undelivered(&st[CLIENT]) + undelivered(&st[SERVER]) == 0);
	}
	link_destroy(&lnk);
	return first_ok;
}


static void test_restart(void)
{
	bool clean_afterwards;
	int polls;

	/* default rate limit: a STATIC-NACK after 10 failures in 32 packets, the
	 * restarted side receives 2 packets per poll */
	polls = run_restart(true, &clean_afterwards);
	check(polls >= 0 && polls <= 8 && clean_afterwards,
	      "TCP profile only: one side restarts, the connection gets through "
	      "again after %d polls and stays clean", polls);

	/* with profiles of both feedback formats enabled, the decompressor cannot
	 * tell the format for an unknown context and keeps the RFC 3095 one */
	polls = run_restart(false, &clean_afterwards);
	report(polls >= 0,
	       "Uncompressed, IP-only and TCP profiles: one side restarts, %s",
	       polls >= 0 ? "the connection gets through again" :
	       "the connection does not get through within 100 polls (the "
	       "feedback format cannot be told without a context)");
}


static void test_alignment(void)
{
	size_t align;

	for(align = 1; align <= 3; align++)
	{
		struct link lnk;
		struct conn k;
		struct stats st[2];
		unsigned int i;

		memset(st, 0, sizeof(st));
		if(!link_create(&lnk, &modes[MODE_O]))
		{
			check(false, "alignment: create the link");
			return;
		}
		lnk.st = st;
		lnk.align = align;
		conn_init(&k, 45000, 502, 31);
		tcp_open(&lnk, &k);
		for(i = 0; i < 20; i++)
		{
			lnk.now_ms += 5000;
			flow_poll_once(&lnk, &k);
		}
		check(clean(st), "buffers %zu byte(s) off an aligned address: %lu "
		      "packets, %lu not compressed with the TCP profile, %lu not "
		      "rebuilt bit-exact", align, sum2(st[0].pkts, st[1].pkts),
		      sum2(st[0].not_tcp, st[1].not_tcp),
		      undelivered(&st[0]) + undelivered(&st[1]));
		link_destroy(&lnk);
	}
}


int main(int argc, char *argv[])
{
	size_t m;
	int i;

	/* keep the output in order with a crash report, also when piped */
	setvbuf(stdout, NULL, _IOLBF, 0);

	for(i = 1; i < argc; i++)
	{
		if(strcmp(argv[i], "-v") == 0)
		{
			verbose = true;
		}
		else if(strcmp(argv[i], "-c") == 0)
		{
			modes_nr = 2;
		}
	}
	for(m = 0; m < modes_nr; m++)
	{
		flows_clean[m] = true;
	}

	printf("TCP profile over a two-way link. Bytes on the wire include %u B of link "
	       "header per packet.\n", LINK_HDR_LEN);

	printf("\nPoll on an open connection, TCP timestamps (12 B request, 29 B "
	       "reply, ACK)\n");
	for(m = 0; m < modes_nr; m++)
	{
		test_poll(m, true);
	}
	printf("\nPoll on an open connection, no TCP options\n");
	for(m = 0; m < modes_nr; m++)
	{
		test_poll(m, false);
	}
	printf("\nShort transaction on a new connection (200 B request, 1000 B "
	       "reply, 10 packets)\n");
	for(m = 0; m < modes_nr; m++)
	{
		test_short(m);
	}
	printf("\nDownload of 1 MB (700 segments, 350 ACKs)\n");
	for(m = 0; m < modes_nr; m++)
	{
		test_bulk(m);
	}

	printf("\nSavings with the O-mode decompressor and 4 repetitions\n");
	/* 3 packets per poll: 197 B of IP + 12 B of link header = 209 B */
	check(poll_wire[1][MODE_O] < 0.45 * 209.0,
	      "poll with timestamps: more than 55 %% saved (%.1f B instead of 209 B)",
	      poll_wire[1][MODE_O]);
	/* without options: 161 B of IP + 12 B of link header = 173 B */
	check(poll_wire[0][MODE_O] < 0.50 * 173.0,
	      "poll without options: more than 50 %% saved (%.1f B instead of 173 B)",
	      poll_wire[0][MODE_O]);
	/* 10 packets: 1736 B of IP + 40 B of link header = 1776 B */
	check(short_wire[MODE_O] < 0.90 * 1776.0,
	      "short transaction: more than 10 %% saved (%.1f B instead of 1776 B)",
	      short_wire[MODE_O]);
	check(short_wire[MODE_O] < short_wire[MODE_U4],
	      "short transaction: Context Replication makes O-mode cheaper than "
	      "U-mode (%.1f B against %.1f B)", short_wire[MODE_O], short_wire[MODE_U4]);
	check(bulk_hdr_fwd[MODE_O] < 10.0 && bulk_ret[MODE_O] < 12.0,
	      "download: less than 10 B of header per segment (%.1f) and less than "
	      "12 B per ACK (%.1f)", bulk_hdr_fwd[MODE_O], bulk_ret[MODE_O]);

	test_loss();

	printf("\nContext Replication (O-mode, 4 repetitions)\n");
	test_replication(false);
	test_replication(true);

	printf("\nRestart of one side (O-mode, 4 repetitions)\n");
	test_restart();

	printf("\nBuffer alignment (O-mode, 4 repetitions)\n");
	test_alignment();

	printf("\n%u checks, %u failed\n", checks_run, checks_failed);
	return checks_failed == 0 ? 0 : 1;
}
