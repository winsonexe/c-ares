/* MIT License
 *
 * Copyright (c) 2026 The c-ares project and its contributors
 *
 * Permission is hereby granted, free of charge, to any person obtaining a copy
 * of this software and associated documentation files (the "Software"), to deal
 * in the Software without restriction, including without limitation the rights
 * to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
 * copies of the Software, and to permit persons to whom the Software is
 * furnished to do so, subject to the following conditions:
 *
 * The above copyright notice and this permission notice (including the next
 * paragraph) shall be included in all copies or substantial portions of the
 * Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
 * AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
 * OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
 * SOFTWARE.
 *
 * SPDX-License-Identifier: MIT
 */

#include "ares_private.h"

/* A query that was not sent yet waits for the discovery of its server, until
 * that makes the server ACTIVE or NONE or takes too long.  Per server:
 *
 *   NONE         No service is known, and queries are sent in plain text.  The
 *                next query makes it QUEUED if there was no result yet, which
 *                is the only discovery that queries wait for.  Otherwise the
 *                first query after the result expired does.
 *   QUEUED       ares_ddr_send_pending() is about to send a question, which
 *                makes it DISCOVERING.
 *   DISCOVERING  The question, or that for the target of an alias, is
 *                outstanding.  The answer makes it CANDIDATE or NONE, or QUEUED
 *                if there is another question to ask.
 *   CANDIDATE    The server designates DNS over TLS at its own address.
 *                ares_ddr_send_pending() is about to send that service the
 *                question as well, which makes it CONFIRMING.
 *   CONFIRMING   That question is outstanding.  It is the only query that uses
 *                the service.  Any answer makes it ACTIVE (RFC 9462 section
 *                4.2), a failure makes it NONE.
 *   ACTIVE       Queries to the server are sent to the service.  A query that
 *                loses its connection is sent again on another one, once.  If
 *                that is lost too, can't be opened or doesn't complete the
 *                handshake in time, the service makes it NONE.  The first query
 *                after the designation expired makes it STALE.
 *   STALE        Like ACTIVE, and ares_ddr_send_pending() is about to send a
 *                question, which makes it REFRESHING.
 *   REFRESHING   Like ACTIVE, and the question is outstanding.  The answer
 *                makes it ACTIVE, without another confirmation, or NONE.  If
 *                there is no answer the designation is kept for some time, and
 *                it is ACTIVE too.
 *
 * A reset makes it NONE without a result.  After ares_cancel() or a question
 * that ends because of a lack of memory it is ACTIVE or NONE as before, and the
 * next query asks again.  Queries that were waiting are sent then, no query
 * waits a second time.  The connections to the service are ordinary ones of the
 * server with ARES_CONN_FLAG_DESIGNATED. */
typedef enum {
  DDR_STATE_NONE = 0,
  DDR_STATE_QUEUED,
  DDR_STATE_DISCOVERING,
  DDR_STATE_CANDIDATE,
  DDR_STATE_CONFIRMING,
  DDR_STATE_ACTIVE,
  DDR_STATE_STALE,
  DDR_STATE_REFRESHING
} ddr_state_t;

/* One question, owned by the callback of its query */
typedef struct {
  ares_channel_t *channel;
  /* Only valid while it is in the channel.  The query ends when it is removed,
   * but that can be too late when out of memory. */
  ares_server_t  *server;
} ddr_question_t;

struct ares_ddr_server {
  ddr_state_t     state;
  /* Question that decides the next state, set only while DISCOVERING,
   * CONFIRMING or REFRESHING.  One that was outstanding at a reset or when the
   * service failed still ends, but its result is ignored. */
  ddr_question_t *pending;
  /* Target of an alias to ask for, set only while QUEUED or STALE.  NULL to ask
   * for DDR_NAME. */
  char           *alias;
  /* Number of AliasMode redirects followed */
  size_t          aliases;
  /* Number of times the server did not answer */
  size_t          failures;
  /* When the first of the records that the discovery got so far expires, 0 if
   * there is none */
  ares_timeval_t  records_expire;
  /* Connection to the service that new queries use, unless it was retired.
   * NULL if there is none. */
  ares_conn_t    *conn;
  /* Queries that wait for the discovery, linked by node_queries_to_conn as they
   * have no connection.  They are in channel->queries_by_timeout as well, and
   * are sent once their timeout is reached. */
  ares_llist_t   *waiting;
  /* No query waits any longer than this, which is 0 unless it is the first
   * discovery since a reset */
  ares_timeval_t  wait_until;
  /* When to ask again while ACTIVE or NONE, 0 if there was no result yet */
  ares_timeval_t  expires;
  /* Seconds until then if the last result was a failure, otherwise 0 */
  unsigned int    backoff;
};

/* RFC 9462 section 4 */
#define DDR_NAME "_dns.resolver.arpa"
/* Bound the work of following AliasMode records. */
#define DDR_MAX_ALIASES 4
/* Bound the recursion if each try fails at once, channel->tries has no limit */
#define DDR_MAX_TRIES 3
/* RFC 9461 section 4.2: restrict DoT to its default port to avoid
 * cross-protocol connections. */
#define DDR_DOT_PORT 853
/* Bound the work of following CNAMEs and matching Additional records. */
#define DDR_MAX_RECORDS 64
/* Bound the delay caused by a server that ignores the question, in ms */
#define DDR_MAX_WAIT 2000
/* Bound the TTL of a designation, in seconds */
#define DDR_MIN_TTL 60
#define DDR_MAX_TTL 3600
/* Lifetime of the answer that there is no designation, in seconds */
#define DDR_NEGATIVE_TTL 3600
/* Time to the next attempt after a failure, in seconds.  Doubles each time. */
#define DDR_MIN_BACKOFF 60
#define DDR_MAX_BACKOFF 3600

/* RFC 9460 section 7.3: an address RRset overrides hints of its family.
 * RFC 9462 section 4: only upgrade at the original resolver address. */
static ares_bool_t ddr_address(const ares_dns_record_t *rec, const char *target,
                               const struct ares_addr *addr, ares_bool_t hint)
{
  size_t i;
  for (i = 0; i < ares_dns_record_rr_cnt(rec, ARES_SECTION_ADDITIONAL); i++) {
    const ares_dns_rr_t *rr =
      ares_dns_record_rr_get_const(rec, ARES_SECTION_ADDITIONAL, i);
    struct ares_addr candidate;
    if (ares_dns_rr_get_class(rr) != ARES_CLASS_IN ||
        !ares_strcaseeq(target, ares_dns_rr_get_name(rr))) {
      continue;
    }
    candidate.family = addr->family;
    if (addr->family == AF_INET &&
        ares_dns_rr_get_type(rr) == ARES_REC_TYPE_A) {
      candidate.addr.addr4 = *ares_dns_rr_get_addr(rr, ARES_RR_A_ADDR);
    } else if (addr->family == AF_INET6 &&
               ares_dns_rr_get_type(rr) == ARES_REC_TYPE_AAAA) {
      candidate.addr.addr6 = *ares_dns_rr_get_addr6(rr, ARES_RR_AAAA_ADDR);
    } else {
      continue;
    }
    if (ares_addr_equal(&candidate, addr)) {
      return ARES_TRUE;
    }
    hint = ARES_FALSE;
  }
  return hint;
}

/* Whether a record has this type and owner. */
static ares_bool_t ddr_match(const ares_dns_rr_t *rr, ares_dns_rec_type_t type,
                             const char *owner)
{
  return ares_dns_rr_get_type(rr) == type &&
             ares_dns_rr_get_class(rr) == ARES_CLASS_IN &&
             ares_strcaseeq(owner, ares_dns_rr_get_name(rr))
           ? ARES_TRUE
           : ARES_FALSE;
}

/* RFC 9460 section 2.5: a target of ".", which is empty after parsing, stands
 * for the owner name in ServiceMode and for no service in AliasMode. */
static const char *ddr_target(const ares_dns_rr_t *rr, const char *root)
{
  const char *target = ares_dns_rr_get_str(rr, ARES_RR_SVCB_TARGET);
  return ares_strlen(target) == 0 || ares_streq(target, ".") ? root : target;
}

/* Keys that may be mandatory: this file handles all of them. */
static ares_bool_t ddr_key_supported(unsigned short key)
{
  switch (key) {
    case ARES_SVCB_PARAM_ALPN:
    case ARES_SVCB_PARAM_NO_DEFAULT_ALPN:
    case ARES_SVCB_PARAM_PORT:
    case ARES_SVCB_PARAM_IPV4HINT:
    case ARES_SVCB_PARAM_IPV6HINT:
      return ARES_TRUE;
    default:
      break;
  }
  return ARES_FALSE;
}

/* RFC 9460 sections 2.2 and 7.1: validate even incompatible records. */
static ares_status_t ddr_params(const ares_dns_rr_t    *rr,
                                const struct ares_addr *addr,
                                ares_bool_t *compatible, ares_bool_t *hint)
{
  struct ares_addr other;
  unsigned short   port = DDR_DOT_PORT;
  ares_bool_t      dot;
  ares_bool_t      supported;
  ares_bool_t      ignored;
  ares_status_t    status;
  size_t           len;

  if (ares_dns_rr_get_opt_byid(rr, ARES_RR_SVCB_PARAMS,
                               ARES_SVCB_PARAM_NO_DEFAULT_ALPN, NULL, &len) &&
      len != 0) {
    return ARES_EBADRESP;
  }
  status = ares_dns_svcb_alpn(rr, "dot", &dot);
  if (status != ARES_SUCCESS && status != ARES_ENODATA) {
    return status;
  }
  status = ares_dns_svcb_port(rr, &port);
  if (status != ARES_SUCCESS && status != ARES_ENODATA) {
    return status;
  }
  status = ares_dns_svcb_hint(rr, addr, hint);
  if (status != ARES_SUCCESS && status != ARES_ENODATA) {
    return status;
  }
  /* Only validates the hint of the other family, any address does. */
  memset(&other, 0, sizeof(other));
  other.family = addr->family == AF_INET ? AF_INET6 : AF_INET;
  status       = ares_dns_svcb_hint(rr, &other, &ignored);
  if (status != ARES_SUCCESS && status != ARES_ENODATA) {
    return status;
  }
  status = ares_dns_svcb_mandatory(rr, ddr_key_supported, &supported);
  if (status != ARES_SUCCESS && status != ARES_ENODATA) {
    return status;
  }
  /* RFC 9461 section 4.1: no default ALPN. */
  *compatible =
    dot && supported && port == DDR_DOT_PORT ? ARES_TRUE : ARES_FALSE;
  return ARES_SUCCESS;
}

/* The response holds a single IN SVCB question, whose name is the first owner,
 * and no more records than are worth looking at. */
static ares_status_t ddr_question(const ares_dns_record_t *rec,
                                  const char             **owner)
{
  ares_dns_rec_type_t type;
  ares_dns_class_t    cls;

  if (ares_dns_record_query_cnt(rec) != 1 ||
      ares_dns_record_rr_cnt(rec, ARES_SECTION_ANSWER) > DDR_MAX_RECORDS ||
      ares_dns_record_rr_cnt(rec, ARES_SECTION_ADDITIONAL) > DDR_MAX_RECORDS ||
      ares_dns_record_query_get(rec, 0, owner, &type, &cls) != ARES_SUCCESS ||
      type != ARES_REC_TYPE_SVCB || cls != ARES_CLASS_IN) {
    return ARES_EBADRESP;
  }
  return ARES_SUCCESS;
}

static void ddr_min_ttl(const ares_dns_rr_t *rr, unsigned int *minimum)
{
  if (ares_dns_rr_get_ttl(rr) < *minimum) {
    *minimum = ares_dns_rr_get_ttl(rr);
  }
}

/* Return the first answer of the given type owned by owner, or NULL. */
static const ares_dns_rr_t *ddr_find(const ares_dns_record_t *rec,
                                     ares_dns_rec_type_t      type,
                                     const char              *owner)
{
  size_t i;

  for (i = 0; i < ares_dns_record_rr_cnt(rec, ARES_SECTION_ANSWER); i++) {
    const ares_dns_rr_t *rr =
      ares_dns_record_rr_get_const(rec, ARES_SECTION_ANSWER, i);
    if (ddr_match(rr, type, owner)) {
      return rr;
    }
  }
  return NULL;
}

/* RFC 9460 section 3: resolve CNAMEs before consulting SVCB records. */
static ares_status_t ddr_follow_cnames(const ares_dns_record_t *rec,
                                       const char             **owner,
                                       unsigned int            *minimum)
{
  const ares_dns_rr_t *rr;
  size_t               hops = 0;
  size_t               n    = ares_dns_record_rr_cnt(rec, ARES_SECTION_ANSWER);

  while ((rr = ddr_find(rec, ARES_REC_TYPE_CNAME, *owner)) != NULL) {
    if (++hops > n) {
      return ARES_EBADRESP;
    }
    *owner = ares_dns_rr_get_str(rr, ARES_RR_CNAME_CNAME);
    ddr_min_ttl(rr, minimum);
  }
  return ARES_SUCCESS;
}

/* RFC 9460 sections 2.4.1 and 2.4.2: AliasMode overrides every ServiceMode
 * record in the set, and its own parameters are ignored. */
static const ares_dns_rr_t *ddr_alias(const ares_dns_record_t *rec,
                                      const char              *owner)
{
  size_t i;

  for (i = 0; i < ares_dns_record_rr_cnt(rec, ARES_SECTION_ANSWER); i++) {
    const ares_dns_rr_t *rr =
      ares_dns_record_rr_get_const(rec, ARES_SECTION_ANSWER, i);
    if (ddr_match(rr, ARES_REC_TYPE_SVCB, owner) &&
        ares_dns_rr_get_u16(rr, ARES_RR_SVCB_PRIORITY) == 0) {
      return rr;
    }
  }
  return NULL;
}

/* Whether one ServiceMode record designates the resolver at this address. */
static ares_status_t ddr_service(const ares_dns_record_t *rec,
                                 const ares_dns_rr_t     *rr,
                                 const struct ares_addr  *addr,
                                 const char *owner, ares_bool_t *usable)
{
  const char   *target = ddr_target(rr, owner);
  ares_bool_t   compatible;
  ares_bool_t   hint;
  ares_status_t status;

  *usable = ARES_FALSE;
  status  = ddr_params(rr, addr, &compatible, &hint);
  if (status != ARES_SUCCESS) {
    return status;
  }
  /* RFC 9462 section 4: resolver.arpa is reserved for discovery. */
  if (compatible && !ares_strcaseeq(target, "resolver.arpa") &&
      !ares_str_caseendswith(target, ".resolver.arpa")) {
    *usable = ddr_address(rec, target, addr, hint);
  }
  return ARES_SUCCESS;
}

ares_status_t ares_ddr_select(const ares_dns_record_t *rec,
                              const struct ares_addr *addr, ares_bool_t *usable,
                              unsigned int *ttl, const char **alias)
{
  const ares_dns_rr_t *rr;
  const char          *owner    = NULL;
  const char          *target   = NULL;
  ares_bool_t          found    = ARES_FALSE;
  unsigned int         minimum  = 0xFFFFFFFF;
  unsigned int         lifetime = 0;
  ares_status_t        status;
  size_t               i;

  status = ddr_question(rec, &owner);
  if (status != ARES_SUCCESS) {
    goto done;
  }
  status = ddr_follow_cnames(rec, &owner, &minimum);
  if (status != ARES_SUCCESS) {
    goto done;
  }

  rr = ddr_alias(rec, owner);
  if (rr != NULL) {
    ddr_min_ttl(rr, &minimum);
    lifetime = minimum;
    target   = ddr_target(rr, NULL);
    goto done;
  }

  for (i = 0; i < ares_dns_record_rr_cnt(rec, ARES_SECTION_ANSWER); i++) {
    ares_bool_t service;
    rr = ares_dns_record_rr_get_const(rec, ARES_SECTION_ANSWER, i);
    if (!ddr_match(rr, ARES_REC_TYPE_SVCB, owner)) {
      continue;
    }
    status = ddr_service(rec, rr, addr, owner, &service);
    if (status != ARES_SUCCESS) {
      /* One malformed record rejects the whole set. */
      found = ARES_FALSE;
      goto done;
    }
    if (service) {
      ddr_min_ttl(rr, &minimum);
      found = ARES_TRUE;
    }
  }
  if (found) {
    lifetime = minimum;
  }

done:
  *usable = found;
  *ttl    = lifetime;
  *alias  = target;
  return status;
}

static ares_bool_t ddr_enabled(const ares_channel_t *channel)
{
#ifdef CARES_USE_CRYPTO
  return channel->sys_up && channel->flags & ARES_FLAG_DNS_DDR ? ARES_TRUE
                                                               : ARES_FALSE;
#else
  (void)channel;
  return ARES_FALSE;
#endif
}

ares_bool_t ares_ddr_applies(const ares_server_t *server)
{
  return ddr_enabled(server->channel) && !server->tls.use_tls ? ARES_TRUE
                                                              : ARES_FALSE;
}

/* Have the event loop look at the timeouts again */
static void ddr_timeouts_changed(const ares_channel_t *channel)
{
  if (channel->query_enqueue_cb) {
    channel->query_enqueue_cb(channel->query_enqueue_cb_data);
  }
}

/* End the wait of all queries that wait for the discovery of a server.  They
 * are sent when the requeue list is drained, or else with the timeouts.  This
 * goes backwards to keep their order, as each is inserted in front of those
 * with the same timeout. */
static void ddr_end_waits(ares_ddr_server_t *ddr)
{
  ares_llist_node_t *node;

  memset(&ddr->wait_until, 0, sizeof(ddr->wait_until));

  for (node = ares_llist_node_last(ddr->waiting); node != NULL;
       node = ares_llist_node_prev(node)) {
    ares_query_t *query = ares_llist_node_val(node);
    /* Zero would stand for a query that did not wait yet */
    query->timeout.sec  = 0;
    query->timeout.usec = 1;
    ares_slist_node_reinsert(query->node_queries_by_timeout);
  }
}

/* Whether queries are sent to the service */
static ares_bool_t ddr_active(const ares_ddr_server_t *ddr)
{
  return ddr->state == DDR_STATE_ACTIVE || ddr->state == DDR_STATE_STALE ||
             ddr->state == DDR_STATE_REFRESHING
           ? ARES_TRUE
           : ARES_FALSE;
}

static void ddr_in_seconds(ares_timeval_t *when, unsigned int seconds)
{
  ares_tvnow(when);
  ares_timeval_add(when, (size_t)seconds * 1000);
}

/* No other query uses the connection, which is closed when it is idle */
static void ddr_retire_conn(ares_ddr_server_t *ddr)
{
  if (ddr->conn != NULL) {
    ddr->conn->flags |= ARES_CONN_FLAG_NONEW;
    ddr->conn         = NULL;
  }
}

static void ddr_back_off(ares_ddr_server_t *ddr)
{
  ddr->backoff = ddr->backoff == 0 ? DDR_MIN_BACKOFF : ddr->backoff * 2;
  if (ddr->backoff > DDR_MAX_BACKOFF) {
    ddr->backoff = DDR_MAX_BACKOFF;
  }
  ddr_in_seconds(&ddr->expires, ddr->backoff);
}

/* Have ares_ddr_send_pending() ask another question */
static void ddr_queue(ares_ddr_server_t *ddr)
{
  ddr->state = ddr_active(ddr) ? DDR_STATE_STALE : DDR_STATE_QUEUED;
}

/* Discovery ended with this state, or was given up.  This leaves the connection
 * alone.  Queries keep waiting for the confirmation of a service. */
static void ddr_finish(ares_ddr_server_t *ddr, ddr_state_t state)
{
  ares_free(ddr->alias);
  ddr->alias    = NULL;
  ddr->aliases  = 0;
  ddr->failures = 0;
  ddr->pending  = NULL;
  ddr->state    = state;
  if (state != DDR_STATE_CANDIDATE) {
    memset(&ddr->records_expire, 0, sizeof(ddr->records_expire));
    ddr_end_waits(ddr);
  }
}

/* The server can't be discovered or its service can't be used */
static void ddr_failed(ares_ddr_server_t *ddr)
{
  ddr_finish(ddr, DDR_STATE_NONE);
  ddr_retire_conn(ddr);
  ddr_back_off(ddr);
}

/* Forget a discovery that has no result yet.  The next query asks again, as
 * what was known before has expired. */
static void ddr_abandon(ares_ddr_server_t *ddr)
{
  ddr_finish(ddr, ddr_active(ddr) ? DDR_STATE_ACTIVE : DDR_STATE_NONE);
}

/* Each record counts from when it was received, including the time it takes to
 * follow the next alias and to confirm the service (RFC 9460 section 2.4.2) */
static void ddr_limit_lifetime(ares_ddr_server_t *ddr, unsigned int ttl)
{
  ares_timeval_t expires;

  if (ttl < DDR_MIN_TTL) {
    ttl = DDR_MIN_TTL;
  } else if (ttl > DDR_MAX_TTL) {
    ttl = DDR_MAX_TTL;
  }
  ddr_in_seconds(&expires, ttl);
  if (ddr->records_expire.sec == 0 ||
      ares_timedout(&ddr->records_expire, &expires)) {
    ddr->records_expire = expires;
  }
}

/* What an answer says about the service of the server.  Other than success
 * means that it says nothing. */
static ares_status_t ddr_evaluate(const ares_dns_record_t *rec,
                                  const struct ares_addr  *addr,
                                  ares_bool_t *usable, unsigned int *ttl,
                                  const char **alias)
{
  ares_dns_rcode_t rcode = ares_dns_record_get_rcode(rec);

  /* With ARES_FLAG_IGNTC or ARES_FLAG_NOCHECKRESP this may be a truncated or an
   * error response */
  if (ares_dns_record_get_flags(rec) & ARES_FLAG_TC) {
    return ARES_EBADRESP;
  }
  if (rcode == ARES_RCODE_NXDOMAIN) {
    return ARES_SUCCESS;
  }
  if (rcode != ARES_RCODE_NOERROR) {
    return ARES_EBADRESP;
  }
  return ares_ddr_select(rec, addr, usable, ttl, alias);
}

/* This runs as the callback of a query, so it must not send another one.  It
 * only notes that there is one to send, see ares_ddr_send_pending(). */
static void ddr_result(void *arg, ares_status_t status, size_t timeouts,
                       const ares_dns_record_t *rec)
{
  ddr_question_t    *question = arg;
  ares_server_t     *server   = question->server;
  ares_ddr_server_t *ddr      = NULL;
  const char        *alias    = NULL;
  ares_bool_t        usable   = ARES_FALSE;
  unsigned int       ttl      = 0;

  (void)timeouts;

  if (ares_server_in_channel(question->channel, server)) {
    ddr = server->ddr;
  }

  /* The server was removed or reset in the meantime */
  if (ddr == NULL || ddr->pending != question) {
    ares_free(question);
    return;
  }

  ddr->pending = NULL;
  ares_free(question);

  if (ddr->state == DDR_STATE_CONFIRMING) {
    /* The connection was verified before it carried the answer, whatever that
     * is */
    if (rec != NULL) {
      status = ARES_SUCCESS;
      usable = ARES_TRUE;
    }
    goto done;
  }

  if (status == ARES_SUCCESS) {
    status = ddr_evaluate(rec, &server->addr, &usable, &ttl, &alias);
  }

  if (usable || alias != NULL) {
    ddr_limit_lifetime(ddr, ttl);
  }

  if (alias != NULL) {
    status = ARES_EBADRESP;
    if (ddr->aliases < DDR_MAX_ALIASES) {
      ddr->alias = ares_strdup(alias);
      if (ddr->alias != NULL) {
        ddr->aliases++;
        ddr_queue(ddr);
        return;
      }
      status = ARES_ENOMEM; /* LCOV_EXCL_LINE: OutOfMemory */
    }
  }

  /* No answer, start over.  An error response is an answer. */
  if (status == ARES_ETIMEOUT || status == ARES_ECONNREFUSED) {
    ddr->failures++;
    if (ddr->failures < DDR_MAX_TRIES &&
        ddr->failures < server->channel->tries) {
      ddr->aliases = 0;
      memset(&ddr->records_expire, 0, sizeof(ddr->records_expire));
      ddr_queue(ddr);
      return;
    }
  }

done:
  if (status == ARES_ENOMEM) {
    ddr_abandon(ddr);
  } else if (usable && ddr->state == DDR_STATE_DISCOVERING) {
    ddr_finish(ddr, DDR_STATE_CANDIDATE);
  } else if (usable) {
    /* Confirmed just now or before, as another designation can only be for the
     * service that is in use */
    ddr->expires = ddr->records_expire;
    ddr->backoff = 0;
    ddr_finish(ddr, DDR_STATE_ACTIVE);
  } else if (status == ARES_SUCCESS) {
    ddr_finish(ddr, DDR_STATE_NONE);
    ddr_retire_conn(ddr);
    ddr_in_seconds(&ddr->expires, DDR_NEGATIVE_TTL);
    ddr->backoff = 0;
  } else if (ddr->state == DDR_STATE_REFRESHING) {
    ddr_finish(ddr, DDR_STATE_ACTIVE);
    ddr_back_off(ddr);
  } else {
    ddr_failed(ddr);
  }
}

static void ddr_ask(ares_server_t *server)
{
  ares_channel_t    *channel  = server->channel;
  ares_ddr_server_t *ddr      = server->ddr;
  ares_dns_record_t *dnsrec   = NULL;
  size_t             ednspsz  = 0;
  ddr_question_t    *question = ares_malloc_zero(sizeof(*question));
  ares_status_t      status;

  if (question == NULL) {
    /* LCOV_EXCL_START: OutOfMemory */
    ddr_abandon(ddr);
    return;
    /* LCOV_EXCL_STOP */
  }
  question->channel = channel;
  question->server  = server;
  ddr->pending      = question;

  /* A confirmation has no use for EDNS, and a server that does not know it
   * would be asked twice */
  if (ddr->state == DDR_STATE_CANDIDATE) {
    ddr->state = DDR_STATE_CONFIRMING;
  } else {
    ddr->state = ddr_active(ddr) ? DDR_STATE_REFRESHING : DDR_STATE_DISCOVERING;
    if (channel->flags & ARES_FLAG_EDNS) {
      ednspsz = channel->ednspsz;
    }
  }

  status = ares_dns_record_create_query(
    &dnsrec, ddr->alias != NULL ? ddr->alias : DDR_NAME, ARES_CLASS_IN,
    ARES_REC_TYPE_SVCB, 0, ARES_FLAG_RD, ednspsz);
  ares_free(ddr->alias);
  ddr->alias = NULL;
  if (status != ARES_SUCCESS) {
    ddr_result(question, status, 0, NULL);
    return;
  }

  /* The answer is about this server only, so it must not get into the cache.
   * An ordinary retry could go to another server, so ddr_result() does that.
   * Plenty of servers refuse or ignore the question, which does not make them
   * any worse for other queries. */
  ares_send_nolock(channel, server,
                   ARES_SEND_FLAG_NOSTORE | ARES_SEND_FLAG_NORETRY |
                     ARES_SEND_FLAG_NOHEALTH,
                   dnsrec, ddr_result, question, NULL);
  ares_dns_record_destroy(dnsrec);
}

ares_bool_t ares_ddr_discover(ares_server_t *server, const ares_timeval_t *now)
{
  ares_ddr_server_t *ddr = server->ddr;

  if (!ares_ddr_applies(server)) {
    return ARES_FALSE;
  }

  if (ddr == NULL) {
    ddr = ares_malloc_zero(sizeof(*ddr));
    if (ddr == NULL) {
      return ARES_FALSE; /* LCOV_EXCL_LINE: OutOfMemory */
    }
    server->ddr = ddr;
  }

  if (ddr->state == DDR_STATE_ACTIVE && ares_timedout(now, &ddr->expires)) {
    ddr->state = DDR_STATE_STALE;
  } else if (ddr->state == DDR_STATE_NONE &&
             ares_timedout(now, &ddr->expires)) {
    ddr->state = DDR_STATE_QUEUED;
    if (ddr->expires.sec == 0) {
      size_t wait     = ares_metrics_server_timeout(server, now);
      ddr->wait_until = *now;
      ares_timeval_add(&ddr->wait_until,
                       wait < DDR_MAX_WAIT ? wait : DDR_MAX_WAIT);
    }
  }

  return !ddr_active(ddr) && ddr->state != DDR_STATE_NONE ? ARES_TRUE
                                                          : ARES_FALSE;
}

ares_bool_t ares_ddr_hold(ares_server_t *server, ares_query_t *query,
                          const ares_timeval_t *now)
{
  ares_ddr_server_t *ddr;

  /* Internal queries don't wait, they are not retried either.  A query that was
   * sent or waited before has a timeout, unless sending it failed. */
  if (!ares_ddr_discover(server, now) || query->no_retries ||
      query->try_count != 0 || query->timeout.sec != 0 ||
      query->timeout.usec != 0 ||
      ares_timedout(now, &server->ddr->wait_until)) {
    return ARES_FALSE;
  }

  ddr = server->ddr;
  if (ddr->waiting == NULL) {
    ddr->waiting = ares_llist_create(NULL);
  }
  query->timeout              = ddr->wait_until;
  query->node_queries_to_conn = ares_llist_insert_last(ddr->waiting, query);
  query->node_queries_by_timeout =
    ares_slist_insert(server->channel->queries_by_timeout, query);
  if (query->node_queries_to_conn == NULL ||
      query->node_queries_by_timeout == NULL) {
    /* LCOV_EXCL_START: OutOfMemory */
    ares_llist_node_destroy(query->node_queries_to_conn);
    ares_slist_node_destroy(query->node_queries_by_timeout);
    query->node_queries_to_conn    = NULL;
    query->node_queries_by_timeout = NULL;
    return ARES_FALSE;
    /* LCOV_EXCL_STOP */
  }

  ddr_timeouts_changed(server->channel);
  return ARES_TRUE;
}

ares_server_t *ares_ddr_waited_for(const ares_query_t *query)
{
  const ares_llist_t *waiting =
    ares_llist_node_parent(query->node_queries_to_conn);
  const ares_server_t *first = ares_slist_first_val(query->channel->servers);
  ares_slist_node_t   *node;

  for (node = ares_slist_node_first(query->channel->servers); node != NULL;
       node = ares_slist_node_next(node)) {
    ares_server_t *server = ares_slist_node_val(node);
    if (server->consec_failures != first->consec_failures) {
      break;
    }
    if (server->ddr != NULL && server->ddr->waiting == waiting) {
      return server;
    }
  }

  return NULL;
}

static ares_server_t *ddr_queued_server(const ares_channel_t *channel)
{
  ares_slist_node_t *node;

  for (node = ares_slist_node_first(channel->servers); node != NULL;
       node = ares_slist_node_next(node)) {
    ares_server_t *server = ares_slist_node_val(node);
    if (server->ddr != NULL && (server->ddr->state == DDR_STATE_QUEUED ||
                                server->ddr->state == DDR_STATE_CANDIDATE ||
                                server->ddr->state == DDR_STATE_STALE)) {
      return server;
    }
  }

  return NULL;
}

void ares_ddr_send_pending(ares_channel_t *channel)
{
  ares_server_t *server;

  if (!ddr_enabled(channel)) {
    return;
  }

  /* Sending runs application code, which may change the list of servers, so
   * look from the start again each time.  Sending also gets back here, which is
   * bounded as a server is no longer queued by then, and DDR_MAX_TRIES limits
   * how often that fails at once. */
  while ((server = ddr_queued_server(channel)) != NULL) {
    ddr_ask(server);
  }
}

void ares_ddr_cancel_pending(ares_channel_t *channel)
{
  ares_slist_node_t *node;

  for (node = ares_slist_node_first(channel->servers); node != NULL;
       node = ares_slist_node_next(node)) {
    ares_ddr_server_t *ddr = ((ares_server_t *)ares_slist_node_val(node))->ddr;
    if (ddr != NULL) {
      ddr_abandon(ddr);
    }
  }
}

void ares_ddr_reset_all(ares_channel_t *channel)
{
  ares_slist_node_t *node;
  ares_bool_t        changed = ARES_FALSE;

  for (node = ares_slist_node_first(channel->servers); node != NULL;
       node = ares_slist_node_next(node)) {
    ares_server_t *server = ares_slist_node_val(node);
    if (server->ddr != NULL) {
      ddr_finish(server->ddr, DDR_STATE_NONE);
      server->ddr->backoff = 0;
      memset(&server->ddr->expires, 0, sizeof(server->ddr->expires));
      ddr_retire_conn(server->ddr);
      changed = ARES_TRUE;
    }
  }

  if (changed) {
    ddr_timeouts_changed(channel);
  }
}

void ares_ddr_server_removed(const ares_server_t *server)
{
  ares_timeval_t now;
  ares_query_t  *query;

  if (server->ddr == NULL) {
    return;
  }

  ares_tvnow(&now);

  /* Sending one runs application code, which may end others */
  while ((query = ares_llist_first_val(server->ddr->waiting)) != NULL) {
    ares_requeue_query(query, &now, ARES_SUCCESS, ARES_FALSE, NULL, NULL);
  }
}

void ares_ddr_server_destroy(ares_server_t *server)
{
  if (server->ddr == NULL) {
    return;
  }

  ares_llist_destroy(server->ddr->waiting);
  ares_free(server->ddr->alias);
  ares_free(server->ddr);
  server->ddr = NULL;
}

unsigned short ares_ddr_port(const ares_server_t *server,
                             const ares_query_t  *query)
{
  const ares_ddr_server_t *ddr = server->ddr;

  if (ddr == NULL) {
    return 0;
  }
  /* The server is asked in plain text.  Only the confirmation uses a service
   * that is not confirmed yet. */
  if (query->callback == ddr_result) {
    return ddr->state == DDR_STATE_CONFIRMING && query->arg == ddr->pending
             ? DDR_DOT_PORT
             : 0;
  }
  return ddr_active(ddr) ? DDR_DOT_PORT : 0;
}

ares_conn_t *ares_ddr_connection(const ares_server_t *server)
{
  ares_conn_t *conn = server->ddr->conn;

  return conn != NULL && !(conn->flags & ARES_CONN_FLAG_NONEW) ? conn : NULL;
}

void ares_ddr_conn_opened(ares_conn_t *conn)
{
  ares_server_t     *server = conn->server;
  ares_ddr_server_t *ddr    = server->ddr;

  if (ddr == NULL) {
    return;
  }

  /* The callbacks that run while a connection is opened may have sent a query
   * that opened another one, or caused a reset.  After that this connection is
   * only used by the query it was opened for.  The reset can be because of new
   * CA certificates, and this connection was not in the list of the server yet
   * when the others were marked. */
  if ((ddr->state != DDR_STATE_CONFIRMING && !ddr_active(ddr)) ||
      ares_ddr_connection(server) != NULL) {
    conn->flags |= ARES_CONN_FLAG_NONEW | ARES_CONN_FLAG_NOSESSION;
    return;
  }

  ddr->conn = conn;
}

void ares_ddr_conn_closed(const ares_conn_t *conn)
{
  ares_ddr_server_t *ddr = conn->server->ddr;

  if (ddr != NULL && ddr->conn == conn) {
    ddr->conn = NULL;
  }
}

ares_bool_t ares_ddr_open_failed(ares_server_t *server, unsigned short port,
                                 ares_status_t status)
{
  if (port == 0 || status == ARES_SUCCESS || status == ARES_ENOMEM) {
    return ARES_FALSE;
  }

  /* A failed confirmation is up to ddr_result() */
  if (ddr_active(server->ddr)) {
    ddr_failed(server->ddr);
  }
  return ARES_TRUE;
}

ares_bool_t ares_ddr_handshake_timeout(const ares_conn_t *conn)
{
  ares_ddr_server_t *ddr = conn->server->ddr;

  if (!(conn->flags & ARES_CONN_FLAG_DESIGNATED) ||
      !ares_conn_tls_connecting(conn)) {
    return ARES_FALSE;
  }

  /* One that was replaced or reset says nothing about the current one */
  if (ddr != NULL && ddr->conn == conn && ddr_active(ddr)) {
    ddr_failed(ddr);
  }
  return ARES_TRUE;
}

ares_bool_t ares_ddr_retry_counts(const ares_conn_t *conn, ares_query_t *query)
{
  ares_ddr_server_t *ddr = conn->server->ddr;

  if (!(conn->flags & ARES_CONN_FLAG_DESIGNATED)) {
    return ARES_TRUE;
  }

  /* The next attempt is in plain text */
  if (ddr == NULL || !ddr_active(ddr)) {
    return ARES_FALSE;
  }

  if (!query->ddr_reconnected) {
    query->ddr_reconnected = ARES_TRUE;
    return ARES_FALSE;
  }

  /* One that was retired says nothing about the current one */
  if (conn->flags & ARES_CONN_FLAG_NONEW) {
    return ARES_TRUE;
  }

  /* Another query from the same connection may have opened the next one */
  ddr_failed(ddr);
  return ARES_FALSE;
}
