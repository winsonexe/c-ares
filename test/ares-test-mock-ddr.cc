/* MIT License
 *
 * Copyright (c) The c-ares project and its contributors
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
/* Discovery of Designated Resolvers: what is asked, and when */
#include "ares-test-ddr.h"

extern "C" {
#include "ares_private.h"
}

using testing::DoAll;
using testing::InSequence;
using testing::InvokeWithoutArgs;

namespace ares {
namespace test {

DDRSocket::DDRSocket()
{
  memset(&funcs_, 0, sizeof(funcs_));
  funcs_.aconnect = Connect;
  funcs_.asendv   = Send;
  funcs_.aclose   = Close;
}

int DDRSocket::Connect(ares_socket_t sock, const struct sockaddr *addr,
                       ares_socklen_t len, void *arg)
{
  DDRSocket              *self = static_cast<DDRSocket *>(arg);
  struct sockaddr_storage storage;
  unsigned short         *port;

  memcpy(&storage, addr, static_cast<size_t>(len));
  port = addr->sa_family == AF_INET
           ? &reinterpret_cast<struct sockaddr_in *>(&storage)->sin_port
           : &reinterpret_cast<struct sockaddr_in6 *>(&storage)->sin6_port;
  if (*port == htons(853)) {
    self->attempts++;
    if (self->on_connect) {
      self->on_connect();
    }
    if (self->port == 0) {
#ifdef USE_WINSOCK
      WSASetLastError(WSAECONNREFUSED);
#else
      errno = ECONNREFUSED;
#endif
      return -1;
    }
    *port = htons(self->port);
    self->tls_.insert(sock);
  }
  return connect(sock, reinterpret_cast<struct sockaddr *>(&storage), len);
}

ares_ssize_t DDRSocket::Send(ares_socket_t sock, const struct iovec *vec,
                             int len, void *arg)
{
  DDRSocket *self = static_cast<DDRSocket *>(arg);
  bool       fail = self->fail_send > 0 && --self->fail_send == 0;

  if (self->tls_.count(sock) != 0) {
    if (self->on_tls_send) {
      self->on_tls_send();
    }
    /* That may have closed the connection */
    fail = fail || self->fail_tls_send || self->tls_.count(sock) == 0;
  } else {
    fail = fail || self->fail_plain_send;
  }
  if (fail) {
    LibraryTest::SetFailSend();
  }
  return LibraryTest::ares_sendv_fail(sock, vec, len, NULL);
}

int DDRSocket::Close(ares_socket_t sock, void *arg)
{
  static_cast<DDRSocket *>(arg)->tls_.erase(sock);
  return sclose(sock);
}

struct ares_options *DDRMockTest::FillOptions(struct ares_options *opts,
                                              int flags, int tries,
                                              unsigned int cache_ttl,
                                              int          timeout)
{
  memset(opts, 0, sizeof(*opts));
  opts->flags          = flags;
  opts->ednspsz        = 1400;
  opts->tries          = tries;
  opts->timeout        = timeout;
  opts->qcache_max_ttl = cache_ttl;
  return opts;
}

DDRMockTest::DDRMockTest(int count, int flags, int tries, int family,
                         unsigned int cache_ttl, int timeout)
  : MockChannelOptsTest(count, family, false, false,
                        FillOptions(&opts_, flags, tries, cache_ttl, timeout),
                        ARES_OPT_FLAGS | ARES_OPT_EDNSPSZ | ARES_OPT_TRIES |
                          ARES_OPT_TIMEOUTMS | ARES_OPT_QUERY_CACHE |
                          ARES_OPT_NOROTATE)
{
  answer_.set_response()
    .set_aa()
    .add_question(new DNSQuestion("name.test", T_A))
    .add_answer(new DNSARR("name.test", 100, { 1, 2, 3, 4 }));
  nodata_.set_response().set_aa().add_question(
    new DNSQuestion(kDiscovery, ARES_REC_TYPE_SVCB));
  for (auto &server : servers_) {
    ON_CALL(*server, OnRequest("name.test", T_A))
      .WillByDefault(SetReply(server.get(), &answer_));
    ON_CALL(*server, OnRequest(kDiscovery, ARES_REC_TYPE_SVCB))
      .WillByDefault(SetReply(server.get(), &nodata_));
  }
  socket_.Install(channel_);
  ares_set_server_state_callback(
    channel_,
    [](const char *, ares_bool_t success, int state_flags, void *arg) {
      ServerStates *states = static_cast<ServerStates *>(arg);
      if (success) {
        states->good++;
      } else {
        states->failed++;
      }
      states->flags = state_flags;
    },
    &states_);
}

/* The channel uses the members of this class until it is destroyed */
DDRMockTest::~DDRMockTest()
{
  if (channel_ != NULL) {
    ares_destroy(channel_);
    channel_ = NULL;
  }
}

void DDRMockTest::Start(QueryResult *result)
{
  ares_query_dnsrec(channel_, "name.test", ARES_CLASS_IN, ARES_REC_TYPE_A,
                    QueryCallback, result, NULL);
}

void DDRMockTest::StartAfterCanceller(QueryResult *result)
{
  ares_query_dnsrec(
    channel_, "name.test", ARES_CLASS_IN, ARES_REC_TYPE_A,
    [](void *arg, ares_status_t status, size_t, const ares_dns_record_t *) {
      EXPECT_EQ(ARES_SUCCESS, status);
      ares_cancel(static_cast<ares_channel_t *>(arg));
    },
    channel_, NULL);
  EXPECT_EQ(ARES_SUCCESS, ares_reinit_after_restore(channel_));
  Start(result);
  /* Send both before the server answers.  With TCP Fast Open it has the first
   * one before the other is sent. */
  while (ProcessChannel(20000)) {
  }
}

void DDRMockTest::Lookup()
{
  QueryResult result;
  Start(&result);
  Process();
  EXPECT_TRUE(result.done_);
  EXPECT_EQ(ARES_SUCCESS, result.status_);
  EXPECT_EQ(0, result.timeouts_);
}

#ifndef CARES_SYMBOL_HIDING
void DDRMockTest::Later(int seconds)
{
  ares_server_t *server =
    static_cast<ares_server_t *>(ares_slist_first_val(channel_->servers));
  ares_timeval_t now;
  ares_tvnow(&now);
  now.sec += seconds;
  ares_ddr_discover(server, &now);
}

/* There is some time to spare as the test itself takes a while, too */
void DDRMockTest::ExpectLifetime(int seconds)
{
  EXPECT_CALL(server_, OnRequest("name.test", T_A)).Times(testing::AtMost(1));
  EXPECT_CALL(server_, OnRequest(kDiscovery, ARES_REC_TYPE_SVCB)).Times(0);
  Later(seconds - 20);
  Lookup();
  testing::Mock::VerifyAndClearExpectations(&server_);
  Later(seconds);
}

void DDRMockTest::ExpectExpired()
{
  EXPECT_CALL(server_, OnRequest("name.test", T_A)).Times(testing::AtMost(1));
  EXPECT_CALL(server_, OnRequest(kDiscovery, ARES_REC_TYPE_SVCB));
  Lookup();
  testing::Mock::VerifyAndClearExpectations(&server_);
}
#endif

void DDRMockTest::ProcessServers()
{
  for (;;) {
    std::set<ares_socket_t> server_fds = fds();
    fd_set                  readers;
    struct timeval          tv;
    int                     nfds = 0;
    FD_ZERO(&readers);
    for (ares_socket_t fd : server_fds) {
      FD_SET(fd, &readers);
      if (static_cast<int>(fd) >= nfds) {
        nfds = static_cast<int>(fd) + 1;
      }
    }
    tv.tv_sec  = 0;
    tv.tv_usec = 20000;
    if (select(nfds, &readers, NULL, NULL, &tv) <= 0) {
      break;
    }
    for (ares_socket_t fd : server_fds) {
      if (FD_ISSET(fd, &readers)) {
        ProcessFD(fd);
      }
    }
  }
}

bool DDRMockTest::ProcessChannel(int usec)
{
  fd_set         readers;
  fd_set         writers;
  struct timeval tv;
  int            nfds;
  int            ready;

  FD_ZERO(&readers);
  FD_ZERO(&writers);
  nfds       = ares_fds(channel_, &readers, &writers);
  tv.tv_sec  = usec / 1000000;
  tv.tv_usec = usec % 1000000;
  ready      = select(nfds, &readers, &writers, NULL, &tv);
  ares_process(channel_, &readers, &writers);
  return ready > 0;
}

void DDRMockTest::ProcessTogether()
{
  ProcessServers();
  ProcessChannel(0);
}

class DDRFlagOffMockTest : public DDRMockTest {
public:
  DDRFlagOffMockTest() : DDRMockTest(1, ARES_FLAG_EDNS)
  {
  }
};

TEST_F(DDRFlagOffMockTest, NoDiscovery)
{
  EXPECT_CALL(server_, OnRequest(testing::_, ARES_REC_TYPE_SVCB)).Times(0);
  EXPECT_CALL(server_, OnRequest("name.test", T_A));
  Lookup();
}

/* The time to answer includes that to open the connection, as it always did */
TEST_F(DDRFlagOffMockTest, SlowConnect)
{
  QueryResult    result;
  struct timeval tv;
  ares_set_socket_callback(
    channel_,
    [](ares_socket_t, int, void *) -> int {
      ares_sleep_time(400);
      return 0;
    },
    NULL);
  Start(&result);
  ASSERT_NE(nullptr, ares_timeout(channel_, NULL, &tv));
  EXPECT_GE(700, tv.tv_sec * 1000 + tv.tv_usec / 1000);
  ares_cancel(channel_);
}

#ifndef CARES_USE_CRYPTO
TEST_F(DDRMockTest, NoDiscoveryWithoutTLSSupport)
{
  EXPECT_CALL(server_, OnRequest(testing::_, ARES_REC_TYPE_SVCB)).Times(0);
  EXPECT_CALL(server_, OnRequest("name.test", T_A));
  Lookup();
}
#else

/* DNS over TLS at the loopback address, or an alias if the port is 0 */
struct DNSDesignationRR : public DNSRR {
  DNSDesignationRR(const std::string &name, const std::string &target, int port,
                   int ttl)
    : DNSRR(name, static_cast<ares_dns_rec_type_t>(ARES_REC_TYPE_SVCB), ttl),
      target_(target), port_(port)
  {
  }

  std::vector<byte> data(const ares_dns_record_t *dnsrec) const override
  {
    std::vector<byte> data = DNSRR::data(dnsrec);
    std::vector<byte> rdata;
    std::vector<byte> target = EncodeString(target_);
    PushInt16(&rdata, port_ != 0 ? 1 : 0);
    rdata.insert(rdata.end(), target.begin(), target.end());
    if (port_ != 0) {
      const std::vector<byte> alpn  = { 3, 'd', 'o', 't' };
      const std::vector<byte> hint4 = { 127, 0, 0, 1 };
      std::vector<byte>       hint6(16, 0);
      hint6[15] = 1;
      PushParam(&rdata, ARES_SVCB_PARAM_ALPN, alpn);
      PushParam(&rdata, ARES_SVCB_PARAM_PORT,
                { static_cast<byte>(port_ >> 8), static_cast<byte>(port_) });
      PushParam(&rdata, ARES_SVCB_PARAM_IPV4HINT, hint4);
      PushParam(&rdata, ARES_SVCB_PARAM_IPV6HINT, hint6);
    }
    PushInt16(&data, static_cast<int>(rdata.size()));
    data.insert(data.end(), rdata.begin(), rdata.end());
    return data;
  }

private:
  static void PushParam(std::vector<byte> *data, int key,
                        const std::vector<byte> &value)
  {
    PushInt16(data, key);
    PushInt16(data, static_cast<int>(value.size()));
    data->insert(data->end(), value.begin(), value.end());
  }

  std::string target_;
  int         port_;
};

void SetDesignation(DNSPacket *rsp, const std::string &name,
                    const std::string &target, int port, int ttl)
{
  rsp->set_response()
    .set_aa()
    .add_question(new DNSQuestion(name, ARES_REC_TYPE_SVCB))
    .add_answer(new DNSDesignationRR(name, target, port, ttl));
}

class DDRFamilyMockTest : public DDRMockTest,
                          public ::testing::WithParamInterface<int> {
public:
  DDRFamilyMockTest()
    : DDRMockTest(1, ARES_FLAG_DNS_DDR | ARES_FLAG_EDNS, 1, GetParam())
  {
  }
};

/* The server is asked once, before the query of the application is sent.  A
 * designation that doesn't work does not change how queries are sent. */
TEST_P(DDRFamilyMockTest, Candidate)
{
  InSequence seq;
  DNSPacket  designation;
  SetDesignation(&designation, kDiscovery, "dot.test", 853);

  EXPECT_CALL(server_, OnRequest(kDiscovery, ARES_REC_TYPE_SVCB))
    .WillOnce(SetReply(&server_, &designation));
  EXPECT_CALL(server_, OnRequest("name.test", T_A)).Times(2);

  Lookup();
  EXPECT_EQ(1, socket_.attempts);
  Lookup();
  EXPECT_EQ(1, socket_.attempts);
  EXPECT_FALSE(server_.LastRequestTCP());
}

INSTANTIATE_TEST_SUITE_P(AddressFamilies, DDRFamilyMockTest,
                         ::testing::ValuesIn(ares::test::families),
                         PrintFamily);

TEST_F(DDRMockTest, NoDesignation)
{
  EXPECT_CALL(server_, OnRequest(kDiscovery, ARES_REC_TYPE_SVCB)).Times(1);
  EXPECT_CALL(server_, OnRequest("name.test", T_A)).Times(2);
  Lookup();
  Lookup();
  EXPECT_EQ(0, socket_.attempts);
}

/* RFC 9461 section 4.2 */
TEST_F(DDRMockTest, OtherPort)
{
  DNSPacket designation;
  SetDesignation(&designation, kDiscovery, "dot.test", 8443);
  EXPECT_CALL(server_, OnRequest("name.test", T_A));
  EXPECT_CALL(server_, OnRequest(kDiscovery, ARES_REC_TYPE_SVCB))
    .WillOnce(SetReply(&server_, &designation));
  Lookup();
  EXPECT_EQ(0, socket_.attempts);
}

TEST_F(DDRMockTest, ChannelEDNS)
{
  EXPECT_CALL(server_, OnRequest("name.test", T_A));
  EXPECT_CALL(server_, OnRequest(kDiscovery, ARES_REC_TYPE_SVCB))
    .WillOnce([this] {
      const std::vector<byte> &wire    = server_.LastRequest();
      ares_dns_record_t       *request = NULL;
      ASSERT_EQ(ARES_SUCCESS,
                ares_dns_parse(wire.data(), wire.size(), 0, &request));
      const ares_dns_rr_t *opt =
        ares_dns_record_rr_get(request, ARES_SECTION_ADDITIONAL, 0);
      EXPECT_NE(nullptr, opt);
      if (opt != NULL) {
        EXPECT_EQ(1400, ares_dns_rr_get_u16(opt, ARES_RR_OPT_UDP_SIZE));
      }
      ares_dns_record_destroy(request);
      server_.SetReply(&nodata_);
    });
  Lookup();
}

/* Concurrent queries cause a single discovery and both wait for it.  It counts
 * as an active query. */
TEST_F(DDRMockTest, Concurrent)
{
  InSequence                  seq;
  QueryResult                 results[2];
  std::vector<unsigned short> started;
  std::vector<unsigned short> sent;
  EXPECT_CALL(server_, OnRequest(kDiscovery, ARES_REC_TYPE_SVCB));
  EXPECT_CALL(server_, OnRequest("name.test", T_A))
    .Times(2)
    .WillRepeatedly(DoAll(
      InvokeWithoutArgs([&]() {
        const std::vector<byte> &wire = server_.LastRequest();
        sent.push_back(static_cast<unsigned short>((wire[0] << 8) + wire[1]));
      }),
      SetReply(&server_, &answer_)));
  for (QueryResult &result : results) {
    unsigned short id = 0;
    EXPECT_EQ(ARES_SUCCESS,
              ares_query_dnsrec(channel_, "name.test", ARES_CLASS_IN,
                                ARES_REC_TYPE_A, QueryCallback, &result, &id));
    started.push_back(id);
  }
  EXPECT_EQ(3, ares_queue_active_queries(channel_));
  if (ares_threadsafety()) {
    EXPECT_EQ(ARES_ETIMEOUT, ares_queue_wait_empty(channel_, 1));
  }
  Process();
  for (const QueryResult &result : results) {
    EXPECT_TRUE(result.done_);
    EXPECT_EQ(ARES_SUCCESS, result.status_);
    EXPECT_EQ(0, result.timeouts_);
  }
  EXPECT_EQ(started, sent);
  EXPECT_EQ(2, states_.good);
  EXPECT_EQ(0, states_.failed);
}

class DDRLongTimeoutMockTest : public DDRMockTest {
public:
  DDRLongTimeoutMockTest()
    : DDRMockTest(1, ARES_FLAG_DNS_DDR, 1, AF_INET, 0, 5000)
  {
  }
};

/* A query waits for 2 seconds at most.  They start with the discovery, not with
 * the query. */
TEST_F(DDRLongTimeoutMockTest, WaitLimit)
{
  QueryResult    results[2];
  struct timeval tv;
  for (QueryResult &result : results) {
    Start(&result);
    ASSERT_NE(nullptr, ares_timeout(channel_, NULL, &tv));
    EXPECT_GE(2000, tv.tv_sec * 1000 + tv.tv_usec / 1000);
    ares_sleep_time(50);
  }
  /* The discovery has the last timeout */
  ares_slist_node_t *node = ares_slist_node_first(channel_->queries_by_timeout);
  const ares_query_t *first =
    static_cast<const ares_query_t *>(ares_slist_node_val(node));
  const ares_query_t *second = static_cast<const ares_query_t *>(
    ares_slist_node_val(ares_slist_node_next(node)));
  EXPECT_EQ(first->timeout.sec, second->timeout.sec);
  EXPECT_EQ(first->timeout.usec, second->timeout.usec);
  ares_cancel(channel_);
  for (const QueryResult &result : results) {
    EXPECT_EQ(ARES_ECANCELLED, result.status_);
  }
}

/* RFC 9460 section 2.4.2 */
TEST_F(DDRMockTest, Alias)
{
  InSequence seq;
  DNSPacket  alias;
  DNSPacket  designation;
  SetDesignation(&alias, kDiscovery, "alias.test", 0);
  SetDesignation(&designation, "alias.test", "dot.test", 853);

  EXPECT_CALL(server_, OnRequest(kDiscovery, ARES_REC_TYPE_SVCB))
    .WillOnce(SetReply(&server_, &alias));
  EXPECT_CALL(server_, OnRequest("alias.test", ARES_REC_TYPE_SVCB))
    .WillOnce(SetReply(&server_, &designation));
  EXPECT_CALL(server_, OnRequest("name.test", T_A));
  Lookup();
  EXPECT_EQ(1, socket_.attempts);
}

/* Opening the connection to the service takes long if the CA certificates have
 * to be loaded.  A query that waited has the usual time for an answer after
 * that. */
TEST_F(DDRMockTest, SlowConnect)
{
  DNSPacket designation;
  SetDesignation(&designation, kDiscovery, "dot.test", 853);
  socket_.on_connect = [] { ares_sleep_time(1100); };

  EXPECT_CALL(server_, OnRequest(kDiscovery, ARES_REC_TYPE_SVCB))
    .WillOnce(SetReply(&server_, &designation));
  EXPECT_CALL(server_, OnRequest("name.test", T_A));
  Lookup();
  EXPECT_EQ(1, socket_.attempts);
}

TEST_F(DDRMockTest, AliasLimit)
{
  DNSPacket alias;
  DNSPacket loop;
  SetDesignation(&alias, kDiscovery, "loop.test", 0);
  SetDesignation(&loop, "loop.test", "loop.test", 0);

  EXPECT_CALL(server_, OnRequest("name.test", T_A));
  EXPECT_CALL(server_, OnRequest(kDiscovery, ARES_REC_TYPE_SVCB))
    .WillOnce(SetReply(&server_, &alias));
  EXPECT_CALL(server_, OnRequest("loop.test", ARES_REC_TYPE_SVCB))
    .Times(4)
    .WillRepeatedly(SetReply(&server_, &loop));
  Lookup();
  EXPECT_EQ(0, socket_.attempts);
}

TEST_F(DDRMockTest, CancelThenDiscoverAgain)
{
  QueryResult result;
  EXPECT_CALL(server_, OnRequest("name.test", T_A)).Times(1);
  EXPECT_CALL(server_, OnRequest(kDiscovery, ARES_REC_TYPE_SVCB)).Times(2);
  Start(&result);
  EXPECT_EQ(2, ares_queue_active_queries(channel_));
  ares_cancel(channel_);
  EXPECT_TRUE(result.done_);
  EXPECT_EQ(ARES_ECANCELLED, result.status_);
  EXPECT_EQ(0, ares_queue_active_queries(channel_));
  Lookup();
}

/* The same, before the question has been sent */
TEST_F(DDRMockTest, CancelBeforeDiscovery)
{
  QueryResult result;
  EXPECT_CALL(server_, OnRequest("name.test", T_A)).Times(1);
  EXPECT_CALL(server_, OnRequest(kDiscovery, ARES_REC_TYPE_SVCB));
  ares_set_query_enqueue_cb(
    channel_,
    [](void *arg) { ares_cancel(static_cast<ares_channel_t *>(arg)); },
    channel_);
  Start(&result);
  EXPECT_TRUE(result.done_);
  EXPECT_EQ(ARES_ECANCELLED, result.status_);
  EXPECT_EQ(0, ares_queue_active_queries(channel_));
  ares_set_query_enqueue_cb(channel_, NULL, NULL);
  Lookup();
}

/* A query that is started while others are cancelled does not wait for a
 * discovery that is going to be cancelled as well */
TEST_F(DDRMockTest, CancelThenQueryInCallback)
{
  struct Next {
    DDRMockTest *test;
    QueryResult  result;
  } next = { this, {} };

  EXPECT_CALL(server_, OnRequest("name.test", T_A)).Times(1);
  EXPECT_CALL(server_, OnRequest(kDiscovery, ARES_REC_TYPE_SVCB)).Times(2);
  ares_query_dnsrec(
    channel_, "name.test", ARES_CLASS_IN, ARES_REC_TYPE_A,
    [](void *arg, ares_status_t status, size_t, const ares_dns_record_t *) {
      Next *n = static_cast<Next *>(arg);
      EXPECT_EQ(ARES_ECANCELLED, status);
      n->test->Start(&n->result);
    },
    &next, NULL);
  ares_cancel(channel_);
  EXPECT_EQ(2, ares_queue_active_queries(channel_));
  Process();
  EXPECT_TRUE(next.result.done_);
  EXPECT_EQ(ARES_SUCCESS, next.result.status_);
}

/* If the question can't be sent, there is no connection that an application
 * could wait for, so the query has to go on at once */
TEST_F(DDRMockTest, NoConnection)
{
  QueryResult result;
  ares_set_socket_callback(
    channel_, [](ares_socket_t, int, void *) -> int { return -1; }, NULL);
  Start(&result);
  EXPECT_TRUE(result.done_);
  EXPECT_EQ(ARES_ECONNREFUSED, result.status_);
  EXPECT_EQ(0, ares_queue_active_queries(channel_));
}

TEST_F(DDRMockTest, DestroyWhileDiscovering)
{
  QueryResult result;
  Start(&result);
  EXPECT_EQ(2, ares_queue_active_queries(channel_));
  ares_destroy(channel_);
  channel_ = NULL;
  EXPECT_TRUE(result.done_);
  EXPECT_EQ(ARES_EDESTRUCTION, result.status_);
}

/* The answer to a discovery from before a reset says nothing about the network
 * the channel is on now, even if it arrives last.  A query that was waiting for
 * it is sent, and is what causes the next one. */
TEST_F(DDRMockTest, ReinitWhileDiscovering)
{
  DNSPacket      designation;
  QueryResult    result;
  unsigned short old_qid = 0;
  SetDesignation(&designation, kDiscovery, "dot.test", 853);

  EXPECT_CALL(server_, OnRequest("name.test", T_A)).Times(2);
  EXPECT_CALL(server_, OnRequest(kDiscovery, ARES_REC_TYPE_SVCB))
    .WillOnce(DoAll(InvokeWithoutArgs([&]() {
                      const std::vector<byte> &wire = server_.LastRequest();
                      old_qid =
                        static_cast<unsigned short>((wire[0] << 8) | wire[1]);
                    }),
                    SetReplyData(&server_, std::vector<byte>())))
    .WillOnce(DoAll(InvokeWithoutArgs([&]() {
                      const std::vector<byte> &wire = server_.LastRequest();
                      server_.SendUnsolicited(
                        &nodata_,
                        static_cast<unsigned short>((wire[0] << 8) | wire[1]));
                      server_.SendUnsolicited(&designation, old_qid);
                    }),
                    SetReplyData(&server_, std::vector<byte>())));

  struct timeval tv;
  int            enqueued = 0;
  Start(&result);
  ares_set_query_enqueue_cb(
    channel_, [](void *arg) { ++*static_cast<int *>(arg); }, &enqueued);
  EXPECT_EQ(ARES_SUCCESS, ares_reinit(channel_));
  EXPECT_EQ(1, enqueued);
  ares_set_query_enqueue_cb(channel_, NULL, NULL);
  EXPECT_EQ(2, ares_queue_active_queries(channel_));
  ASSERT_NE(nullptr, ares_timeout(channel_, NULL, &tv));
  EXPECT_EQ(0, tv.tv_sec);
  EXPECT_EQ(0, tv.tv_usec);
  Lookup();
  EXPECT_TRUE(result.done_);
  EXPECT_EQ(ARES_SUCCESS, result.status_);
  EXPECT_EQ(0, socket_.attempts);
}

TEST_F(DDRMockTest, RestoreDiscoversAgain)
{
  EXPECT_CALL(server_, OnRequest("name.test", T_A)).Times(2);
  EXPECT_CALL(server_, OnRequest(kDiscovery, ARES_REC_TYPE_SVCB)).Times(2);
  Lookup();
  EXPECT_EQ(ARES_SUCCESS, ares_reinit_after_restore(channel_));
  Lookup();
}

TEST_F(DDRMockTest, SameServersKeepState)
{
  struct ares_addr_port_node *servers = NULL;
  EXPECT_CALL(server_, OnRequest("name.test", T_A)).Times(2);
  EXPECT_CALL(server_, OnRequest(kDiscovery, ARES_REC_TYPE_SVCB)).Times(1);
  Lookup();
  EXPECT_EQ(ARES_SUCCESS, ares_get_servers_ports(channel_, &servers));
  EXPECT_EQ(ARES_SUCCESS, ares_set_servers_ports(channel_, servers));
  ares_free_data(servers);
  Lookup();
}

/* A configured DNS over TLS server needs no discovery, and a server that no
 * query is sent to is left alone. */
TEST_F(DDRMockTest, ConfiguredDoT)
{
  tls_ctx_ = TlsServerCtx::Create(kTlsCertIPv4);
  if (!tls_ctx_) {
    GTEST_SKIP() << "Mock TLS server unavailable";
  }
  NiceMockServer dot(AF_INET, 0);
  dot.SetTLSCtx(tls_ctx_);
  ASSERT_EQ(
    ARES_SUCCESS,
    ares_set_servers_csv(
      channel_,
      ("dns+tls://127.0.0.1:" + std::to_string(dot.tcpport()) +
       "?verify=opportunistic,127.0.0.1:" + std::to_string(server_.udpport()))
        .c_str()));
  QueryResult result;
  EXPECT_CALL(server_, OnRequest(testing::_, testing::_)).Times(0);
  Start(&result);
  EXPECT_EQ(1, ares_queue_active_queries(channel_));
  ares_cancel(channel_);
}

class DDRCacheMockTest : public DDRMockTest {
public:
  DDRCacheMockTest() : DDRMockTest(1, ARES_FLAG_DNS_DDR, 1, AF_INET, 600)
  {
  }
};

/* The answer depends on the server, so it is kept out of the cache that all
 * servers share */
TEST_F(DDRCacheMockTest, AnswerNotCached)
{
  DNSPacket   designation;
  QueryResult result;
  SetDesignation(&designation, kDiscovery, "dot.test", 853);
  EXPECT_CALL(server_, OnRequest("name.test", T_A)).Times(1);
  EXPECT_CALL(server_, OnRequest(kDiscovery, ARES_REC_TYPE_SVCB))
    .Times(2)
    .WillRepeatedly(SetReply(&server_, &designation));
  Lookup();
  Lookup();
  ares_query_dnsrec(channel_, kDiscovery, ARES_CLASS_IN, ARES_REC_TYPE_SVCB,
                    QueryCallback, &result, NULL);
  Process();
  EXPECT_TRUE(result.done_);
  EXPECT_EQ(ARES_SUCCESS, result.status_);
}

class DDRTwoServersMockTest : public DDRMockTest {
public:
  explicit DDRTwoServersMockTest(int flags = ARES_FLAG_DNS_DDR, int tries = 4,
                                 int timeout = 1000)
    : DDRMockTest(2, flags, tries, AF_INET, 0, timeout)
  {
    truncated_.set_response().set_aa().set_tc().add_question(
      new DNSQuestion(kDiscovery, ARES_REC_TYPE_SVCB));
  }

  /* Discovery failed, which must not have had an effect on the order of the
   * servers or have been reported.  Only the queries were. */
  void CheckOrder()
  {
    EXPECT_CALL(server_, OnRequest("name.test", T_A)).Times(2);
    EXPECT_CALL(*servers_[1], OnRequest(testing::_, testing::_)).Times(0);
    Lookup();
    EXPECT_EQ(0, socket_.attempts);
    Lookup();
    EXPECT_EQ(2, states_.good);
    EXPECT_EQ(0, states_.failed);
  }

protected:
  DNSPacket truncated_;
};

/* If there is no answer, the same server is asked again.  An error response is
 * an answer. */
TEST_F(DDRTwoServersMockTest, FailureKeepsOrder)
{
  DNSPacket servfail;
  servfail.set_response().set_rcode(SERVFAIL).add_question(
    new DNSQuestion(kDiscovery, ARES_REC_TYPE_SVCB));
  EXPECT_CALL(server_, OnRequest(kDiscovery, ARES_REC_TYPE_SVCB))
    .WillOnce(SetReplyData(&server_, std::vector<byte>()))
    .WillOnce(SetReply(&server_, &servfail));
  CheckOrder();
}

/* Discovery starts over if there is no answer for the target of an alias.  The
 * query waits no longer than it would for an answer, so it is sent first. */
TEST_F(DDRTwoServersMockTest, AliasUnanswered)
{
  InSequence seq;
  DNSPacket  alias;
  DNSPacket  designation;
  SetDesignation(&alias, kDiscovery, "alias.test", 0);
  SetDesignation(&designation, "alias.test", "dot.test", 853);

  EXPECT_CALL(server_, OnRequest(kDiscovery, ARES_REC_TYPE_SVCB))
    .WillOnce(SetReply(&server_, &alias));
  EXPECT_CALL(server_, OnRequest("alias.test", ARES_REC_TYPE_SVCB))
    .WillOnce(SetReplyData(&server_, std::vector<byte>()));
  EXPECT_CALL(server_, OnRequest("name.test", T_A));
  EXPECT_CALL(server_, OnRequest(kDiscovery, ARES_REC_TYPE_SVCB))
    .WillOnce(SetReply(&server_, &alias));
  EXPECT_CALL(server_, OnRequest("alias.test", ARES_REC_TYPE_SVCB))
    .WillOnce(SetReply(&server_, &designation));
  Lookup();
  EXPECT_EQ(1, socket_.attempts);
}

TEST_F(DDRTwoServersMockTest, TCPOpenFailureKeepsOrder)
{
  ares_set_socket_callback(
    channel_,
    [](ares_socket_t, int type, void *) -> int {
      return type == SOCK_STREAM ? -1 : 0;
    },
    NULL);
  EXPECT_CALL(server_, OnRequest(kDiscovery, ARES_REC_TYPE_SVCB))
    .Times(3)
    .WillRepeatedly(SetReply(&server_, &truncated_));
  CheckOrder();
}

TEST_F(DDRTwoServersMockTest, TCPDisconnectKeepsOrder)
{
  /* Three tries at most, each over UDP and then TCP */
  EXPECT_CALL(server_, OnRequest(kDiscovery, ARES_REC_TYPE_SVCB))
    .Times(6)
    .WillRepeatedly([this] {
      if (server_.LastRequestTCP()) {
        server_.Disconnect();
        server_.SetReplyData(std::vector<byte>());
      } else {
        server_.SetReply(&truncated_);
      }
    });
  CheckOrder();
}

TEST_F(DDRTwoServersMockTest, TruncatedReply)
{
  DNSPacket designation;
  SetDesignation(&designation, kDiscovery, "dot.test", 853);
  EXPECT_CALL(server_, OnRequest("name.test", T_A));
  EXPECT_CALL(server_, OnRequest(kDiscovery, ARES_REC_TYPE_SVCB))
    .WillOnce(SetReply(&server_, &truncated_))
    .WillOnce(DoAll(
      InvokeWithoutArgs([this]() { EXPECT_TRUE(server_.LastRequestTCP()); }),
      SetReply(&server_, &designation)));
  EXPECT_CALL(*servers_[1], OnRequest(testing::_, testing::_)).Times(0);
  Lookup();
  EXPECT_EQ(1, socket_.attempts);
}

/* Each server is asked itself, when there is a query for it.  The one that
 * moves on to it does not wait another time. */
TEST_F(DDRTwoServersMockTest, Failover)
{
  InSequence seq;
  DNSPacket  servfail;
  servfail.set_response().set_rcode(SERVFAIL).add_question(
    new DNSQuestion("name.test", T_A));
  EXPECT_CALL(server_, OnRequest(kDiscovery, ARES_REC_TYPE_SVCB));
  EXPECT_CALL(server_, OnRequest("name.test", T_A))
    .WillOnce(SetReply(&server_, &servfail));
  EXPECT_CALL(*servers_[1], OnRequest("name.test", T_A));
  EXPECT_CALL(*servers_[1], OnRequest(kDiscovery, ARES_REC_TYPE_SVCB));
  Lookup();
}

/* That includes a query that could not be sent to the first one */
TEST_F(DDRTwoServersMockTest, FailedSendDoesNotWait)
{
  InSequence seq;
  EXPECT_CALL(server_, OnRequest(kDiscovery, ARES_REC_TYPE_SVCB));
  EXPECT_CALL(server_, OnRequest("name.test", T_A));
  EXPECT_CALL(*servers_[1], OnRequest("name.test", T_A));
  EXPECT_CALL(*servers_[1], OnRequest(kDiscovery, ARES_REC_TYPE_SVCB));
  Lookup();
  socket_.fail_send = 1;
  Lookup();
  EXPECT_EQ(1, states_.failed);
}

/* The result for one server is not what a query for the other one waits for */
TEST_F(DDRTwoServersMockTest, WaitForOwnServer)
{
  QueryResult first;
  QueryResult second;
  char       *servers = ares_get_servers_csv(channel_);
  ASSERT_NE(nullptr, servers);
  const std::string both  = servers;
  const size_t      comma = both.find(',');
  ares_free_string(servers);

  EXPECT_CALL(server_, OnRequest(kDiscovery, ARES_REC_TYPE_SVCB))
    .WillRepeatedly(SetReplyData(&server_, std::vector<byte>()));
  EXPECT_CALL(server_, OnRequest("name.test", T_A))
    .WillOnce(DoAll(InvokeWithoutArgs([&]() { EXPECT_TRUE(second.done_); }),
                    SetReply(&server_, &answer_)));
  EXPECT_CALL(*servers_[1], OnRequest(kDiscovery, ARES_REC_TYPE_SVCB));
  EXPECT_CALL(*servers_[1], OnRequest("name.test", T_A));
  Start(&first);
  ASSERT_EQ(ARES_SUCCESS,
            ares_set_servers_ports_csv(
              channel_,
              (both.substr(comma + 1) + "," + both.substr(0, comma)).c_str()));
  Start(&second);
  Process(1500);
  EXPECT_EQ(ARES_SUCCESS, first.status_);
  EXPECT_EQ(ARES_SUCCESS, second.status_);
}

/* A server that failed in the meantime is not the best choice any more */
TEST_F(DDRTwoServersMockTest, ServerFailsWhileWaiting)
{
  QueryResult first;
  QueryResult second;
  DNSPacket   servfail;
  servfail.set_response().set_rcode(SERVFAIL).add_question(
    new DNSQuestion("name.test", T_A));
  EXPECT_CALL(server_, OnRequest(kDiscovery, ARES_REC_TYPE_SVCB))
    .WillOnce(SetReply(&server_, &nodata_))
    .WillOnce(DoAll(InvokeWithoutArgs([&]() {
                      /* The failure was sent before, on another connection.
                       * That does not mean that it is received first. */
                      while (states_.failed == 0 && ProcessChannel(1000000)) {
                      }
                      EXPECT_EQ(1, states_.failed);
                    }),
                    SetReply(&server_, &nodata_)));
  EXPECT_CALL(server_, OnRequest("name.test", T_A))
    .WillOnce(DoAll(InvokeWithoutArgs([&]() {
                      EXPECT_EQ(ARES_SUCCESS,
                                ares_reinit_after_restore(channel_));
                      Start(&second);
                    }),
                    SetReply(&server_, &servfail)));
  EXPECT_CALL(*servers_[1], OnRequest(kDiscovery, ARES_REC_TYPE_SVCB));
  EXPECT_CALL(*servers_[1], OnRequest("name.test", T_A)).Times(2);
  Start(&first);
  Process();
  EXPECT_EQ(ARES_SUCCESS, first.status_);
  EXPECT_EQ(ARES_SUCCESS, second.status_);
}

/* Running out of memory does not keep the server from being asked later */
TEST_F(DDRMockTest, DiscoverAgainAfterOutOfMemory)
{
  DNSPacket designation;
  SetDesignation(&designation, kDiscovery, "dot.test", 853);
  EXPECT_CALL(server_, OnRequest("name.test", T_A)).Times(testing::AnyNumber());
  EXPECT_CALL(server_, OnRequest(kDiscovery, ARES_REC_TYPE_SVCB))
    .WillRepeatedly(SetReply(&server_, &designation));
  for (int i = 1; i <= 64; i++) {
    QueryResult result;
    const int   attempts = socket_.attempts;
    ASSERT_EQ(ARES_SUCCESS, ares_reinit_after_restore(channel_));
    SetAllocFail(i);
    Start(&result);
    Process();
    ClearFails();
    EXPECT_TRUE(result.done_);
    Lookup();
    EXPECT_LT(attempts, socket_.attempts);
  }
}

#  ifndef CARES_SYMBOL_HIDING
/* The server is asked again after an hour.  The query that causes it does not
 * wait this time. */
TEST_F(DDRMockTest, NoDesignationExpires)
{
  DNSPacket nxdomain;
  DNSPacket other;
  nxdomain.set_response().set_rcode(NXDOMAIN).add_question(
    new DNSQuestion(kDiscovery, ARES_REC_TYPE_SVCB));
  SetDesignation(&other, kDiscovery, "dot.test", 8443);
  for (const DNSPacket *reply : { &nodata_, &nxdomain, &other }) {
    ON_CALL(server_, OnRequest(kDiscovery, ARES_REC_TYPE_SVCB))
      .WillByDefault(SetReply(&server_, reply));
    Lookup();
    ExpectLifetime(3600);
    {
      InSequence seq;
      EXPECT_CALL(server_, OnRequest("name.test", T_A));
      EXPECT_CALL(server_, OnRequest(kDiscovery, ARES_REC_TYPE_SVCB));
    }
    Lookup();
    ExpectLifetime(3600);
    ExpectExpired();
    EXPECT_EQ(ARES_SUCCESS, ares_reinit_after_restore(channel_));
  }
  EXPECT_EQ(0, socket_.attempts);
}

/* The time to the next attempt doubles up to an hour.  It starts over after an
 * answer and after a reset. */
TEST_F(DDRMockTest, BackOff)
{
  DNSPacket refused;
  refused.set_response().set_rcode(REFUSED).add_question(
    new DNSQuestion(kDiscovery, ARES_REC_TYPE_SVCB));
  ON_CALL(server_, OnRequest(kDiscovery, ARES_REC_TYPE_SVCB))
    .WillByDefault(SetReply(&server_, &refused));
  for (int seconds : { 60, 120, 240, 480, 960, 1920, 3600, 3600 }) {
    EXPECT_CALL(server_, OnRequest("name.test", T_A));
    EXPECT_CALL(server_, OnRequest(kDiscovery, ARES_REC_TYPE_SVCB));
    Lookup();
    ExpectLifetime(seconds);
  }

  EXPECT_CALL(server_, OnRequest("name.test", T_A)).Times(testing::AnyNumber());
  EXPECT_CALL(server_, OnRequest(kDiscovery, ARES_REC_TYPE_SVCB))
    .WillOnce(SetReply(&server_, &nodata_));
  Lookup();
  ExpectLifetime(3600);
  ExpectExpired();
  ExpectLifetime(60);
  ExpectExpired();
  EXPECT_EQ(ARES_SUCCESS, ares_reinit_after_restore(channel_));
  Lookup();
  ExpectLifetime(60);
  ExpectExpired();
  EXPECT_EQ(0, states_.failed);
}

/* What was known before the reset does not matter: the server is asked again
 * and the query waits */
TEST_F(DDRMockTest, CancelAfterReset)
{
  QueryResult result;
  Lookup();
  EXPECT_EQ(ARES_SUCCESS, ares_reinit_after_restore(channel_));
  Start(&result);
  ares_cancel(channel_);
  EXPECT_EQ(ARES_ECANCELLED, result.status_);

  /* The server gets what was cancelled as well */
  InSequence seq;
  EXPECT_CALL(server_, OnRequest(kDiscovery, ARES_REC_TYPE_SVCB)).Times(2);
  EXPECT_CALL(server_, OnRequest("name.test", T_A));
  Lookup();
}

/* The next query asks again, and does not wait either */
TEST_F(DDRMockTest, CancelWhileDiscoveringAgain)
{
  QueryResult result;
  Lookup();
  Later(3600);
  Start(&result);
  EXPECT_EQ(2, ares_queue_active_queries(channel_));
  ares_cancel(channel_);
  EXPECT_EQ(ARES_ECANCELLED, result.status_);

  /* The server gets what was cancelled as well */
  InSequence seq;
  for (int i = 0; i < 2; i++) {
    EXPECT_CALL(server_, OnRequest("name.test", T_A));
    EXPECT_CALL(server_, OnRequest(kDiscovery, ARES_REC_TYPE_SVCB));
  }
  Later(3600);
  Lookup();
}
#  endif

/* The discovery of a removed server ends, the query moves on at once */
TEST_F(DDRTwoServersMockTest, RemoveServerWhileDiscovering)
{
  QueryResult result;
  EXPECT_CALL(*servers_[1], OnRequest("name.test", T_A));
  EXPECT_CALL(*servers_[1], OnRequest(kDiscovery, ARES_REC_TYPE_SVCB));
  Start(&result);
  EXPECT_EQ(2, ares_queue_active_queries(channel_));
  EXPECT_EQ(ARES_SUCCESS,
            ares_set_servers_ports_csv(
              channel_,
              ("127.0.0.1:" + std::to_string(servers_[1]->udpport())).c_str()));
  EXPECT_EQ(2, ares_queue_active_queries(channel_));
  Process();
  EXPECT_TRUE(result.done_);
  EXPECT_EQ(ARES_SUCCESS, result.status_);
}

/* The limit is over, but nobody looked at the timeouts since.  Something else
 * is the first of them, which must not make another query wait. */
TEST_F(DDRTwoServersMockTest, StartAfterLimit)
{
  const std::vector<byte> nothing;
  QueryResult             results[3];
  size_t                  parked  = 0;
  char                   *servers = ares_get_servers_csv(channel_);
  ASSERT_NE(nullptr, servers);
  const std::string both  = servers;
  const size_t      comma = both.find(',');
  ares_free_string(servers);

  Lookup();
  EXPECT_CALL(server_, OnRequest("name.test", T_A))
    .WillRepeatedly(SetReplyData(&server_, nothing));
  EXPECT_CALL(*servers_[1], OnRequest(kDiscovery, ARES_REC_TYPE_SVCB))
    .WillRepeatedly(SetReplyData(servers_[1].get(), nothing));
  EXPECT_CALL(*servers_[1], OnRequest("name.test", T_A))
    .Times(testing::AtLeast(2));
  Start(&results[0]);
  ares_sleep_time(20);
  ASSERT_EQ(ARES_SUCCESS,
            ares_set_servers_ports_csv(
              channel_,
              (both.substr(comma + 1) + "," + both.substr(0, comma)).c_str()));
  Start(&results[1]);
  ares_sleep_time(1100);
  Start(&results[2]);

  for (ares_slist_node_t *node =
         ares_slist_node_first(channel_->queries_by_timeout);
       node != nullptr; node = ares_slist_node_next(node)) {
    const ares_query_t *query =
      static_cast<const ares_query_t *>(ares_slist_node_val(node));
    parked += query->conn == nullptr ? 1 : 0;
  }
  EXPECT_EQ(1U, parked);

  Process();
  EXPECT_EQ(ARES_SUCCESS, results[1].status_);
  EXPECT_EQ(0, results[1].timeouts_);
  EXPECT_EQ(ARES_SUCCESS, results[2].status_);
}

/* A probe has the question of the query, so the server is asked first whether
 * there is a need to send it in plain text */
TEST_F(DDRTwoServersMockTest, ProbeAfterDiscovery)
{
  DNSPacket servfail;
  servfail.set_response().set_rcode(SERVFAIL).add_question(
    new DNSQuestion("name.test", T_A));
  channel_->server_retry_chance = 1;
  channel_->server_retry_delay  = 0;
  EXPECT_CALL(server_, OnRequest(kDiscovery, ARES_REC_TYPE_SVCB));
  EXPECT_CALL(server_, OnRequest("name.test", T_A))
    .WillOnce(SetReply(&server_, &servfail));
  Lookup();
  EXPECT_EQ(ARES_SUCCESS, ares_reinit_after_restore(channel_));
  testing::Mock::VerifyAndClearExpectations(&server_);

  /* The other server is the first choice now.  A query that waited for it does
   * not cause a probe. */
  EXPECT_CALL(server_, OnRequest(testing::_, testing::_)).Times(0);
  Lookup();
  testing::Mock::VerifyAndClearExpectations(&server_);

  EXPECT_CALL(server_, OnRequest(kDiscovery, ARES_REC_TYPE_SVCB));
  EXPECT_CALL(server_, OnRequest("name.test", T_A)).Times(0);
  Lookup();
  testing::Mock::VerifyAndClearExpectations(&server_);

  EXPECT_CALL(server_, OnRequest("name.test", T_A));
  Lookup();
}

/* When out of memory, the query of a discovery can be left behind instead of
 * being sent again, here over TCP.  The query that waits for it is sent once
 * the server is gone.  By then the discovery of the other server is done. */
TEST_F(DDRTwoServersMockTest, RemoveServerOutOfMemory)
{
  char *servers = ares_get_servers_csv(channel_);
  ASSERT_NE(nullptr, servers);
  const std::string both   = servers;
  const std::string second = both.substr(both.find(',') + 1);
  ares_free_string(servers);
  ASSERT_EQ(ARES_SUCCESS, ares_set_servers_ports_csv(channel_, second.c_str()));
  Lookup();
  int fail = 0;
  EXPECT_CALL(server_, OnRequest("name.test", T_A)).Times(testing::AtLeast(1));
  EXPECT_CALL(server_, OnRequest(kDiscovery, ARES_REC_TYPE_SVCB))
    .WillRepeatedly(
      DoAll(SetReply(&server_, &truncated_), InvokeWithoutArgs([&] {
              if (server_.LastRequestTCP()) {
                ClearFails();
              } else {
                SetAllocFail(fail);
              }
            })));
  for (fail = 1; fail <= 40; fail++) {
    QueryResult result;
    ASSERT_EQ(ARES_SUCCESS, ares_set_servers_ports_csv(channel_, both.c_str()));
    Start(&result);
    EXPECT_EQ(2, ares_queue_active_queries(channel_));
    Process();
    ClearFails();
    ASSERT_EQ(ARES_SUCCESS,
              ares_set_servers_ports_csv(channel_, second.c_str()));
    Process();
    EXPECT_TRUE(result.done_);
    EXPECT_EQ(ARES_SUCCESS, result.status_);
    ares_cancel(channel_);
    EXPECT_EQ(0, ares_queue_active_queries(channel_));
  }
}

class DDRSendFailureMockTest : public DDRTwoServersMockTest {
public:
  DDRSendFailureMockTest() : DDRTwoServersMockTest(ARES_FLAG_DNS_DDR, 1, 3000)
  {
  }

  /* The first server may not have read yet what was sent to it */
  void TearDown() override
  {
    ProcessServers();
  }
};

/* That the discovery can't be sent is not held against the server */
TEST_F(DDRSendFailureMockTest, SendDiscovery)
{
  EXPECT_CALL(server_, OnRequest("name.test", T_A));
  EXPECT_CALL(*servers_[1], OnRequest(testing::_, testing::_)).Times(0);
  socket_.fail_send = 1;
  Lookup();
  EXPECT_EQ(0, states_.failed);
  EXPECT_EQ(1, states_.good);
}

/* A query and the discovery share a connection, which fails when the query is
 * sent.  The query moves on to the other server and does not wait there.  It
 * does not wait for the first one either, as the query before it has waited as
 * long as any may. */
TEST_F(DDRSendFailureMockTest, SendQueryWhileDiscovering)
{
  struct Second {
    DDRSendFailureMockTest *test;
    DDRSocket              *socket;
    QueryResult             result;
  } second = { this, &socket_, {} };

  {
    InSequence seq;
    EXPECT_CALL(*servers_[1], OnRequest("name.test", T_A));
    EXPECT_CALL(*servers_[1], OnRequest(kDiscovery, ARES_REC_TYPE_SVCB));
  }
  EXPECT_CALL(server_, OnRequest("name.test", T_A)).Times(1);
  EXPECT_CALL(server_, OnRequest(kDiscovery, ARES_REC_TYPE_SVCB))
    .WillOnce(SetReplyData(&server_, std::vector<byte>()));
  ares_query_dnsrec(
    channel_, "name.test", ARES_CLASS_IN, ARES_REC_TYPE_A,
    [](void *arg, ares_status_t status, size_t, const ares_dns_record_t *) {
      Second *next = static_cast<Second *>(arg);
      EXPECT_EQ(ARES_SUCCESS, status);
      next->socket->fail_send = 1;
      next->test->Start(&next->result);
    },
    &second, NULL);
  Process();
  EXPECT_TRUE(second.result.done_);
  EXPECT_EQ(ARES_SUCCESS, second.result.status_);
  EXPECT_EQ(1, states_.failed);
  EXPECT_EQ(2, states_.good);
}

class DDRTCPMockTest : public DDRMockTest {
public:
  DDRTCPMockTest() : DDRMockTest(1, ARES_FLAG_DNS_DDR | ARES_FLAG_USEVC, 2)
  {
  }
};

/* The question about the target of an alias is sent after the callbacks for the
 * answers that arrived together, and one of those may cancel it */
TEST_F(DDRTCPMockTest, CancelBeforeAlias)
{
  DNSPacket   alias;
  QueryResult result;
  SetDesignation(&alias, kDiscovery, "alias.test", 0);
  EXPECT_CALL(server_, OnRequest("name.test", T_A)).Times(2);
  EXPECT_CALL(server_, OnRequest(kDiscovery, ARES_REC_TYPE_SVCB))
    .WillOnce(SetReply(&server_, &alias))
    .WillOnce(SetReply(&server_, &alias))
    .WillOnce(SetReply(&server_, &nodata_));
  EXPECT_CALL(server_, OnRequest("alias.test", testing::_)).Times(0);
  StartAfterCanceller(&result);
  for (int i = 0; i < 20 && !result.done_; i++) {
    ProcessTogether();
  }
  EXPECT_TRUE(result.done_);
  EXPECT_EQ(ARES_ECANCELLED, result.status_);
  EXPECT_EQ(0, ares_queue_active_queries(channel_));
  Lookup();
}

/* A question that could not be written is asked again right away.  When it is
 * given up, the query that waited is sent right away.  Neither takes another
 * call, which the application does not know to be due. */
TEST_F(DDRTCPMockTest, PendingWriteFailure)
{
  bool           pending;
  QueryResult    result;
  DNSPacket      alias;
  struct timeval tv;
  SetDesignation(&alias, kDiscovery, "alias.test", 0);
  ares_set_pending_write_cb(
    channel_, [](void *arg) { *static_cast<bool *>(arg) = true; }, &pending);
  EXPECT_CALL(server_, OnRequest("name.test", T_A));
  EXPECT_CALL(server_, OnRequest(kDiscovery, ARES_REC_TYPE_SVCB))
    .Times(2)
    .WillRepeatedly(SetReply(&server_, &alias));
  EXPECT_CALL(server_, OnRequest("alias.test", testing::_)).Times(0);

  Start(&result);
  for (int left = 2; left > 0; left--) {
    pending = false;
    for (int i = 0; i < 20 && !pending; i++) {
      ProcessTogether();
    }
    EXPECT_TRUE(pending);
    EXPECT_EQ(2, ares_queue_active_queries(channel_));
    socket_.fail_send = 1;
    ares_process_pending_write(channel_);
    EXPECT_EQ(left, ares_queue_active_queries(channel_));
  }
  ASSERT_NE(nullptr, ares_timeout(channel_, NULL, &tv));
  EXPECT_LT(0, tv.tv_sec * 1000 + tv.tv_usec / 1000);
  Process();
  EXPECT_TRUE(result.done_);
  EXPECT_EQ(ARES_SUCCESS, result.status_);
  ares_set_pending_write_cb(channel_, NULL, NULL);
}

/* The same if the connection is lost and only its events are handled, as an
 * application may leave the timeouts for later */
TEST_F(DDRTCPMockTest, ReadFailure)
{
  int            lost = 0;
  QueryResult    result;
  struct timeval tv;
  auto           process_events = [this]() {
    ares_socket_t socks[ARES_GETSOCK_MAXNUM] = {};
    int           bits = ares_getsock(channel_, socks, ARES_GETSOCK_MAXNUM);
    for (int i = 0; i < ARES_GETSOCK_MAXNUM; i++) {
      ares_fd_events_t event = { socks[i], ARES_FD_EVENT_NONE };
      if (ARES_GETSOCK_READABLE(bits, i)) {
        event.events |= ARES_FD_EVENT_READ;
      }
      if (ARES_GETSOCK_WRITABLE(bits, i)) {
        event.events |= ARES_FD_EVENT_WRITE;
      }
      if (event.events != ARES_FD_EVENT_NONE) {
        EXPECT_EQ(
          ARES_SUCCESS,
          ares_process_fds(channel_, &event, 1, ARES_PROCESS_FLAG_SKIP_NON_FD));
      }
    }
  };
  EXPECT_CALL(server_, OnRequest("name.test", T_A));
  EXPECT_CALL(server_, OnRequest(kDiscovery, ARES_REC_TYPE_SVCB))
    .Times(2)
    .WillRepeatedly(InvokeWithoutArgs([&]() {
      server_.Disconnect();
      lost++;
    }));

  Start(&result);
  for (int left = 2; left > 0; left--) {
    for (int i = 0; i < 20 && lost == 2 - left; i++) {
      ProcessServers();
      process_events();
    }
    EXPECT_EQ(left, ares_queue_active_queries(channel_));
  }
  EXPECT_EQ(2, lost);
  ASSERT_NE(nullptr, ares_timeout(channel_, NULL, &tv));
  EXPECT_LT(0, tv.tv_sec * 1000 + tv.tv_usec / 1000);
  Process();
  EXPECT_TRUE(result.done_);
  EXPECT_EQ(ARES_SUCCESS, result.status_);
}

class DDRNoCheckRespMockTest : public DDRTwoServersMockTest {
public:
  DDRNoCheckRespMockTest()
    : DDRTwoServersMockTest(ARES_FLAG_DNS_DDR | ARES_FLAG_NOCHECKRESP |
                            ARES_FLAG_IGNTC)
  {
  }
};

TEST_F(DDRNoCheckRespMockTest, ErrorResponse)
{
  DNSPacket refused;
  SetDesignation(&refused, kDiscovery, "dot.test", 853);
  refused.set_rcode(REFUSED);
  EXPECT_CALL(server_, OnRequest(kDiscovery, ARES_REC_TYPE_SVCB))
    .WillOnce(SetReply(&server_, &refused));
  CheckOrder();
}

TEST_F(DDRNoCheckRespMockTest, TruncatedResponse)
{
  DNSPacket truncated;
  SetDesignation(&truncated, kDiscovery, "dot.test", 853);
  truncated.set_tc();
  EXPECT_CALL(server_, OnRequest(kDiscovery, ARES_REC_TYPE_SVCB))
    .WillOnce(SetReply(&server_, &truncated));
  CheckOrder();
}

#  ifdef CARES_THREADS
/* The same with the event thread, which sends the query */
class DDREventThreadMockTest : public MockEventThreadOptsTest {
public:
  DDREventThreadMockTest()
    : MockEventThreadOptsTest(
        1, ARES_EVSYS_DEFAULT, AF_INET, false, FillOptions(&opts_),
        ARES_OPT_FLAGS | ARES_OPT_TRIES | ARES_OPT_TIMEOUTMS)
  {
  }

private:
  static struct ares_options *FillOptions(struct ares_options *opts)
  {
    memset(opts, 0, sizeof(*opts));
    opts->flags   = ARES_FLAG_DNS_DDR;
    opts->tries   = 1;
    opts->timeout = 5000;
    return opts;
  }

  struct ares_options opts_;
};

TEST_F(DDREventThreadMockTest, RestoreWhileWaiting)
{
  DNSPacket   answer;
  DNSPacket   nodata;
  QueryResult result;
  answer.set_response()
    .set_aa()
    .add_question(new DNSQuestion("name.test", T_A))
    .add_answer(new DNSARR("name.test", 100, { 1, 2, 3, 4 }));
  nodata.set_response().set_aa().add_question(
    new DNSQuestion(kDiscovery, ARES_REC_TYPE_SVCB));
  EXPECT_CALL(server_, OnRequest("name.test", T_A))
    .WillOnce(SetReply(&server_, &answer));
  EXPECT_CALL(server_, OnRequest(kDiscovery, ARES_REC_TYPE_SVCB))
    .WillOnce(SetReplyData(&server_, std::vector<byte>()))
    .WillOnce(SetReply(&server_, &nodata));
  ares_query_dnsrec(channel_, "name.test", ARES_CLASS_IN, ARES_REC_TYPE_A,
                    QueryCallback, &result, NULL);
  EXPECT_EQ(ARES_SUCCESS, ares_reinit_after_restore(channel_));
  /* Only the first discovery is left then */
  ProcessCancelWhen(
    [this]() { return ares_queue_active_queries(channel_) <= 1; });
  EXPECT_TRUE(result.done_);
  EXPECT_EQ(ARES_SUCCESS, result.status_);
}
#  endif

#endif /* CARES_USE_CRYPTO */

}  // namespace test
}  // namespace ares
