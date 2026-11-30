/*
 * SPDX-License-Identifier: BSD-3-Clause
 * Copyright 2026 Forsway Scandinavia AB
 */
#include "unix_socket.h"

#include <gtest/gtest.h>

#include <sys/socket.h>
#include <unistd.h>

#include <cerrno>
#include <cstring>
#include <vector>

namespace {

constexpr size_t kDatagram = 1400;

// Datagrams of kDatagram bytes the writing end of a connected SEQPACKET pair takes,
// with nothing reading the other end, before it would block.
int QueuedBeforeFull(int writer) {
  std::vector<char> buf(kDatagram, 'x');
  int n = 0;
  while (send(writer, buf.data(), buf.size(), MSG_DONTWAIT) ==
         static_cast<ssize_t>(buf.size())) {
    n++;
  }
  EXPECT_TRUE(errno == EAGAIN || errno == EWOULDBLOCK) << strerror(errno);
  return n;
}

struct Pair {
  Pair() { EXPECT_EQ(0, socketpair(AF_UNIX, SOCK_SEQPACKET, 0, fds)); }
  ~Pair() {
    close(fds[0]);
    close(fds[1]);
  }
  int writer() const { return fds[0]; }
  int reader() const { return fds[1]; }
  int fds[2];
};

// The port's sndbuf argument: a larger send buffer on the end the port writes lets
// the socket hold more packets while the client is not reading. Without CAP_NET_ADMIN
// the request is capped at net.core.wmem_max, which is still above the default it
// starts from.
TEST(UnixSocketSendBuffer, ALargerSendBufferHoldsMoreDatagrams) {
  Pair base, raised;
  ASSERT_EQ(0, SetSocketSendBuffer(raised.writer(), 4 << 20));

  int by_default = QueuedBeforeFull(base.writer());
  int with_raised = QueuedBeforeFull(raised.writer());

  EXPECT_GT(by_default, 0);
  EXPECT_GT(with_raised, by_default);
}

// Why the argument is on the writer: the reader's receive buffer does not change how
// many datagrams a connected SEQPACKET socket holds, so a client asking for a larger
// one gains nothing.
TEST(UnixSocketSendBuffer, TheReadersReceiveBufferDoesNotRaiseIt) {
  Pair base, reader_raised;
  int rcvbuf = 4 << 20;
  int rc = setsockopt(reader_raised.reader(), SOL_SOCKET, SO_RCVBUFFORCE,
                      &rcvbuf, sizeof(rcvbuf));
  if (rc != 0) {
    rc = setsockopt(reader_raised.reader(), SOL_SOCKET, SO_RCVBUF, &rcvbuf,
                    sizeof(rcvbuf));
  }
  ASSERT_EQ(0, rc);

  EXPECT_EQ(QueuedBeforeFull(base.writer()),
            QueuedBeforeFull(reader_raised.writer()));
}

TEST(UnixSocketSendBuffer, AFailureIsReturnedAsErrno) {
  EXPECT_EQ(EBADF, SetSocketSendBuffer(-1, 4 << 20));
}

}  // namespace
