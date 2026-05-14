// SPDX-License-Identifier: MIT

#define _GNU_SOURCE

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/uio.h>
#include <unistd.h>

static void die(const char *what)
{
	perror(what);
	_exit(1);
}

int main(void)
{
	struct sockaddr_in recv_addr;
	struct sockaddr_in peer_addr;
	struct iovec iov;
	struct msghdr msg;
	socklen_t recv_len;
	socklen_t opt_len;
	char recv_buf[64] = {};
	char msg_buf[64] = {};
	int reuse = 1;
	int sock_type = 0;
	int port;
	int udp_recv;
	int udp_send;
	int sv[2] = {-1, -1};
	long ret_socket_recv;
	long ret_socket_send;
	long ret_setsockopt;
	long ret_getsockopt;
	long ret_bind;
	long ret_connect;
	long ret_sendto;
	long ret_recvfrom;
	long ret_socketpair;
	long ret_sendmsg;
	long ret_recvmsg;
	long ret_shutdown;

	raise(SIGSTOP);

	port = 20000 + (getpid() % 30000);

	ret_socket_recv = syscall(SYS_socket, AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
	if(ret_socket_recv < 0)
		die("socket recv");
	udp_recv = (int)ret_socket_recv;

	ret_socket_send = syscall(SYS_socket, AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
	if(ret_socket_send < 0)
		die("socket send");
	udp_send = (int)ret_socket_send;

	ret_setsockopt = syscall(SYS_setsockopt, udp_recv, SOL_SOCKET, SO_REUSEADDR,
				 &reuse, (socklen_t)sizeof(reuse));
	opt_len = sizeof(sock_type);
	ret_getsockopt = syscall(SYS_getsockopt, udp_recv, SOL_SOCKET, SO_TYPE,
				 &sock_type, &opt_len);

	memset(&recv_addr, 0, sizeof(recv_addr));
	recv_addr.sin_family = AF_INET;
	recv_addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	recv_addr.sin_port = htons((uint16_t)port);
	ret_bind = syscall(SYS_bind, udp_recv, &recv_addr, (socklen_t)sizeof(recv_addr));
	if(ret_bind < 0)
		die("bind");

	ret_connect = syscall(SYS_connect, udp_send, &recv_addr, (socklen_t)sizeof(recv_addr));
	if(ret_connect < 0)
		die("connect");

	ret_sendto = syscall(SYS_sendto, udp_send, "sendto-payload", 14, 0, NULL, 0);

	memset(&peer_addr, 0, sizeof(peer_addr));
	recv_len = sizeof(peer_addr);
	ret_recvfrom = syscall(SYS_recvfrom, udp_recv, recv_buf, sizeof(recv_buf), 0,
				&peer_addr, &recv_len);

	ret_socketpair = syscall(SYS_socketpair, AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sv);
	if(ret_socketpair < 0)
		die("socketpair");

	memset(&msg, 0, sizeof(msg));
	iov.iov_base = (void *)"sendmsg-payload";
	iov.iov_len = 15;
	msg.msg_iov = &iov;
	msg.msg_iovlen = 1;
	ret_sendmsg = syscall(SYS_sendmsg, sv[0], &msg, 0);

	memset(&msg, 0, sizeof(msg));
	memset(msg_buf, 0, sizeof(msg_buf));
	iov.iov_base = msg_buf;
	iov.iov_len = sizeof(msg_buf);
	msg.msg_iov = &iov;
	msg.msg_iovlen = 1;
	ret_recvmsg = syscall(SYS_recvmsg, sv[1], &msg, 0);

	ret_shutdown = syscall(SYS_shutdown, sv[0], SHUT_WR);

	close(sv[0]);
	close(sv[1]);
	close(udp_send);
	close(udp_recv);

	printf("socket_recv=%ld socket_send=%ld setsockopt=%ld getsockopt=%ld bind=%ld connect=%ld sendto=%ld recvfrom=%ld socketpair=%ld sendmsg=%ld recvmsg=%ld shutdown=%ld sock_type=%d recv_buf=%.*s msg_buf=%.*s\n",
	       ret_socket_recv >= 0 ? 0L : ret_socket_recv,
	       ret_socket_send >= 0 ? 0L : ret_socket_send,
	       ret_setsockopt,
	       ret_getsockopt,
	       ret_bind,
	       ret_connect,
	       ret_sendto,
	       ret_recvfrom,
	       ret_socketpair,
	       ret_sendmsg,
	       ret_recvmsg,
	       ret_shutdown,
	       sock_type,
	       ret_recvfrom > 0 ? (int)ret_recvfrom : 0,
	       recv_buf,
	       ret_recvmsg > 0 ? (int)ret_recvmsg : 0,
	       msg_buf);
	return 0;
}
