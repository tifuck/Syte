// SPDX-License-Identifier: MIT OR GPL-2.0-only
//
// Direct CO-RE reads from typed fentry/fexit arguments. In particular the
// verifier needs sock->sk as a typed pointer for bpf_get_socket_cookie;
// probe-reading it into an integer would lose that type. Only the Rust
// program follows msg_name, via bounded kernel reads of sockaddr fields.

#include "vmlinux.h"

struct sock *am_udp_sk(const struct socket *sock)
{
	return __builtin_preserve_access_index(sock->sk);
}

const struct file *am_udp_file(const struct socket *sock)
{
	return __builtin_preserve_access_index(sock->file);
}

struct am_udp_socket {
	__u16 protocol, type, family, port;
};

void am_udp_socket(const struct sock *sk, struct am_udp_socket *out)
{
	out->protocol = __builtin_preserve_access_index(sk->sk_protocol);
	out->type = __builtin_preserve_access_index(sk->sk_type);
	out->family = __builtin_preserve_access_index(sk->__sk_common.skc_family);
	out->port = __builtin_preserve_access_index(sk->__sk_common.skc_num);
}

__u32 am_udp_netns(const struct sock *sk)
{
	const struct net *net = __builtin_preserve_access_index(sk->__sk_common.skc_net.net);

	return net ? __builtin_preserve_access_index(net->ns.inum) : 0;
}

__u32 am_udp_local4(const struct sock *sk)
{
	return __builtin_preserve_access_index(sk->__sk_common.skc_rcv_saddr);
}

const struct in6_addr *am_udp_local6(const struct sock *sk)
{
	return __builtin_preserve_access_index(&sk->__sk_common.skc_v6_rcv_saddr);
}

struct am_udp_message {
	__u64 name;
	__s32 len;
	__u32 flags;
};

void am_udp_message(const struct msghdr *msg, struct am_udp_message *out)
{
	out->name = (__u64)__builtin_preserve_access_index(msg->msg_name);
	out->len = __builtin_preserve_access_index(msg->msg_namelen);
	out->flags = __builtin_preserve_access_index(msg->msg_flags);
}
