/*
**  Copyright (c) 2026, The Trusted Domain Project.
**    All rights reserved.
**
**  Unit tests for the DNS RCODE handling of dmarc_dns_get_record().
**
**  Regression coverage for issue #453: a response with a temporary RCODE
**  (SERVFAIL, REFUSED, ...) used to be folded into NO_DATA, so the policy
**  layer reported "no DMARC record" and the filter applied dmarc=none
**  instead of deferring the message.
**
**  A local UDP responder is injected through
**  opendmarc_policy_library_dns_hook(), so the test is hermetic.
*/

#include "build-config.h"

#include <sys/types.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <netdb.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>

#include "opendmarc_internal.h"
#include "dmarc.h"

static int pass = 0;
static int fail = 0;

#define CHECK(desc, expr) do { \
	if (expr) { \
		pass++; \
	} else { \
		fprintf(stderr, "FAIL: %s\n", (desc)); \
		fail++; \
	} \
} while (0)

static int	srv_fd = -1;
static int	srv_rcode = 0;

/*
**  RESPONDER -- answer one query with the configured RCODE
*/

static void *
responder(void *arg)
{
	unsigned char q[2048];
	unsigned char r[2048];
	struct sockaddr_in cli;
	socklen_t clen;
	ssize_t n;
	ssize_t qend;
	size_t len;

	(void) arg;

	clen = sizeof cli;
	n = recvfrom(srv_fd, q, sizeof q, 0,
	             (struct sockaddr *) &cli, &clen);
	if (n < 12)
		return NULL;

	(void) memcpy(r, q, 12);

	/* QR=1, keep opcode and RD; RA=1; configured RCODE */
	r[2] = q[2] | 0x80;
	r[3] = 0x80 | (srv_rcode & 0x0f);

	/* keep QDCOUNT, clear AN/NS/AR */
	r[4] = q[4];
	r[5] = q[5];
	r[6] = r[7] = r[8] = r[9] = r[10] = r[11] = 0;

	/* copy the question section verbatim */
	qend = 12;
	while (qend < n && q[qend] != 0)
		qend += 1 + q[qend];
	qend += 1 + 4;
	if (qend > n)
		return NULL;

	len = (size_t) qend;
	(void) memcpy(r + 12, q + 12, len - 12);
	(void) sendto(srv_fd, r, len, 0, (struct sockaddr *) &cli, clen);

	return NULL;
}

/*
**  RUN_CASE -- start a responder that returns "rcode", query
**              _dmarc.example.test and store the result
*/

static void
run_case(int rcode, int *reply, char **ret, char *buf, size_t buflen)
{
	struct sockaddr_in sa;
	socklen_t salen;
	OPENDMARC_LIB_T lib;
	pthread_t th;

	srv_fd = socket(AF_INET, SOCK_DGRAM, 0);
	if (srv_fd < 0) {
		fprintf(stderr, "socket(): %s\n", strerror(errno));
		exit(2);
	}

	(void) memset(&sa, '\0', sizeof sa);
	sa.sin_family = AF_INET;
	sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	sa.sin_port = 0;

	if (bind(srv_fd, (struct sockaddr *) &sa, sizeof sa) < 0) {
		fprintf(stderr, "bind(): %s\n", strerror(errno));
		exit(2);
	}

	salen = sizeof sa;
	if (getsockname(srv_fd, (struct sockaddr *) &sa, &salen) < 0) {
		fprintf(stderr, "getsockname(): %s\n", strerror(errno));
		exit(2);
	}

	srv_rcode = rcode;

	(void) memset(&lib, '\0', sizeof lib);
	lib.tld_type = OPENDMARC_TLD_TYPE_NONE;
	lib.nscount = 1;
	lib.nsaddr_list[0] = sa;

	if (opendmarc_policy_library_init(&lib) != 0) {
		fprintf(stderr, "opendmarc_policy_library_init() failed\n");
		exit(2);
	}

	(void) memset(buf, '\0', buflen);
	*reply = -1;

	if (pthread_create(&th, NULL, responder, NULL) != 0) {
		fprintf(stderr, "pthread_create() failed\n");
		exit(2);
	}

	*ret = dmarc_dns_get_record("_dmarc.example.test", reply,
	                            buf, buflen);

	(void) pthread_join(th, NULL);
	(void) close(srv_fd);
	srv_fd = -1;
}

int
main(int argc, char **argv)
{
	char buf[1024];
	char *ret;
	int reply;

	(void) argc;
	(void) argv;

	/* temporary failures must be reported as temporary */
	run_case(SERVFAIL, &reply, &ret, buf, sizeof buf);
	CHECK("SERVFAIL returns NULL", ret == NULL);
	CHECK("SERVFAIL reports TRY_AGAIN", reply == TRY_AGAIN);

	run_case(REFUSED, &reply, &ret, buf, sizeof buf);
	CHECK("REFUSED returns NULL", ret == NULL);
	CHECK("REFUSED reports TRY_AGAIN", reply == TRY_AGAIN);

	/* NXDOMAIN means "no such domain", not a temporary error */
	run_case(NXDOMAIN, &reply, &ret, buf, sizeof buf);
	CHECK("NXDOMAIN returns NULL", ret == NULL);
	CHECK("NXDOMAIN reports HOST_NOT_FOUND", reply == HOST_NOT_FOUND);

	/* NOERROR without an answer is still "no data" */
	run_case(NOERROR, &reply, &ret, buf, sizeof buf);
	CHECK("empty NOERROR returns NULL", ret == NULL);
	CHECK("empty NOERROR reports NO_DATA", reply == NO_DATA);

	/*
	 * The mapping itself.  glibc's res_query() already turns these
	 * RCODEs into h_errno values, but other resolver libraries may
	 * hand the packet back, so the decoder must not fold them into
	 * NO_DATA on its own.
	 */
	CHECK("SERVFAIL maps to TRY_AGAIN",
	      dmarc_dns_rcode_to_h_errno(SERVFAIL) == TRY_AGAIN);
	CHECK("REFUSED maps to TRY_AGAIN",
	      dmarc_dns_rcode_to_h_errno(REFUSED) == TRY_AGAIN);
	CHECK("FORMERR maps to TRY_AGAIN",
	      dmarc_dns_rcode_to_h_errno(FORMERR) == TRY_AGAIN);
	CHECK("NOTIMP maps to TRY_AGAIN",
	      dmarc_dns_rcode_to_h_errno(NOTIMP) == TRY_AGAIN);
	CHECK("NXDOMAIN maps to HOST_NOT_FOUND",
	      dmarc_dns_rcode_to_h_errno(NXDOMAIN) == HOST_NOT_FOUND);

	printf("%s: %d passed, %d failed\n", argv[0], pass, fail);

	return (fail == 0 ? EXIT_SUCCESS : EXIT_FAILURE);
}
