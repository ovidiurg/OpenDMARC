/*
**  Copyright (c) 2026, The Trusted Domain Project.
**    All rights reserved.
**
**  Unit tests for Public Suffix List wildcard handling in
**  opendmarc_get_tld().
**
**  Regression coverage for CVE-2026-101278: under a wildcard rule the
**  label matched by the wildcard belongs to the public suffix, so the
**  organizational domain is the rule plus two labels, not one.  The old
**  code dropped the last label and grouped every host beneath the same
**  tenant name into one organization.
*/

#include "../opendmarc_internal.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

typedef struct {
	char *domain;
	char *tld;
} TEST_TLD_T;

static const char *psl =
	"// test list\n"
	"com\n"
	"*.compute.amazonaws.com\n"
	"*.kawasaki.jp\n"
	"!city.kawasaki.jp\n";

int
main(int argc, char **argv)
{
	TEST_TLD_T tld_test[] = {
		/* ordinary rule: com */
		{"www.example.com", "example.com"},
		{"example.com", "example.com"},
		/* wildcard rule: *.compute.amazonaws.com */
		{"x.tenanta.compute.amazonaws.com", "x.tenanta.compute.amazonaws.com"},
		{"z.tenantb.compute.amazonaws.com", "z.tenantb.compute.amazonaws.com"},
		{"plain.compute.amazonaws.com", "plain.compute.amazonaws.com"},
		/* wildcard rule: *.kawasaki.jp */
		{"a.b.kawasaki.jp", "a.b.kawasaki.jp"},
		{"test.kawasaki.jp", "test.kawasaki.jp"},
		/* exception rule: !city.kawasaki.jp */
		{"www.city.kawasaki.jp", "city.kawasaki.jp"},
		{NULL, NULL},
	};
	TEST_TLD_T *tldp;
	u_char tldbuf[256];
	char path[] = "/tmp/opendmarc-tld-XXXXXX";
	FILE *fp;
	int fd;
	int pass = 0;
	int fails = 0;

	(void) argc;
	(void) argv;

	fd = mkstemp(path);
	if (fd < 0)
	{
		perror("mkstemp");
		return 2;
	}

	fp = fdopen(fd, "w");
	if (fp == NULL)
	{
		perror("fdopen");
		(void) close(fd);
		(void) unlink(path);
		return 2;
	}
	(void) fputs(psl, fp);
	(void) fclose(fp);

	if (opendmarc_tld_read_file(path, "//", "*.", "!") != 0)
	{
		fprintf(stderr, "opendmarc_tld_read_file(%s) failed\n", path);
		(void) unlink(path);
		return 2;
	}

	for (tldp = tld_test; tldp != NULL && tldp->domain != NULL; ++tldp)
	{
		(void) memset(tldbuf, '\0', sizeof tldbuf);
		(void) opendmarc_get_tld((u_char *) tldp->domain, tldbuf,
		                         sizeof tldbuf);
		if (strcmp((char *) tldbuf, tldp->tld) == 0)
		{
			pass += 1;
		}
		else
		{
			fprintf(stderr, "FAIL: %s -> %s (expected %s)\n",
			        tldp->domain, (char *) tldbuf, tldp->tld);
			fails += 1;
		}
	}

	(void) unlink(path);

	printf("%s: %d passed, %d failed\n", argv[0], pass, fails);

	return (fails == 0 ? EXIT_SUCCESS : EXIT_FAILURE);
}
