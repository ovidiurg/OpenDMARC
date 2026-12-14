/*
**  Copyright (c) 2026, The Trusted Domain Project.
**    All rights reserved.
**
**  Unit tests for the Authentication-Results parser limits.
**
**  Regression coverage for issue #441 and the MAXPROPS variant: a crafted
**  Authentication-Results value with too many results or too many
**  properties must not write past the fixed-size arrays in struct
**  authres.  Results beyond MAXARESULTS are ignored (existing develop
**  behaviour); properties beyond MAXPROPS reject the field.
*/

#include "build-config.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>

#ifdef HAVE_STDBOOL_H
# include <stdbool.h>
#endif

#ifdef USE_BSD_H
# include <bsd/string.h>
#endif

#ifdef USE_DMARCSTRL_H
# include <opendmarc_strl.h>
#endif

#include "opendmarc-ar.h"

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

static char hdr[65536];

/*
**  MAKE_RESULTS -- build "host; method=pass ..." with n results
*/

static void
make_results(int n)
{
	int i;
	size_t off;

	off = (size_t) snprintf(hdr, sizeof hdr, "mx.example.org;");
	for (i = 1; i <= n; i++)
	{
		off += (size_t) snprintf(hdr + off, sizeof hdr - off,
		                         " dkim=pass header.d=d%d.example;", i);
	}
}

/*
**  MAKE_PROPS -- build one result with n properties
*/

static void
make_props(int n)
{
	int i;
	size_t off;

	off = (size_t) snprintf(hdr, sizeof hdr, "mx.example.org; dkim=pass");
	for (i = 1; i <= n; i++)
	{
		off += (size_t) snprintf(hdr + off, sizeof hdr - off,
		                         " header.d%d=example%d", i, i);
	}
}

int
main(int argc, char **argv)
{
	struct authres ar;
	int status;

	(void) argc;
	(void) argv;

	/* a small, valid header still parses */
	make_results(2);
	status = ares_parse((u_char *) hdr, &ar);
	CHECK("2 results parse", status == 0);
	CHECK("2 results counted", ar.ares_count == 2);

	/* exactly MAXARESULTS is still accepted */
	make_results(MAXARESULTS);
	status = ares_parse((u_char *) hdr, &ar);
	CHECK("MAXARESULTS results parse", status == 0);
	CHECK("MAXARESULTS results counted", ar.ares_count == MAXARESULTS);

	/* one more is ignored, not stored past the array */
	make_results(MAXARESULTS + 1);
	status = ares_parse((u_char *) hdr, &ar);
	CHECK("MAXARESULTS+1 results parse", status == 0);
	CHECK("MAXARESULTS+1 results capped", ar.ares_count == MAXARESULTS);

	/* exactly MAXPROPS properties is still accepted */
	make_props(MAXPROPS);
	status = ares_parse((u_char *) hdr, &ar);
	CHECK("MAXPROPS properties parse", status == 0);
	CHECK("MAXPROPS properties counted", ar.ares_count == 1);
	CHECK("MAXPROPS properties stored", ar.ares_result[0].result_props ==
	      MAXPROPS);

	/* one more is rejected instead of overflowing the array */
	make_props(MAXPROPS + 1);
	status = ares_parse((u_char *) hdr, &ar);
	CHECK("MAXPROPS+1 properties rejected", status == -1);

	printf("%s: %d passed, %d failed\n", argv[0], pass, fail);

	return (fail == 0 ? EXIT_SUCCESS : EXIT_FAILURE);
}
