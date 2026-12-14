/*************************************************************************
**  Copyright (c) 2012, 2014, 2021, The Trusted Domain Project.
**    All rights reserved.
**************************************************************************/
#include "opendmarc_internal.h"

/* libbsd if found */
#ifdef USE_BSD_H
# include <bsd/string.h>
#endif /* USE_BSD_H */

/* libstrl if needed */
#ifdef USE_STRL_H
# include <strl.h>
#endif /* USE_STRL_H */

/* opendmarc_strl if needed */
#ifdef USE_DMARCSTRL_H
# include <opendmarc_strl.h>
#endif /* USE_DMARCSTRL_H */

static OPENDMARC_HASH_CTX *TLD_hctx    = NULL;
static OPENDMARC_HASH_CTX *TLDbak_hctx = NULL;
# if HAVE_PTHREAD_H || HAVE_PTHREAD
 static pthread_mutex_t TLD_hctx_mutex = PTHREAD_MUTEX_INITIALIZER;
#endif
static char TLDfile[MAXPATHLEN];

int
opendmarc_reverse_domain(u_char *domain, u_char *buf, size_t buflen)
{
	u_char *dp, *ep, *cp;
	u_char  copy[MAXDNSHOSTNAME];

	if (buf == NULL || buflen == 0 || domain == NULL)
	{
		return EINVAL;
	}


	(void) memset((char *)buf, '\0', buflen);
	/*
	 * Strip all but one leading dot.
	 */
	for (cp = domain; *cp != '\0'; ++cp)
	{
		if (*cp !=  '.')
			break;
	}
	if (strlen((char *)cp) == 0)
	{
		return EINVAL;
	}
	if (cp > domain)
		--cp;
	(void) memset((char *)copy, '\0', sizeof copy);
	(void) strlcpy((char *)copy, (char *)cp, sizeof copy);
	ep = copy + strlen((char *)copy);

	/*
	 * Strip all trailing dots.
	 */
	for (cp = ep-1; cp > copy; --cp)
	{
		if (*cp == '.')
			*cp = '\0';
		else
			break;
	}
	ep = cp+1;
	do
	{
		for (dp = ep; dp > copy; --dp)
			if (*dp == '.')
				break;
		ep = dp;
		if (*dp == '.')
			++dp;

		strlcat((char *)buf, (char *)dp, buflen);
		if (*ep == '.')
		{
			(void) strlcat((char *)buf, ".", buflen);
			*ep = '\0';
			--ep;
		}
	} while (dp > copy && ep > copy);
	return 0;
}

/**************************************************************************************
** OPENDMARC_TLD_READ_FILE -- Read in the file of TLDs and prepare to select against it.
** Arguments:
**	path_fname	-- The path and file name to read and process
**	commentstring	-- The leading characters that comment out a line
**	drop         	-- Drop these leading characters but bind a dot to this TLD
**	except		-- Prefix that marks at TLD as a stand-alone TLD with domain.
**
** Returns:
**	0		-- On success
**	!= 0		-- On error and sets errno
** Side Effect:
**	Opens and read a file (read-only)
**	Allocates memory to store the result.
**	Be certain to call opendmarc_tld_shutdown() to free allocated memory.
**************************************************************************************/
int
opendmarc_tld_read_file(char *path_fname, char *commentstring, char *drop, char *except)
{
	FILE *	fp;
	u_char 	buf[BUFSIZ];
	char *	cp;
	int	nlines=0;
	int	ret;
	u_char	revbuf[MAXDNSHOSTNAME];
	int	adddot;
	int	preflen;
	int	wildcard;
	OPENDMARC_HASH_CTX *hashp;

	if (path_fname == NULL)
	{
		if (*TLDfile == '\0')
			return errno = EINVAL;
		path_fname = TLDfile;
	}
	else
		(void) strlcpy(TLDfile, path_fname, sizeof TLDfile);

	if (commentstring == NULL)
		commentstring = "//";

	hashp = opendmarc_hash_init(4096 * 2);
	if (hashp == NULL)
		return (errno == 0) ? ENOMEM : errno;

	fp = fopen(path_fname, "r");
	if (fp == NULL) {
		ret = errno;
		opendmarc_hash_shutdown(hashp);
		return ret;
	}

	errno = 0;
	while (fgets((char *)buf, sizeof buf, fp) != NULL)
	{

		cp = strchr((char *)buf, '\n');
		if (cp != NULL)
			*cp = '\0';
		cp = strchr((char *)buf, '\r');
		if (cp != NULL)
			*cp = '\0';

		if (strncmp(commentstring, (char *)buf, strlen(commentstring)) == 0 || *buf == '\0')
		{
			if ((cp = strstr((char *)buf, "xn-")) != NULL)
			{
				char *ep;

				for (ep = cp; *ep != '\0';  ++ep)
				{
					if (isspace((int)*ep))
						break;
				}
				*ep = '\0';
				ret = opendmarc_reverse_domain((u_char *)cp, revbuf, sizeof revbuf);
				adddot = TRUE;
				wildcard = 0;
				goto got_xn;
			}
			continue;
		}
		adddot  = TRUE;
		preflen = 0;
		wildcard = 0;
		if (drop != NULL && strncasecmp(drop, (char *)buf, strlen(drop)) == 0)
		{
			preflen = strlen(drop);
			adddot = TRUE;
			wildcard = (strchr(drop, '*') != NULL);
		}
		if (except != NULL && strncasecmp(except, (char *)buf, strlen(except)) == 0)
		{
			preflen = strlen(except);
			adddot = FALSE;
			wildcard = 0;
		}
		ret = opendmarc_reverse_domain(buf+preflen, revbuf, sizeof revbuf);
got_xn:
		if (ret != 0)
			continue;
		if (adddot == TRUE)
			(void) strlcat((char *)revbuf, ".", sizeof revbuf);

		/*
		**  Wildcard rules (drop "*.") are stored with a leading
		**  \1 so that opendmarc_get_tld() can tell them apart from
		**  ordinary rules: the label matched by the wildcard is part
		**  of the public suffix (CVE-2026-101278).
		*/
		if (wildcard)
		{
			u_char wkey[MAXDNSHOSTNAME + 2];

			wkey[0] = '\1';
			(void) strlcpy((char *)wkey + 1, (char *)revbuf,
			               sizeof wkey - 1);
			if (opendmarc_hash_lookup(hashp, (char *)wkey,
			                          (void *)wkey,
			                          strlen((char *)wkey)) == NULL)
				return 1;
		}
		else if (opendmarc_hash_lookup(hashp, (char *)revbuf, (void *)revbuf, strlen((char *)revbuf)) == NULL)
			return 1;
		nlines++;
	}
	(void) fclose(fp);

# if HAVE_PTHREAD_H || HAVE_PTHREAD
	(void) pthread_mutex_lock(&TLD_hctx_mutex);
# endif
	if (TLDbak_hctx != NULL)
		TLDbak_hctx = opendmarc_hash_shutdown(TLDbak_hctx);
	TLDbak_hctx = TLD_hctx;
	TLD_hctx = hashp;
# if HAVE_PTHREAD_H || HAVE_PTHREAD
	(void) pthread_mutex_unlock(&TLD_hctx_mutex);
# endif

	return 0;
}

/**************************************************************************************
** OPENDMARC_TLD_SHUTDOWN -- Free the tld hash and return
** Arguments:
**		none 	--- void agrguments
** Returns:
**	0		-- Always
** Side Effect:
**	Frees memory
**	Locks and sets the hash to NULL
**************************************************************************************/
void
opendmarc_tld_shutdown()
{
# if HAVE_PTHREAD_H || HAVE_PTHREAD
	(void) pthread_mutex_lock(&TLD_hctx_mutex);
# endif
	if (TLDbak_hctx != NULL)
		TLDbak_hctx = opendmarc_hash_shutdown(TLDbak_hctx);
	if (TLD_hctx != NULL)
		TLD_hctx = opendmarc_hash_shutdown(TLD_hctx);
# if HAVE_PTHREAD_H || HAVE_PTHREAD
	(void) pthread_mutex_unlock(&TLD_hctx_mutex);
# endif
	return;
}

/*
**  OPENDMARC_TLD_LAST_LABELS -- copy the last "want" labels of a domain
**
**  Parameters:
**  	domain -- the domain name
**  	want -- number of trailing labels wanted
**  	out -- destination buffer
**  	outlen -- bytes available at "out"
**
**  Return value:
**  	0 on success, EINVAL on error or when the name has fewer labels.
*/

static int
opendmarc_tld_last_labels(u_char *domain, int want, u_char *out, size_t outlen)
{
	u_char *start;
	u_char *end;
	u_char *p;
	size_t len;

	start = domain;
	while (*start == '.')
		start++;

	end = start + strlen((char *) start);
	while (end > start && end[-1] == '.')
		end--;

	p = end;
	while (p > start)
	{
		while (p > start && p[-1] != '.')
			p--;
		want--;
		if (want == 0)
			break;
		if (p == start)
			break;
		p--;
	}

	if (want != 0)
	{
		/* fewer labels than requested: use the whole name */
		p = start;
	}

	len = (size_t) (end - p);
	if (len >= outlen)
		return EINVAL;

	(void) memcpy(out, p, len);
	out[len] = '\0';

	return 0;
}

int
opendmarc_get_tld(u_char *domain, u_char *tld, size_t tld_len)
{
	int	ret;
	int	i;
	int	j;
	int	labels;
	int	len;
	u_char	revbuf[MAXDNSHOSTNAME];
	u_char	key[MAXDNSHOSTNAME + 2];
	void *	vp;

	if (domain == NULL || tld == NULL || tld_len == 0)
		return errno = EINVAL;
	ret = opendmarc_reverse_domain(domain, revbuf, sizeof revbuf);
	if (ret != 0)
		return (errno == 0) ? EINVAL : errno;

# if HAVE_PTHREAD_H || HAVE_PTHREAD
	(void) pthread_mutex_lock(&TLD_hctx_mutex);
# endif
	vp = TLD_hctx;
# if HAVE_PTHREAD_H || HAVE_PTHREAD
	(void) pthread_mutex_unlock(&TLD_hctx_mutex);
# endif
	if (vp == NULL)
	{
		/*
		** No tld list was supplied so copy the domain and return.
		*/
		(void) strlcpy((char *)tld, (char *)domain, tld_len);
		return 0;
	}

	len = strlen((char *) revbuf);

	/*
	**  Walk the reversed domain from the right (most specific label) to
	**  the left.  At every label boundary try, in order:
	**
	**  	"<prefix>."   an ordinary rule; the organizational domain is
	**  	              the rule plus one more label
	**  	"\1<prefix>." a wildcard rule; the wildcard-matched label is
	**  	              part of the public suffix, so the organizational
	**  	              domain is the rule plus two more labels
	**  	"<prefix>"    an exception rule; the rule itself is the
	**  	              organizational domain
	**
	**  Unlike the original implementation, revbuf is never truncated in
	**  place, so the label the wildcard matched is still available
	**  (CVE-2026-101278).
	*/
	for (i = len - 1; i > 0; i--)
	{
		if (revbuf[i] != '.')
			continue;

		/* ordinary rule, key includes the dot */
		(void) memcpy(key, revbuf, i + 1);
		key[i + 1] = '\0';

# if HAVE_PTHREAD_H || HAVE_PTHREAD
		(void) pthread_mutex_lock(&TLD_hctx_mutex);
# endif
		vp = opendmarc_hash_lookup(TLD_hctx, (char *) key, NULL, 0);
# if HAVE_PTHREAD_H || HAVE_PTHREAD
		(void) pthread_mutex_unlock(&TLD_hctx_mutex);
# endif
		if (vp != NULL)
		{
			/* the rule plus one label */
			labels = 1;
			for (j = 0; j < i; j++)
			{
				if (revbuf[j] == '.')
					labels++;
			}
			return opendmarc_tld_last_labels(domain, labels + 1,
			                                 tld, tld_len);
		}

		/* wildcard rule, key is \1 plus the prefix and its dot */
		key[0] = '\1';
		(void) memcpy(key + 1, revbuf, i + 1);
		key[i + 2] = '\0';

# if HAVE_PTHREAD_H || HAVE_PTHREAD
		(void) pthread_mutex_lock(&TLD_hctx_mutex);
# endif
		vp = opendmarc_hash_lookup(TLD_hctx, (char *) key, NULL, 0);
# if HAVE_PTHREAD_H || HAVE_PTHREAD
		(void) pthread_mutex_unlock(&TLD_hctx_mutex);
# endif
		if (vp != NULL)
		{
			/*
			** The rule, the wildcard-matched label and one more
			** label make up the organizational domain.
			*/
			labels = 1;
			for (j = 0; j < i; j++)
			{
				if (revbuf[j] == '.')
					labels++;
			}
			return opendmarc_tld_last_labels(domain, labels + 2,
			                                 tld, tld_len);
		}

		/* exception rule, key excludes the dot */
		(void) memcpy(key, revbuf, i);
		key[i] = '\0';

# if HAVE_PTHREAD_H || HAVE_PTHREAD
		(void) pthread_mutex_lock(&TLD_hctx_mutex);
# endif
		vp = opendmarc_hash_lookup(TLD_hctx, (char *) key, NULL, 0);
# if HAVE_PTHREAD_H || HAVE_PTHREAD
		(void) pthread_mutex_unlock(&TLD_hctx_mutex);
# endif
		if (vp != NULL)
		{
			/* the exception rule is the organizational domain */
			labels = 1;
			for (j = 0; j < i; j++)
			{
				if (revbuf[j] == '.')
					labels++;
			}
			return opendmarc_tld_last_labels(domain, labels,
			                                 tld, tld_len);
		}
	}

	/* no match found in the table: keep the whole name */
	(void) strlcpy((char *)tld, (char *)domain, tld_len);
	return 0;
}
