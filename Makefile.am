# $Id: Makefile.am,v 1.15 2004/02/19 20:34:33 akorty Exp $

lib_LTLIBRARIES		= pam_ssh.la
pam_ssh_la_LDFLAGS	= -avoid-version -module
pam_ssh_la_LIBADD	= @LTLIBOBJS@
pam_ssh_la_SOURCES	= atomicio.c atomicio.h authfd.c authfd.h authfile.c  \
			  authfile.h bufaux.c bufaux.h buffer.c buffer.h      \
			  cipher.c cipher.h cipher-3des1.c cipher-bf1.c	      \
			  cipher-ctr.c getput.h kex.h key.c key.h log.c log.h \
			  pam_opttab.h pam_option.h pam_get_pass.h pam_ssh.c  \
			  strlcpy.h openpam_cred.h rijndael.c rijndael.h      \
			  vis.c vis.h xmalloc.c xmalloc.h
libdir			= @PAMDIR@
man_MANS		= pam_ssh.8
AM_CFLAGS		= -Wall
AUTOMAKE_OPTIONS	= dist-bzip2
EXTRA_DIST		= $(man_MANS) pam_ssh.spec
LIBTOOL_DEPS		= @LIBTOOL_DEPS@

libtool: $(LIBTOOL_DEPS)
	$(SHELL) ./config.status --recheck
