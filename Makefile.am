# $Id: Makefile.am,v 1.12 2002/09/20 00:00:55 akorty Exp $

lib_LTLIBRARIES		= pam_ssh.la
pam_ssh_la_LDFLAGS	= -module
pam_ssh_la_LIBADD	= @LTLIBOBJS@
pam_ssh_la_SOURCES	= atomicio.c atomicio.h authfd.c authfd.h \
			  authfile.c authfile.h bufaux.c bufaux.h \
			  buffer.c buffer.h cipher.c cipher.h getput.h \
			  kex.h key.c key.h log.c log.h pam_mod_misc.h \
			  pam_ssh.c pam_ssh.h rijndael.c rijndael.h \
			  xmalloc.c xmalloc.h openpam_cred.h
libdir			= @PAMDIR@
man_MANS		= pam_ssh.8
AM_CFLAGS		= -Wall
AUTOMAKE_OPTIONS	= dist-bzip2
EXTRA_DIST		= $(man_MANS) pam_ssh.spec
LIBTOOL_DEPS		= @LIBTOOL_DEPS@

libtool: $(LIBTOOL_DEPS)
	$(SHELL) ./config.status --recheck
