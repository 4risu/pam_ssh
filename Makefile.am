# $Id: Makefile.am,v 1.9 2002/09/13 12:19:57 akorty Exp $

lib_LTLIBRARIES		= libpam_ssh.la
libpam_ssh_la_LDFLAGS	= -module
libpam_ssh_la_LIBADD	= @LTLIBOBJS@
libpam_ssh_la_SOURCES	= atomicio.c atomicio.h authfd.c authfd.h \
			  authfile.c authfile.h bufaux.c bufaux.h \
			  buffer.c buffer.h cipher.c cipher.h getput.h \
			  kex.h key.c key.h log.c log.h pam_mod_misc.h \
			  pam_ssh.c pam_ssh.h rijndael.c rijndael.h \
			  xmalloc.c xmalloc.h openpam_cred.h
man_MANS		= pam_ssh.8
securitydir		= @PAMDIR@
AUTOMAKE_OPTIONS	= dist-bzip2
EXTRA_DIST		= $(man_MANS) pam_ssh.spec

libtool: $(LIBTOOL_DEPS)
	$(SHELL) ./config.status --recheck

install-libLTLIBRARIES: $(lib_LTLIBRARIES)
	@$(NORMAL_INSTALL)
	$(mkinstalldirs) $(DESTDIR)$(securitydir)
	$(INSTALL_DATA) .libs/libpam_ssh.so \
	    $(DESTDIR)$(securitydir)/pam_ssh.so

