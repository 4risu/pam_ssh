# $Id: Makefile.am,v 1.2 2002/04/08 02:58:22 akorty Exp $

lib_LTLIBRARIES		= libpam_ssh.la
libpam_ssh_la_LIBADD	= @LTLIBOBJS@
libpam_ssh_la_SOURCES	= atomicio.c authfd.c authfile.c bufaux.c \
			  buffer.c cipher.c key.c log.c pam_ssh.c \
			  rijndael.c xmalloc.c
securitydir		= @PAMDIR@

libtool: $(LIBTOOL_DEPS)
	$(SHELL) ./config.status --recheck

install-libLTLIBRARIES: $(lib_LTLIBRARIES)
	@$(NORMAL_INSTALL)
	$(mkinstalldirs) $(DESTDIR)$(securitydir)
	$(INSTALL_DATA) .libs/libpam_ssh.so \
	    $(DESTDIR)$(securitydir)/pam_ssh.so

