dnl
dnl $Id: acinclude.m4,v 1.9 2004/02/19 20:34:41 akorty Exp $
dnl
dnl --with-pam-libdir (based on macro from pam_krb5 1.0.3)
dnl
AC_DEFUN(AC_CHECK_PAM, 
[
    AC_ARG_WITH(pam-dir,
    AS_HELP_STRING(--with-pam-dir=dir,Where to put pam module [[LIBDIR/security]]),
    [
        case "$withval" in
        yes|no)
            #
            # Just in case anybody calls it without argument
            #
            AC_MSG_ERROR([--with-pam-dir requires a valid argument])
            ;;
        *)
            PAMDIR="$withval"
            AC_MSG_CHECKING(installing PAM modules in)
            AC_MSG_RESULT(${PAMDIR})
            ;;
        esac
    ],
    [ 
        for dir in /lib/security /usr/lib/security /usr/lib/pam /usr/lib \
               ${prefix}/lib/security ${prefix}/lib/pam ${prefix}/lib
        do
            AC_MSG_CHECKING(if we can install PAM modules in ${dir})
            if test -d ${dir}; then
                AC_MSG_RESULT(yes)
                PAMDIR=${dir}
                break;
	    else 
                AC_MSG_RESULT(no)
            fi
        done
        if test -z "${PAMDIR}"; then
            AC_MSG_ERROR(couldn't figure it out: please use --with-pam-libdir)
        fi
    ])

    dnl Search for PAM headers

    saved_CPPFLAGS="$CPPFLAGS"
    AC_CACHE_CHECK([for PAM header subdirectory], ac_cv_pamincludedir, [
        for dir in ${includedir}/security ${includedir}/pam /usr/include/security /usr/include/pam; do
    	    CPPFLAGS="$saved_CPPFLAGS"
    	    if test -f "$dir/pam_modules.h"; then
    	        CPPFLAGS="-I$dir $saved_CPPFLAGS"
	        ac_cv_pamincludedir=$dir
	        break
    	    fi
	done
    ])

    dnl Abort if we have no PAM

    AC_CHECK_LIB(pam, main, :,
        AC_MSG_ERROR(you must have PAM to use this product))

    dnl Check for pam_mod_misc.h extensions to PAM.

    AC_CHECK_HEADERS([pam_mod_misc.h],,, [#include <pam_modules.h>])

    dnl Supply our own pam_get_pass() and pam_std_option() if this
    dnl system's PAM doesn't implement them

    AC_CHECK_LIB(pam, pam_get_pass, AC_DEFINE([HAVE_PAM_GET_PASS], [],
	 [Define if we have pam_get_pass()]),
	 [AC_LIBOBJ(pam_get_pass)])
    AC_CHECK_LIB(pam, pam_std_option,
	[AC_DEFINE([HAVE_PAM_STD_OPTION], [],
	    [Define if we have pam_std_option()])
	AC_CHECK_TYPE([struct options],
	    AC_DEFINE([HAVE_PAM_STRUCT_OPTIONS], [],
		[Define if PAM uses struct options]),,
	    [#include <pam_modules.h>
#include <pam_mod_misc.h>])
	AC_CHECK_TYPE([struct opttab],
	    AC_DEFINE([HAVE_PAM_STRUCT_OPTTAB], [],
		[Define if PAM uses struct opttab]),,
	    [#include <pam_modules.h>
#include <pam_mod_misc.h>])],
	[AC_LIBOBJ(pam_std_option)])

    dnl Find out if we have OpenPAM.

    AC_CHECK_LIB(pam, openpam_log,
	[AC_DEFINE([HAVE_OPENPAM], [], [Define if we have OpenPAM])])

    dnl Supply our own OpenPAM cred functions if this system's PAM
    dnl doesn't implement them.  Other systems implement them but
    dnl don't declare them.

    AC_CHECK_DECLS([openpam_borrow_cred, openpam_restore_cred])
    AC_CHECK_LIB(pam, openpam_borrow_cred,
	[AC_DEFINE([HAVE_OPENPAM_CRED], [],
	    [Define if we have the OpenPAM cred functions])],
        [AC_LIBOBJ(openpam_borrow_cred)])
    AC_CHECK_LIB(pam, openpam_restore_cred,
	[AC_DEFINE([HAVE_OPENPAM_CRED], [],
	    [Define if we have the OpenPAM cred functions])],
        [AC_LIBOBJ(openpam_restore_cred)])

    dnl Do we use const void *, or just void *?

    AC_MSG_CHECKING(whether PAM prototypes use const pointers)
    AC_EGREP_HEADER([const void \*\*item], security/pam_appl.h,
        [AC_DEFINE(HAVE_PAM_CONST_PROTO, [],
	    [Define if PAM prototypes use const pointers]) AC_MSG_RESULT(yes)],
        AC_MSG_RESULT(no))

    AC_SUBST(PAMDIR) 
])dnl
