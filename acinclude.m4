dnl
dnl $Id: acinclude.m4,v 1.1 2002/04/07 18:50:38 akorty Exp $
dnl
dnl --with-pamdir (based on macro from pam_krb5 1.0.3)
dnl
AC_DEFUN(AC_CHECK_PAM, 
[
    AC_ARG_WITH(pamdir,
    [ --with-pamdir=dir		Where to put pam module [LIBDIR/security]],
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
        for dir in /lib/security /usr/lib/security /usr/lib \
               ${prefix}/lib ${prefix}/lib/security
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
            AC_MSG_ERROR(couldn't figure it out: please use --with-pamdir)
        fi
    ])

    dnl Abort if we have no PAM

    AC_CHECK_LIB(pam, main, :,
        AC_MSG_ERROR(you must have PAM to use this product))

    dnl Supply our own pam_get_pass() if this system's PAM doesn't
    dnl implement it

    AC_CHECK_LIB(pam, pam_get_pass, AC_DEFINE([HAVE_PAM_GET_PASS]),
        AC_LIBOBJ(pam_get_pass))

    dnl Do we use const void *, or just void *?

    AC_MSG_CHECKING(whether PAM prototypes use const pointers)
    AC_EGREP_HEADER([const void \*\*item], security/pam_appl.h,
        [AC_DEFINE(HAVE_PAM_CONST_PROTO) AC_MSG_RESULT(yes)],
        AC_MSG_RESULT(no))

    dnl Check to see if this is Linux-PAM.  If it doesn't, assume that it
    dnl is Solaris-like.

    dnl Linux-PAM has the <security/pam_misc.h> header and a misc_conv
    dnl conversation function.  We're keying off the misc_conv function
    dnl here.

    AC_CHECK_FUNC(misc_conv,
	[ac_cv_pam_impl="Linux-PAM"; AC_DEFINE(PAM_LINUX_CODEBASE)],
	[ac_cv_pam_impl="Solaris-like"; AC_DEFINE(PAM_SUN_CODEBASE)])
    AC_MSG_CHECKING(PAM implementation)
    AC_MSG_RESULT(${ac_cv_pam_impl})

    AC_SUBST(PAMDIR) 
])dnl
