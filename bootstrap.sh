#!/bin/sh

export WANT_AUTOMAKE=1.7
aclocal && autoheader && libtoolize && automake --add-missing --gnu && autoconf
