LIB=		pam_ssh
SHLIB_NAME=	pam_ssh.so
SRCS=		atomicio.c authfd.c authfile.c bufaux.c buffer.c cipher.c \
		key.c log.c log-client.c pam_ssh.c rijndael.c xmalloc.c
CFLAGS+=	-Wall
DPADD+=		${LIBCRYPTO} ${LIBGCC_PIC}
LDADD+=		-lcrypto -lgcc_pic
INTERNALLIB=	yes
INTERNALSTATICLIB=yes

.include <bsd.lib.mk>
