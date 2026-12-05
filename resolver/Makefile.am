libexec_PROGRAMS = resolver

AM_CPPFLAGS = -I../include -I. -I../libratbox/include 
AM_CFLAGS=$(WARNFLAGS)

resolver_SOURCES = resolver.c res.c reslib.c

resolver_LDADD = ../libratbox/src/libratbox.la

EXTRA_DIST = tests/transport.c tests/helper.py
CLEANFILES = test-resolver$(EXEEXT)

test-transport.$(OBJEXT): $(srcdir)/tests/transport.c $(srcdir)/res.c $(srcdir)/res.h $(srcdir)/reslib.h \
		$(top_builddir)/include/setup.h $(top_builddir)/libratbox/include/librb-config.h
	$(COMPILE) -c $(srcdir)/tests/transport.c -o $@

test-resolver$(EXEEXT): resolver.$(OBJEXT) reslib.$(OBJEXT) test-transport.$(OBJEXT) $(resolver_LDADD)
	$(LINK) resolver.$(OBJEXT) reslib.$(OBJEXT) test-transport.$(OBJEXT) $(resolver_LDADD) $(LIBS)

check-local: test-resolver$(EXEEXT)
	python3 $(srcdir)/tests/helper.py ./test-resolver$(EXEEXT)
