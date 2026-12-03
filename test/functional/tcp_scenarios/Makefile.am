################################################################################
#	Name       : Makefile
#	Description: TCP profile over a two-way link: typical flows, with
#	             and without feedback, loss, Context Replication, odd buffers
################################################################################


TESTS = \
	test_tcp_scenarios.sh


check_PROGRAMS = \
	test_tcp_scenarios


test_tcp_scenarios_CFLAGS = \
	$(configure_cflags)

test_tcp_scenarios_CPPFLAGS = \
	-I$(top_srcdir)/src/common \
	-I$(top_srcdir)/src/comp \
	-I$(top_srcdir)/src/decomp

test_tcp_scenarios_LDFLAGS = \
	$(configure_ldflags)

test_tcp_scenarios_SOURCES = \
	test_tcp_scenarios.c

test_tcp_scenarios_LDADD = \
	$(top_builddir)/src/librohc.la \
	$(additional_platform_libs)

EXTRA_DIST = \
	$(TESTS)
