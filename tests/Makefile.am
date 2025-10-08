GTEST_CPPFLAGS = -I$(top_srcdir)/googletest/googletest/include \
	-I$(top_srcdir)/googletest/googletest

check_LTLIBRARIES = libgtest.la
libgtest_la_SOURCES = $(top_srcdir)/googletest/googletest/src/gtest-all.cc
libgtest_la_CPPFLAGS = $(GTEST_CPPFLAGS)
libgtest_la_LDFLAGS = -pthread


TESTS = check_example
check_PROGRAMS = check_example

check_example_SOURCES = check_example.cc
check_example_CFLAGS = $(CHECK_CFLAGS) $(GTEST_CPPFLAGS)
check_example_LDADD = libgtest.la $(CHECK_LIBS)
