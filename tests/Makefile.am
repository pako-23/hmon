GTEST_CPPFLAGS = -I$(top_srcdir)/googletest/googletest/include

check_LTLIBRARIES = libgtest.la
libgtest_la_SOURCES = $(top_srcdir)/googletest/googletest/src/gtest-all.cc
libgtest_la_CPPFLAGS = $(GTEST_CPPFLAGS) -I$(top_srcdir)/googletest/googletest/
libgtest_la_LDFLAGS = $(PTHREAD_LIBS)

check_PROGRAMS = check_example

check_example_SOURCES = check_example.cc
check_example_CPPFLAGS = $(GTEST_CPPFLAGS)
check_example_LDADD = libgtest.la

TESTS = $(check_PROGRAMS)
