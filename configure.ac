AC_PREREQ([2.71])
AC_INIT([hmon], [0.0.1])
AC_CONFIG_MACRO_DIR([m4])

AX_NO_INSOURCE

AM_INIT_AUTOMAKE([-Wall -Werror gnu subdir-objects])
AM_SILENT_RULES([yes])

AC_PROG_CXX
AM_PROG_AR
AC_PROG_SED

AC_ARG_ENABLE([debug],
  [AS_HELP_STRING([--enable-debug], [enable debugging, default: no])],
  [
    CPPFLAGS="$(echo "$CPPFLAGS" | $SED -e 's/-O[0-9]*//g' -e 's/-g[0-9]*//g') -g3 -O0  -fno-omit-frame-pointer"

    AC_CHECK_LIB([gcov], [__gcov_init],
      [
        CODE_COVERAGE_CPPFLAGS="-fprofile-arcs -ftest-coverage -fprofile-update=atomic"
        CODE_COVERAGE_LIBS="-lgcov"
      ],
      [
        CODE_COVERAGE_CPPFLAGS=""
        CODE_COVERAGE_LIBS=""
      ])

    AC_CHECK_PROG([LCOV], [lcov], [lcov])
    AS_IF([test x"$LCOV" = x], [
	  AC_MSG_WARN([To enable code coverage reporting you must have lcov installed])
	])

    AC_CHECK_PROG([GENHTML], [genhtml], [genhtml])
	AS_IF([test x"$GENHTML" = x], [
	  AC_MSG_WARN([Could not find genhtml from the lcov package])
	])

	AC_SUBST([CODE_COVERAGE_CPPFLAGS])
	AC_SUBST([CODE_COVERAGE_LIBS])
    AM_CONDITIONAL([HAVE_COVERAGE_REPORT],
      [test x"$CODE_COVERAGE_LIBS" != x && test x"$LCOV" != x && test x"$GENHTML" != x])
  ],
  [
    CPPFLAGS="$(echo "$CPPFLAGS" | $SED -e 's/-O[0-9]*//g' -e 's/-g[0-9]*//g') -O3 -DNDEBUG"
    AM_CONDITIONAL([HAVE_COVERAGE_REPORT],[0])
  ])


AC_ARG_ENABLE([tests],
  [AS_HELP_STRING([--disable-tests], [disable tests, default: no])],
  [enable_tests=no],
  [enable_tests=yes])


AS_IF([test "$enable_tests" = yes], [
  PKG_CHECK_MODULES([CHECK], [check >= 0.15.0])
  AC_CONFIG_FILES([tests/Makefile])
  AC_SUBST([CHECK_CPPFLAGS])
  AC_SUBST([CHECK_LIBS])
])
AM_CONDITIONAL([ENABLE_TESTS],[test "$enable_tests" = yes])

AX_VALGRIND_CHECK

LT_INIT

AX_FIND_CLANG_FORMAT

AC_CONFIG_FILES([
  Makefile
  src/Makefile
])

AC_OUTPUT
