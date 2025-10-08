AC_DEFUN([AX_FIND_CLANG_FORMAT],[
  AC_CHECK_PROGS([CLANG_FORMAT], [clang-format], [no])
  AS_IF([test "$CLANG_FORMAT" = "no"], [
    AC_MSG_NOTICE([clang-format is not installed.])
  ])

  AM_CONDITIONAL([HAVE_CLANG_FORMAT], [test "$CLANG_FORMAT" != "no"])
])
