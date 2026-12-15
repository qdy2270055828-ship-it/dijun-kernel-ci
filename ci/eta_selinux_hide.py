#!/usr/bin/env python3
"""ETA: compile-time SELinux context hiding for app callers (v7).

Keeps the v5 read-path hooks and adds targeted -EINVAL filters (UID >= 10000)
on the two probe surfaces:
  * security.selinux setxattr (selinux_inode_setxattr / selinux_inode_setsecurity)
  * sockcreate setprocattr (selinux_lsm_setattr)
Does NOT touch security_context_to_sid_core: KernelSU su needs u:r:ksu:s0
to resolve in escape_with_root_profile() while uid is still the app uid.

Usage: python3 eta_selinux_hide.py <path-to-hooks.c>
"""
import sys

TAB = "\t"

HELPERS = (
    '/* ETA: SELinux read-path context hiding (app callers only) */\n'
    '#define KSU_HIDE_FAKE_CTX "u:r:untrusted_app:s0:c512,c768"\n'
    '\n'
    'static bool ksu_hide_caller_is_app(void)\n'
    '{\n'
    '\treturn current_uid().val >= 10000;\n'
    '}\n'
    '\n'
    'static bool ksu_hide_ctx_is_root(const char *ctx)\n'
    '{\n'
    '\tif (!ctx)\n'
    '\t\treturn false;\n'
    '\treturn strstr(ctx, "u:r:ksu") || strstr(ctx, "u:r:zygote_next") ||\n'
    '\t       strstr(ctx, "u:object_r:ksu_file");\n'
    '}\n'
    '\n'
    'static bool ksu_hide_ctx_is_root_buf(const void *buf, size_t len)\n'
    '{\n'
    '\tchar *tmp;\n'
    '\tbool hit;\n'
    '\n'
    '\tif (!buf || !len || !ksu_hide_caller_is_app())\n'
    '\t\treturn false;\n'
    '\ttmp = kmemdup_nul(buf, len, GFP_KERNEL);\n'
    '\tif (!tmp)\n'
    '\t\treturn false;\n'
    '\thit = ksu_hide_ctx_is_root(tmp) || strstr(tmp, ":su:") ||\n'
    '\t      strstr(tmp, ":magisk") || strstr(tmp, ":xposed") ||\n'
    '\t      strstr(tmp, ":lsposed") || strstr(tmp, ":zygisk") ||\n'
    '\t      strstr(tmp, ":adbroot");\n'
    '\tkfree(tmp);\n'
    '\treturn hit;\n'
    '}\n'
    '\n'
)

GETPROCATTR_OLD = '\t\tif (rc != -EOPNOTSUPP)\n\t\t\treturn rc;\n'
GETPROCATTR_NEW = (
    '\t\tif (rc != -EOPNOTSUPP) {\n'
    '\t\t\tif (rc > 0 && *value && ksu_hide_caller_is_app() &&\n'
    '\t\t\t    ksu_hide_ctx_is_root(*value)) {\n'
    '\t\t\t\tchar *fake = kstrdup(KSU_HIDE_FAKE_CTX, GFP_KERNEL);\n'
    '\t\t\t\tif (fake) {\n'
    '\t\t\t\t\tkfree(*value);\n'
    '\t\t\t\t\t*value = fake;\n'
    '\t\t\t\t\trc = strlen(fake) + 1;\n'
    '\t\t\t\t}\n'
    '\t\t\t}\n'
    '\t\t\treturn rc;\n'
    '\t\t}\n'
)

PEERSEC_OLD = '\tif (scontext_len > len) {\n'
PEERSEC_NEW = (
    '\tif (ksu_hide_caller_is_app() && ksu_hide_ctx_is_root(scontext)) {\n'
    '\t\tkfree(scontext);\n'
    '\t\tscontext = kstrdup(KSU_HIDE_FAKE_CTX, GFP_KERNEL);\n'
    '\t\tif (!scontext)\n'
    '\t\t\treturn -ENOMEM;\n'
    '\t\tscontext_len = strlen(scontext) + 1;\n'
    '\t}\n'
    '\tif (scontext_len > len) {\n'
)

GETSECCTX_OLD = '\tif (len < 0)\n\t\treturn len;\n'
GETSECCTX_NEW = (
    '\tif (len < 0)\n'
    '\t\treturn len;\n'
    '\tif (ksu_hide_caller_is_app() && ksu_hide_ctx_is_root(cp->context)) {\n'
    '\t\tchar *fake = kstrdup(KSU_HIDE_FAKE_CTX, GFP_KERNEL);\n'
    '\t\tif (fake) {\n'
    '\t\t\tkfree(cp->context);\n'
    '\t\t\tcp->context = fake;\n'
    '\t\t\tcp->len = strlen(fake) + 1;\n'
    '\t\t}\n'
    '\t}\n'
)

SETXATTR_CTX_OLD = '\trc = security_context_to_sid(value, size, &newsid,\n'
SETXATTR_CTX_NEW = (
    '\tif (ksu_hide_caller_is_app() && ksu_hide_ctx_is_root_buf(value, size))\n'
    '\t\treturn -EINVAL;\n'
    '\trc = security_context_to_sid(value, size, &newsid,\n'
)

SOCKCREATE_CTX_OLD = '\t\terror = security_context_to_sid(value, size,\n'
SOCKCREATE_CTX_NEW = (
    '\t\tif (attr == LSM_ATTR_SOCKCREATE &&\n'
    '\t\t    ksu_hide_ctx_is_root_buf(value, size))\n'
    '\t\t\treturn -EINVAL;\n'
    '\t\terror = security_context_to_sid(value, size,\n'
)


def main():
    if len(sys.argv) != 2:
        print("usage: eta_selinux_hide.py <hooks.c>", file=sys.stderr)
        return 1
    p = sys.argv[1]
    s = open(p, encoding="utf-8").read()

    checks = (
        ("#include <linux/xattr.h>", 1),
        (GETPROCATTR_OLD, 1),
        (PEERSEC_OLD, 1),
        (GETSECCTX_OLD, 1),
        (SETXATTR_CTX_OLD, 2),
        (SOCKCREATE_CTX_OLD, 1),
    )
    for needle, expect in checks:
        n = s.count(needle)
        if n != expect:
            print(f"ETA: anchor mismatch ({n} != {expect}): {needle[:70]!r}",
                  file=sys.stderr)
            return 1

    s = s.replace("#include <linux/xattr.h>\n",
                  "#include <linux/xattr.h>\n" + HELPERS, 1)
    s = s.replace(GETPROCATTR_OLD, GETPROCATTR_NEW, 1)
    s = s.replace(PEERSEC_OLD, PEERSEC_NEW, 1)
    s = s.replace(GETSECCTX_OLD, GETSECCTX_NEW, 1)
    s = s.replace(SETXATTR_CTX_OLD, SETXATTR_CTX_NEW)
    s = s.replace(SOCKCREATE_CTX_OLD, SOCKCREATE_CTX_NEW, 1)

    open(p, "w", encoding="utf-8").write(s)
    print("ETA: selinux v7 hooks injected into hooks.c")
    return 0


if __name__ == "__main__":
    sys.exit(main())
