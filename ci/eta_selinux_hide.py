#!/usr/bin/env python3
"""ETA: compile-time SELinux read-path context hiding.

Injects UID-gated context filtering into security/selinux/hooks.c so that
App-side readers (UID >= 10000) never see ksu / zygote_next / ksu_file
contexts (the leak DuckDetector flags as "Netlink socket context
recognition"). System callers are untouched. All modified functions are
static, so exported-symbol CRCs (vendor_dlkm drivers) are unaffected.

Usage: python3 eta_selinux_hide.py <path-to-hooks.c>
"""
import os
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


SERVICES_SCHED_INC = "#include <linux/sched.h>\n"
SERVICES_CRED_INC = "#include <linux/cred.h>\n"

TO_SID_ANCHOR = "static int security_context_to_sid_core(const char *scontext, u32 scontext_len,\n"

CTX_HELPER = (
    "\n"
    "/* ETA: SELinux context->sid hiding for app callers (v6) */\n"
    "static bool eta_ctx_hidden_from_app(const char *ctx)\n"
    "{\n"
    "\tif (!ctx)\n"
    "\t\treturn false;\n"
    "\tif (current_uid().val < 10000)\n"
    "\t\treturn false;\n"
    "\tif (strstr(ctx, \":ksu\") || strstr(ctx, \":su:\") ||\n"
    "\t    strstr(ctx, \":magisk\") || strstr(ctx, \":xposed\") ||\n"
    "\t    strstr(ctx, \":lsposed\") || strstr(ctx, \":zygisk\") ||\n"
    "\t    strstr(ctx, \":adbroot\") || strstr(ctx, \"u:r:zygote_next\"))\n"
    "\t\treturn true;\n"
    "\treturn false;\n"
    "}\n"
    "\n"
)

KMEM_OLD = (
    "\tscontext2 = kmemdup_nul(scontext, scontext_len, gfp_flags);\n"
    "\tif (!scontext2)\n"
    "\t\treturn -ENOMEM;\n"
)
KMEM_NEW = KMEM_OLD + (
    "\tif (eta_ctx_hidden_from_app(scontext2)) {\n"
    "\t\tkfree(scontext2);\n"
    "\t\treturn -EINVAL;\n"
    "\t}\n"
)


def patch_services(services_path):
    s = open(services_path, encoding="utf-8").read()
    for needle, expect in ((SERVICES_SCHED_INC, 1), (TO_SID_ANCHOR, 1)):
        n = s.count(needle)
        if n != expect:
            print("ETA: services anchor mismatch (%d != %d): %r" %
                  (n, expect, needle[:70]), file=sys.stderr)
            return False
    n = s.count(KMEM_OLD)
    if n not in (1, 2):
        print("ETA: services kmemdup anchor count %d (expected 1 or 2)" % n,
              file=sys.stderr)
        return False
    s = s.replace(SERVICES_SCHED_INC, SERVICES_SCHED_INC + SERVICES_CRED_INC, 1)
    s = s.replace(TO_SID_ANCHOR, CTX_HELPER + TO_SID_ANCHOR, 1)
    s = s.replace(KMEM_OLD, KMEM_NEW, n)
    if s.count("eta_ctx_hidden_from_app(scontext2)") != n:
        print("ETA: services post-check failed", file=sys.stderr)
        return False
    open(services_path, "w", encoding="utf-8").write(s)
    print("ETA: selinux context->sid hide injected into services.c (cores=%d)" % n)
    return True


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
    )
    for needle, expect in checks:
        n = s.count(needle)
        if n != expect:
            print(f"ETA: anchor mismatch ({n} != {expect}): {needle[:60]!r}",
                  file=sys.stderr)
            return 1

    s = s.replace("#include <linux/xattr.h>\n",
                  "#include <linux/xattr.h>\n" + HELPERS, 1)
    s = s.replace(GETPROCATTR_OLD, GETPROCATTR_NEW, 1)
    s = s.replace(PEERSEC_OLD, PEERSEC_NEW, 1)
    s = s.replace(GETSECCTX_OLD, GETSECCTX_NEW, 1)

    open(p, "w", encoding="utf-8").write(s)
    print("ETA: selinux read-path hide injected into hooks.c")

    root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(p))))
    services_path = os.path.join(root, "security", "selinux", "ss", "services.c")
    if not os.path.isfile(services_path):
        print("ETA: services.c not found: " + services_path, file=sys.stderr)
        return 1
    if not patch_services(services_path):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
