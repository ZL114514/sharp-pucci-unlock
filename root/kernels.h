/* Sharp 803SH (SG803SH) kernel symbol offsets.
 * Addresses are offsets from KIMAGE_TEXT_BASE (link-time ELF symbols).
 * Runtime address = leaked_gfa + (off_symbol - off_gfa).
 * Generated from the dumped/OTA boot kernels (S2000/S2002/S2003).
 * Layout/style follows Kagerou offsets.h. */
#ifndef SHARP803_KERNELS_H
#define SHARP803_KERNELS_H

#include <stddef.h>
#include <stdint.h>

#define KIMAGE_TEXT_BASE 0xffffff8008080000ULL

struct kernel_offsets {
    const char *uname_version; /* utsname.version */
    const char *build;
    uint64_t off_gfa;
    uint64_t off_commit_creds;
    uint64_t off_override_creds;
    uint64_t off_root_user;
    uint64_t off_init_user_ns;
    uint64_t off_init_groups;
    uint64_t off_init_task;
    uint64_t off_selinux_enforcing;
};

#define OFFSETS_ENTRY(ver, bld, gfa, cc, override_creds, ru, uns, ig, it, se)                                  \
    {.uname_version = (ver),                                                                       \
     .build = (bld),                                                                               \
     .off_gfa = (gfa),                                                                             \
     .off_commit_creds = (cc),                                                                     \
     .off_override_creds = (override_creds),                                                                               \
     .off_root_user = (ru),                                                                        \
     .off_init_user_ns = (uns),                                                                    \
     .off_init_groups = (ig),                                                                      \
     .off_init_task = (it),                                                                        \
     .off_selinux_enforcing = (se)}

static const struct kernel_offsets known_offsets[] = {
    /* S2000: #1 SMP PREEMPT Fri May 28 02:18:14 JST 2021 */
    OFFSETS_ENTRY("#1 SMP PREEMPT Fri May 28 02:18:14 JST 2021", "S2000", 0x022bfd30ULL,
                  0x0004efc8ULL, 0x0004ec7cULL, 0x01fae0c8ULL, 0x01fae130ULL, 0x01faf9f0ULL,
                  0x01fa1680ULL, 0x02219000ULL),
    /* S2002: #1 SMP PREEMPT Fri Sep 10 02:20:38 JST 2021 */
    OFFSETS_ENTRY("#1 SMP PREEMPT Fri Sep 10 02:20:38 JST 2021", "S2002", 0x022bfd30ULL,
                  0x0004efc8ULL, 0x0004ec7cULL, 0x01fae0c8ULL, 0x01fae130ULL, 0x01faf9f0ULL,
                  0x01fa1680ULL, 0x02219000ULL),
    /* S2003: #1 SMP PREEMPT Wed Jan 19 16:28:45 JST 2022 */
    OFFSETS_ENTRY("#1 SMP PREEMPT Wed Jan 19 16:28:45 JST 2022", "S2003", 0x022bfd30ULL,
                  0x0004efc8ULL, 0x0004ec7cULL, 0x01fae448ULL, 0x01fae4b0ULL, 0x01fafd70ULL,
                  0x01fa1a00ULL, 0x02219000ULL),
};

static const size_t known_offsets_count = sizeof(known_offsets) / sizeof(known_offsets[0]);

#endif
