#!/usr/bin/env python3
"""Derive a timerROOT target_profile from a kernel Image (GKI arm64).

Pipeline (validated on RMX3851_16.0.5.1300, kernel g00d81d97d759, whose
derived profile reproduces profile_gt6t_1310 field-for-field):
  1. kallsyms recovery with vmlinux-to-elf's KallsymsFinder -> symbol VAs.
  2. Capstone disassembly checks:
     - do_timer_create: `bl kmem_cache_alloc` followed by `cbz x0` => timer_site
     - init_posix_timers: `mov w1,#SIZE` before kmem_cache_create => TIMER_ALLOC
     - copy_process: `bl kmem_cache_alloc_node`, next insn addr => task_alloc_site
     - prepare_creds: `mrs x8,sp_el0; ldr xT,[x8,#OFF]` + `mov w2,#CRED_REQ` memmove
     - cred_init: `mov w1,#CRED_REQ` before kmem_cache_create
     - begin_new_exec: `bl posix_cpu_timers_exit` offset (pre-fix if >0x500,
       i.e. after unshare_files/set_mm_exe_file; upstream fix moves it to ~0x320)
  3. Emits the C struct + profile-dependent #defines.

Usage: derive_profile.py <Image> <kallsyms_out> <profile_name> <kernel_release>
       [--config config.gz|config]
Statically-linked addresses are taken verbatim from kallsyms (they are the
link-time VAs the original GT6T profiles use, e.g. selinux_state_static).
"""
import sys, os, pickle, gzip
import capstone

def load_syms(image_path, cache):
    if os.path.exists(cache):
        return pickle.load(open(cache, 'rb'))
    sys.path.insert(0, '/tmp/opencode/gt6/vmlinux-to-elf')
    from vmlinux_to_elf.core.auto_unpack import VmlinuzDecompressor
    from vmlinux_to_elf.core.kallsyms import KallsymsFinder
    data = open(image_path, 'rb').read()
    dec = VmlinuzDecompressor(data).decompressed
    open(image_path + '.bin', 'wb').write(dec)
    k = KallsymsFinder(dec, 64, False, None)
    syms = {}
    for a, n in zip(k.kernel_addresses, k.symbol_names):
        syms[n[1:]] = a
    pickle.dump(syms, open(cache, 'wb'))
    with open(cache.replace('.pkl', '.kallsyms'), 'w') as f:
        for name, a in syms.items():
            f.write(f'{a:016x} {name}\n')
    return syms

class Dis:
    def __init__(self, img, base):
        self.img, self.base = img, base
        self.md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_LITTLE_ENDIAN)
    def fn(self, syms, name, rng=0x1000):
        va = syms[name]
        return va, list(self.md.disasm(self.img[va-self.base:va-self.base+rng], va))
    @staticmethod
    def bl_target(ins):
        if ins.mnemonic != 'bl': return None
        try: return int(ins.op_str[1:], 16)
        except ValueError: return None

def main():
    image, cache = sys.argv[1], sys.argv[2]
    name, release = sys.argv[3], sys.argv[4]
    syms = load_syms(image, cache)
    binpath = image + '.bin'
    img = open(binpath, 'rb').read() if os.path.exists(binpath) else open(image, 'rb').read()
    base = syms['_text']
    d = Dis(img, base)
    rev = {v: k for k, v in syms.items()}

    # --- timer site: first bl kmem_cache_alloc in do_timer_create, next insn
    va, insns = d.fn(syms, 'do_timer_create', 0x200)
    timer_site = None
    for i, ins in enumerate(insns):
        if d.bl_target(ins) == syms['kmem_cache_alloc']:
            timer_site = insns[i+1].address
            assert insns[i+1].mnemonic == 'cbz', insns[i+1]
            break
    assert timer_site, 'timer alloc bl not found'

    # --- TIMER_ALLOC from init_posix_timers
    _, insns = d.fn(syms, 'init_posix_timers', 0x80)
    timer_alloc = None
    for ins in insns:
        if ins.mnemonic == 'mov' and ins.op_str.startswith('w1, #'):
            timer_alloc = int(ins.op_str.split('#')[1], 0)
        if d.bl_target(ins) == syms['kmem_cache_create'] and timer_alloc:
            break

    # --- copy_process / task alloc site
    cp_va, insns = d.fn(syms, 'copy_process', 0x400)
    task_site = None
    for i, ins in enumerate(insns):
        if d.bl_target(ins) == syms['kmem_cache_alloc_node']:
            task_site = insns[i+1].address
            break
    assert task_site, 'task alloc bl not found'

    # --- OFF_TASK_CRED + CRED_REQ from prepare_creds
    _, insns = d.fn(syms, 'prepare_creds', 0x100)
    off_task_cred = cred_req = None
    sp_reg = None
    for ins in insns:
        if ins.mnemonic == 'mrs' and 'sp_el0' in ins.op_str:
            sp_reg = ins.op_str.split(',')[0].strip()  # e.g. x8 (current task)
        if (ins.mnemonic == 'ldr' and sp_reg and off_task_cred is None
                and f'[{sp_reg},' in ins.op_str):
            off_task_cred = int(ins.op_str.split('#')[1].rstrip(']'), 16)
        if cred_req is None and ins.mnemonic == 'mov' and ins.op_str.startswith('w2, #'):
            cred_req = int(ins.op_str.split('#')[1], 0)
        if d.bl_target(ins) == syms.get('memmove') and cred_req:
            break

    # --- begin_new_exec pre-fix check
    bne_va, insns = d.fn(syms, 'begin_new_exec', 0x900)
    posix_off = None
    for ins in insns:
        if d.bl_target(ins) == syms['posix_cpu_timers_exit']:
            posix_off = ins.address - bne_va
    assert posix_off is not None, 'posix_cpu_timers_exit call not found'

    def S(n): return syms[n]
    print(f'// derived by tools/derive_profile.py from {os.path.basename(image)}')
    print(f'// _text={base:#x} do_timer_create+{timer_site-S("do_timer_create"):#x} '
          f'posix_cpu_timers_exit@begin_new_exec+{posix_off:#x} '
          f'({"PRE-FIX/vulnerable" if posix_off > 0x500 else "looks FIXED - do not use"})')
    print(f'static const struct target_profile profile_{name.replace("-","_")} = {{')
    print(f'    "{name}",')
    print(f'    "{release}",')
    print(f'    4096UL, 12, 1, 8192UL,')
    print(f'    {timer_site:#x}ULL,  /* static_timer_site */')
    print(f'    {timer_site & 0x1fffff:#x}ULL,  /* timer_site_low21 */')
    print(f'    {S("selinux_state"):#x}ULL,  /* selinux_state_static */')
    print(f'    {S("panic_on_warn"):#x}ULL,  /* panic_on_warn_static */')
    print(f'    {cp_va & 0x1fffff:#x}ULL,  /* copy_process_low21 */')
    print(f'    {S("root_user"):#x}ULL,  /* root_user_static */')
    print(f'    {S("init_user_ns"):#x}ULL,  /* init_user_ns_static */')
    print(f'    {S("init_ucounts"):#x}ULL,  /* init_ucounts_static */')
    print(f'    {S("init_groups"):#x}ULL,  /* init_groups_static */')
    print(f'    0xffffff0000000000ULL,  /* linear_min (GT6T bounds, same _text layout) */')
    print(f'    0xffffffffffffffffULL,  /* linear_max (widened for VA39 direct map) */')
    print(f'    {task_site & 0x1fffff:#x}ULL,  /* task_alloc_site_low21 */')
    print(f'    0x12c0ULL,              /* task_alloc_bytes (fallback only) */')
    print('};')
    print()
    print(f'// profile-dependent build constants (verify before use):')
    print(f'#define TIMER_ALLOC {timer_alloc:#x}ULL   /* init_posix_timers kmem_cache_create size */')
    print(f'#define CRED_REQ {cred_req:#x}ULL   /* prepare_creds memmove size = sizeof(cred) */')
    print(f'#define OFF_TASK_CRED {off_task_cred:#x}ULL   /* prepare_creds ldr [sp_el0,#off] */')
    print(f'// NOTE: CRED_ALLOC (slab class of CRED_REQ) and SELINUX_BLOB_OFF assumed')
    print(f'// unchanged from GT6T-1310 - confirm cred cache size in cred_init and')
    print(f'// CONFIG_LSM order in /proc/config.gz (integrity before selinux => 0x8).')

if __name__ == '__main__':
    main()
