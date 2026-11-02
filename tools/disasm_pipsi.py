import pefile, re
from capstone import *
p = r'D:/git/zzz/pipsi/Global/Launcher.exe'
pe = pefile.PE(p)
base = pe.OPTIONAL_HEADER.ImageBase
img = pe.get_memory_mapped_image()
targets = {}
for e in pe.DIRECTORY_ENTRY_IMPORT:
    for i in e.imports:
        n = (i.name or b'').decode()
        targets[i.address] = n
md = Cs(CS_ARCH_X86, CS_MODE_64)
ep = pe.OPTIONAL_HEADER.AddressOfEntryPoint
hits = []
for ins in md.disasm(img[ep:], base + ep):
    if ins.mnemonic == 'call' and 'rip' in ins.op_str:
        m = re.search(r'rip \+ (0x[0-9a-f]+)', ins.op_str)
        if m:
            t = ins.address + ins.size + int(m.group(1), 16)
            if t in targets: hits.append((ins.address, targets[t]))
print('call sites:')
for a, n in hits: print(hex(a), n)