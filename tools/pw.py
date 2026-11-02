import pefile, re
p = r'D:/git/zzz/pipsi/Global/Launcher.exe'
data = open(p,'rb').read()
bs = chr(92)
ws = set(m.group().decode('utf-16le','ignore') for m in re.finditer(rb'(?:[\x20-\x7e]\x00){4,}', data))
print('--- wide strings of interest:')
for s in sorted(ws):
    if any(k in s for k in ('exe','dll','Zenless','ZZZ','Cheat',bs,'%')): print(repr(s))