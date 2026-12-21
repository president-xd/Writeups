import hashlib, glob, re, itertools
txt=''
for f in glob.glob('files/**/*',recursive=True):
    if f.endswith(('.txt','.csv')): txt+=open(f,encoding='latin1').read()+'\n'
words=set(re.findall(r'[A-Za-z0-9_.\-@:/&]+',txt))
words|={w.lower() for w in words}|{w.upper() for w in words}
words|=set('volume vol guid kingston sandisk generic device usb silent carrier silent_carrier the_silent_carrier project_the_silent_carrier silentcarrier TAS tas seed salt flag main MAIN carrier stage1 stage2 stage3 stage4 stage5 timeline final serial decoy decoy1 decoy2 approved unrelated suspect target'.split())
words.add('')
seeds=['2026','MAIN','main','380','tas','TAS','']
seps=['','-','_',':','|','/',' ','.']
targets=['2c593af5','5988','887507','744039','102657','41448','z67815']
for w in words:
  for s in seps:
    for sd in seeds:
      for c in {w+s+sd, sd+s+w}:
        for alg in ('md5','sha1','sha256'):
          h=hashlib.new(alg,c.encode()).hexdigest()
          if h.startswith('2c593af5') or '2c593af55988' in h: print(alg,repr(c),h)
          i=int(h,16)
          for t in (887507,744039,102657,41448,67815):
            pass
