# Usage: python academy/_build/build_units.py ai-security-docs ai-security-docs/academy/_build/labs
import json,glob,os,re,sys
ROOT=sys.argv[1] if len(sys.argv)>1 else '/mnt/project-files/ai-security-docs'
LABS=sys.argv[2] if len(sys.argv)>2 else '/tmp/labs'
for unit,pat in ((2,'l[3-7][a-h]'),(3,'l8[a-h]'),(4,'l1[2-5][a-h]'),(5,None)):
    srcf=f'{LABS}/unit-{unit}.src.js'; s=open(srcf).read()
    if pat:
        labs={os.path.basename(f).split('.')[0]:open(f).read() for f in sorted(glob.glob(f'{LABS}/{pat}.py'))+ (['%s/l7f.sh'%LABS] if unit==2 else [])}
        used=set(re.findall(r'L\.(l\d[a-h])',s)); assert used<=set(labs),used-set(labs)
        s=s.replace('/*@@LABS@@*/{}',json.dumps(labs,indent=0,ensure_ascii=False))
    open(f'{ROOT}/academy/unit-{unit}.js','w').write(s); print('unit',unit,'ok')
