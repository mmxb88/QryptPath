import argparse, json, sys
from pathlib import Path
from .core import plan

def unique_pairs(pairs):
    obj={}
    for k,v in pairs:
        if k in obj: raise ValueError('duplicate JSON key')
        obj[k]=v
    return obj

def main():
    p=argparse.ArgumentParser(description='Offline migration research prototype')
    p.add_argument('inventory',type=Path); p.add_argument('--horizon',type=int,nargs=2,required=True,metavar=('MIN_MONTHS','MAX_MONTHS'))
    args=p.parse_args()
    try:
        with args.inventory.open('rb') as f: raw=f.read(4_000_001)
        if len(raw)>4_000_000: raise ValueError('inventory too large')
        result=plan(json.loads(raw,object_pairs_hook=unique_pairs),args.horizon)
        print(json.dumps(result,indent=2,sort_keys=True))
    except (ValueError,TypeError,OSError,RecursionError) as e:
        print(f'Input rejected: {type(e).__name__}',file=sys.stderr); return 2
    return 0
if __name__=='__main__': raise SystemExit(main())
