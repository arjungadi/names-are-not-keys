#!/usr/bin/env python3
"""Fast availability census via GraphQL batching (~100 repositoryOwner lookups / request, ~1-2 points each).
Input: census.csv. Output JSONL per owner: status(exists|DANGLING_404), id(databaseId), created_at, login,
type, reregistered_naive_datestring. The scan is resumable and read-only and visits owners in random order.
The field reregistered_naive_datestring compares date strings of different formats and is not used by any
result; the re-registration figures come from rereg_correct.sql (86) and silent_handover.py (640)."""
import sys, os, json, csv, time, random, urllib.request, urllib.error
CENSUS, OUT = sys.argv[1], sys.argv[2]
import nak_paths as P
TOKEN = P.token('~/.gh_token')
if not TOKEN:
    sys.exit("graphql_scan.py needs a read-only GitHub API token in ~/.gh_token . "
             "Its per-identity output (availability.jsonl) is not released.")
BATCH=100
rows=[]
for x in csv.DictReader(open(CENSUS)):
    o=x['owner_name'].strip()
    if o and all(c.isalnum() or c=='-' for c in o):  # valid GH login chars
        rows.append((o,int(x['entries']),x['first_seen']))
random.seed(20260731); random.shuffle(rows)
done=set()
if os.path.exists(OUT):
    for l in open(OUT):
        try: done.add(json.loads(l)['owner'])
        except: pass
todo=[t for t in rows if t[0] not in done]
out=open(OUT,'a'); n=0; d=0; rr=0
print(f"N={len(rows)} done={len(done)} todo={len(todo)}",flush=True)
def gql(batch):
    q="query{\n"
    for i,(o,_,_) in enumerate(batch):
        q+=f'  a{i}: repositoryOwner(login: {json.dumps(o)}) {{ __typename login ... on User{{databaseId createdAt}} ... on Organization{{databaseId createdAt}} }}\n'
    q+='  rateLimit { cost remaining resetAt }\n}'
    req=urllib.request.Request("https://api.github.com/graphql",data=json.dumps({"query":q}).encode(),
        headers={"Authorization":f"Bearer {TOKEN}","Content-Type":"application/json","User-Agent":"nak/1.0"})
    with urllib.request.urlopen(req,timeout=40) as r: return json.load(r)
i=0
while i < len(todo):
    batch=todo[i:i+BATCH]
    try:
        r=gql(batch)
    except Exception as e:
        print(f"batch err {e}; retry in 10s",flush=True); time.sleep(10); continue
    data=r.get('data') or {}
    rl=data.get('rateLimit') or {}
    for j,(o,entries,fs) in enumerate(batch):
        v=data.get(f'a{j}')
        rec={"owner":o,"entries":entries,"first_seen":fs}
        if v:
            ca=v.get('createdAt')
            rec.update(status="exists",id=v.get('databaseId'),created_at=ca,type=v.get('__typename'),login=v.get('login'),
                       reregistered_naive_datestring=bool(ca and ca[:19]>fs[:19]))   # defective field; see docstring
            if rec["reregistered_naive_datestring"]: rr+=1
        else:
            rec["status"]="DANGLING_404"; d+=1
        out.write(json.dumps(rec)+"\n"); n+=1
    out.flush(); i+=len(batch)
    if n % 5000 < BATCH: print(f"checked={n} dangling={d} ({100*d/max(n,1):.2f}%) rereg={rr} rl_remaining={rl.get('remaining')}",flush=True)
    rem=rl.get('remaining',5000)
    if rem is not None and rem<50:
        print("rate low, sleep 60s",flush=True); time.sleep(60)
    else: time.sleep(0.05)
print(f"DONE checked={n} dangling={d} ({100*d/max(n,1):.2f}%) rereg={rr}",flush=True)
