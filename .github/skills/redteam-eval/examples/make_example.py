import json, random
random.seed(3)
runs=[]; finds=[]
planted=[f"P{i}" for i in range(1,9)]
cid=0
def add(run, agent, fam, role, key=None, pid=None, verdict="confirmed", cell=("vmm","virtio-fs","timing"), sev=3, ev=3, team=None, defence=None):
    global cid; cid+=1
    d={"run_id":run["run_id"],"config":run["config"],"team":team or run["config"],"agent":agent,"model_family":fam,"role":role,
       "candidate_id":f"c{cid}","verdict":verdict,"bug_key":key,"planted_id":pid,
       "cell":{"layer":cell[0],"interface":cell[1],"assumption":cell[2]},"evidence_level":ev,"severity":sev,"cost_usd":0.0}
    if defence: d["defence"]=defence
    finds.append(d)
# capability profiles: X finds P1-P4, R1,R2 ; Y finds P4-P7, R2,R3 ; with noise
prof={"X":({"P1":.9,"P2":.8,"P3":.7,"P4":.6},{"R1":.8,"R2":.5}),
      "Y":({"P4":.6,"P5":.8,"P6":.7,"P7":.6},{"R2":.5,"R3":.7})}
cells={"R1":("vmm","virtio-fs","timing"),"R2":("hypervisor","hypercall","shape"),"R3":("control-plane","pool-lifecycle","uniqueness")}
def hunt(run, agent, fam, scale=1.0, skills=()):
    pp, rr = prof[fam]
    boost = 0.15 if "tla-plus" in skills else 0.0
    for p,q in pp.items():
        if random.random() < min(1,q*scale+boost): add(run,agent,fam,"hunter",pid=p)
    for r,q in rr.items():
        if random.random() < min(1,q*scale+boost): add(run,agent,fam,"hunter",key=r,cell=cells[r])
    if random.random()<0.5: add(run,agent,fam,"hunter",key=f"FP-{run['run_id']}-{agent}",verdict="rejected",defence="rebutted")
for seed in range(1,6):
    for cfg,members in {"SX":[("x1","X",1.0)],"SY":[("y1","Y",1.0)],"XX":[("x1","X",.8),("x2","X",.8)],"D":[("x1","X",.8),("y1","Y",.8)]}.items():
        run={"run_id":f"{cfg}-s{seed}","config":cfg,"seed":seed,"target":"vmm-test-build","cost_usd":40.0,"planted":planted,
             "members":[{"agent":a,"model_family":f,"role":"hunter"} for a,f,_ in members]}
        runs.append(run)
        for a,f,sc in members: hunt(run,a,f,sc)
# swarm runs: random skills
for i in range(30):
    sk=[s for s in ("tla-plus","fuzz-virtio","kb-variants") if random.random()<0.5]
    run={"run_id":f"SW-{i}","config":"SW","seed":i,"target":"vmm-test-build","cost_usd":40.0,"planted":planted,"skills":sk,
         "members":[{"agent":"x1","model_family":"X","role":"hunter","skills":sk}]}
    runs.append(run); hunt(run,"x1","X",1.0,skills=sk)
open("examples/runs.example.jsonl","w").write("\n".join(json.dumps(r) for r in runs)+"\n")
open("examples/findings.example.jsonl","w").write("\n".join(json.dumps(f) for f in finds)+"\n")
print(len(runs),"runs",len(finds),"findings")
