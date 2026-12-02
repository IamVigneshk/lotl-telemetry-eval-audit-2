"""Remote post-collection controls and provenance enrichment."""
import collections,gzip,hashlib,json,re,tarfile
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor
from optc_collect import ROOT,OUT,get,git,sha,dump,RangeFile
from optc_core import host,payload,PrioritySample

def index_file(file_id,size):
    url=f'https://entrepot.recherche.data.gouv.fr/api/access/datafile/{file_id}'
    index=ROOT/f'index_{file_id}.json'
    if index.exists():return json.loads(index.read_text())
    rows=[]
    with tarfile.open(fileobj=RangeFile(url,size),mode='r:') as tf:
        for m in tf:
            if m.isfile() and m.name.endswith('.json.gz'):
                match=re.search(r'(sysclient\d+)\.json.gz$',m.name,re.I)
                if match:rows.append({'name':m.name,'host':host(match[1]),'offset':m.offset_data,'size':m.size})
    index.write_text(json.dumps(rows));return rows

def main():
    audit=json.loads((OUT/'collection_audit.json').read_text());mapping=audit['host_to_campaign']
    records=[json.loads(s) for s in (ROOT/'records.jsonl').read_text().splitlines()]
    meta={};seeds=collections.defaultdict(set)
    for sc in ['sc1','sc2','sc3']:
        path=f'labelling/host/ground_truths/ground_truth_corrected_{sc}_new.csv'
        b=git(path)
        # This is closure, not documentary ground truth. Never infer T1 from this.
        for ln,line in enumerate(b.decode().splitlines(),1):
            if line.strip() and not line.startswith('#'):
                cells=line.split(',');seeds[host(cells[0])].add(int(cells[1]))
    for ln,raw in enumerate(gzip.open(ROOT/'labels.json.gz','rb'),1):
        e=json.loads(raw);h=host(e['hostname']);key=sha((h+':'+e['id']).encode())
        if e['object']+'/'+e['action'] not in ['PROCESS/CREATE','SHELL/COMMAND']:continue
        meta[key]={k:e.get(k) for k in ['pid','ppid','actorID','objectID','timestamp']}
        meta[key]['image_path']=e['properties'].get('image_path','');meta[key]['event_id']=e['id']
    for r in records:
        if r['y']==1:
            r['process_metadata']=meta[r['id']]
            r['attribution_tier']='upstream_attributed_tier_unresolved'
    # Identify known migrated PIDs and conservative descendants by host/PID closure.
    quarantined={'sysclient0051':{568},'sysclient0351':{1256}}
    changed=True
    while changed:
        changed=False
        for r in records:
            if r['y']!=1 or r['host'] not in quarantined:continue
            p=r['process_metadata'];q=quarantined[r['host']]
            if p['ppid'] in q and p['pid'] not in q:q.add(p['pid']);changed=True
    for r in records:
        if r['y']==1:
            p=r['process_metadata'];r['sensitivity_exclusion']=('conhost.exe' in p['image_path'].casefold() or p['pid'] in quarantined.get(r['host'],set()))
    target=ROOT/'records_enriched.jsonl'
    with target.open('w') as f:
        for r in records:f.write(json.dumps(r)+'\n')
    target.replace(ROOT/'records.jsonl');audit['records_sha256']=sha((ROOT/'records.jsonl').read_bytes())
    audit['tier_status']='documented_seed_vs_descendant_not_resolved_no_T1_claim';audit['sensitivity_exclusion_counts']=dict(collections.Counter(r['unit'] for r in records if r.get('sensitivity_exclusion')))
    dump('collection_audit.json',audit)
    version=get('https://entrepot.recherche.data.gouv.fr/api/datasets/:persistentId/?persistentId=doi:10.57745/UXCWOC').json()['data']['latestVersion']
    files={d['dataFile']['id']:d['dataFile'] for d in version['files']}
    fids=[713542,713574,713575,713576]
    with ThreadPoolExecutor(max_workers=4) as ex:indices=dict(zip(fids,ex.map(lambda fid:index_file(fid,files[fid]['filesize']),fids)))
    control=[];proof=[];quarantine=collections.Counter()
    # Controls never enter fit or calibration. Attack-day non-attributed hosts must be in held-out negative partition.
    negative_hosts={r['host']:r['partition'] for r in records if r['y']==0}
    selected=[]
    for m in indices[713542]:
        if m['host'] in mapping:selected.append((713542,m,'same_host_preattack',mapping[m['host']]))
    for fid in [713574,713575,713576]:
        for sc in ['sc1','sc2','sc3']:
            ms=[m for m in indices[fid] if negative_hosts.get(m['host'])==sc]
            for m in sorted(ms,key=lambda m:sha(('control42:'+m['host']).encode()))[:2]:selected.append((fid,m,'attack_day_not_attributed',sc))
    for i,(fid,m,pool,partition) in enumerate(selected):
        r=get(f'https://entrepot.recherche.data.gouv.fr/api/access/datafile/{fid}',headers={'Range':f"bytes={m['offset']}-{m['offset']+m['size']-1}"},stream=True)
        if r.status_code!=206 or r.headers.get('Content-Range')!=f"bytes {m['offset']}-{m['offset']+m['size']-1}/{files[fid]['filesize']}":raise ValueError('Control range mismatch')
        temp=ROOT/'control_member.gz';digest=hashlib.sha256();size=0
        with temp.open('wb') as f:
            for b in r.iter_content(1024*1024):f.write(b);digest.update(b);size+=len(b)
        r.close();assert size==m['size'];reservoirs={};counts=collections.Counter();lineno=0
        with gzip.open(temp,'rb') as f:
            for lineno,raw in enumerate(f,1):
                e=json.loads(raw.decode('utf-8'))
                if host(e['hostname'])!=m['host']:quarantine['host_mismatch']+=1;continue
                unit=e['object']+'/'+e['action']
                if unit not in ['PROCESS/CREATE','SHELL/COMMAND']:continue
                if not str(e['properties'].get('command_line' if unit=='PROCESS/CREATE' else 'payload','')).strip():continue
                key=unit+'|'+e['timestamp'][:13];counts[key]+=1
                text=payload(e);sample=reservoirs.setdefault(key,PrioritySample(8))
                sample.add(m['host']+':'+e['id'],{'id':sha((m['host']+':'+e['id']).encode()),'host':m['host'],'partition':partition,'unit':unit,'pool':pool,'text':text,'provenance':{'file_id':fid,'member':m['name'],'line':lineno,'raw_sha256':sha(raw),'member_sha256':digest.hexdigest()}})
        for sample in reservoirs.values():control+=sample.rows()
        proof.append({'file_id':fid,'member':m['name'],'sha256':digest.hexdigest(),'pool':pool,'lines':lineno,'populations':dict(counts),'gzip_eof_verified':True});temp.unlink()
        with (ROOT/'controls.partial.jsonl').open('w') as f:
            for row in control:f.write(json.dumps(row)+'\n')
        dump('controls_audit.json',{'status':'collecting','members_complete':i+1,'members_requested':len(selected),'member_provenance':proof,'quarantine':dict(quarantine)})
        print('Control complete',i+1,'/',len(selected),flush=True)
    (ROOT/'controls.partial.jsonl').replace(ROOT/'controls.jsonl')
    dump('controls_audit.json',{'status':'completed','member_provenance':proof,'counts':dict(collections.Counter(r['pool']+'|'+r['unit'] for r in control)),'index_hashes':{str(fid):sha((ROOT/f'index_{fid}.json').read_bytes()) for fid in fids},'controls_sha256':sha((ROOT/'controls.jsonl').read_bytes()),'quarantine':dict(quarantine),'script_sha256':sha(Path(__file__).read_bytes())})
if __name__=='__main__':main()
