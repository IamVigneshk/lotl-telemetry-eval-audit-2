"""Colab-only collection and census, no local raw-data output."""
import collections,gzip,hashlib,io,json,os,platform,re,sys,tarfile,time
from datetime import datetime,timezone
from pathlib import Path
import requests
from optc_core import host,payload,host_partition,PrioritySample
ROOT=Path('/content/optc_attribution');OUT=ROOT/'results';OUT.mkdir(parents=True,exist_ok=True)
COMMIT='644f41fb0a955e471f34bed016fb2bfd9c74dc04'
API='https://gitlab.inria.fr/api/v4/projects/fmajorcz%2Fa_new_hope_for_darpa_optc'
LABEL_SHA='9c686bcf5771be35d11f15903c8d50cfabcdde52b9d942ce05e666e29ab764f0'
UNITS={'PROCESS/CREATE','SHELL/COMMAND'}
def get(url,**kw):
    for attempt in range(4):
        try:
            r=requests.get(url,timeout=(30,180),**kw);r.raise_for_status();return r
        except requests.RequestException:
            if attempt==3:raise
            time.sleep(2**attempt)
def git(path):return get(API+'/repository/files/'+requests.utils.quote(path,safe='')+'/raw?ref='+COMMIT).content
def sha(b):return hashlib.sha256(b).hexdigest()
def dump(name,x):
    tmp=OUT/(name+'.partial');tmp.write_text(json.dumps(x,indent=2,allow_nan=False));tmp.replace(OUT/name)
class RangeFile(io.RawIOBase):
    def __init__(self,url,size):self.url=url;self.size=size;self.pos=0;self.start=0;self.buf=b'';self.requests=0
    def readable(self):return True
    def seekable(self):return True
    def tell(self):return self.pos
    def seek(self,off,whence=0):
        self.pos=off if whence==0 else (self.pos+off if whence==1 else self.size+off);return self.pos
    def read(self,n=-1):
        if n<0:n=self.size-self.pos
        n=min(n,self.size-self.pos)
        if n<=0:return b''
        if not(self.start<=self.pos and self.pos+n<=self.start+len(self.buf)):
            end=min(self.size-1,self.pos+max(n,65536)-1)
            r=get(self.url,headers={'Range':f'bytes={self.pos}-{end}'})
            if r.status_code!=206 or r.headers.get('Content-Range')!=f'bytes {self.pos}-{end}/{self.size}':raise ValueError('Server did not honor exact range')
            if len(r.content)!=end-self.pos+1:raise ValueError('Short range')
            self.start=self.pos;self.buf=r.content;self.requests+=1
        b=self.buf[self.pos-self.start:self.pos-self.start+n];self.pos+=len(b);return b

def main():
    audit={'status':'collecting','started_utc':datetime.now(timezone.utc).isoformat(),'label_semantics':'upstream_process_attribution_not_adjudicated_actions','unit_primary':'PROCESS/CREATE','unit_secondary':'SHELL/COMMAND','access_mask_boundary':'unsupported','script_hashes':{p.name:sha(p.read_bytes()) for p in Path(__file__).parent.glob('*.py')},'python':platform.python_version(),'label_commit':COMMIT}
    meta=get('https://entrepot.recherche.data.gouv.fr/api/datasets/:persistentId/?persistentId=doi:10.57745/UXCWOC').json()
    version=meta['data']['latestVersion'];audit['dataset_version']=[version['versionNumber'],version['versionMinorNumber']]
    df=next(x['dataFile'] for x in version['files'] if x['dataFile']['id']==713542)
    audit['benign_archive_metadata']=df
    entries=[]
    for page in range(1,10):
        batch=get(API+f'/repository/tree?path=labelling/host/ground_truths&per_page=100&page={page}&ref={COMMIT}').json();entries+=batch
        if len(batch)<100:break
    mapping={e['name'].split('_evts_')[1].split('.')[0]:e['name'].split('_')[3] for e in entries if e['name'].startswith('ground_truth_corrected_sc') and '_evts_sysclient' in e['name']}
    b=git('labelling/host/ground_truths/ground_truth_corrected_all_evts.json.gz');assert sha(b)==LABEL_SHA
    audit['label_archive_sha256']=sha(b)
    (ROOT/'labels.json.gz').write_bytes(b);del b
    rows=[];counts=collections.Counter();creation=collections.defaultdict(list);fields=collections.defaultdict(collections.Counter);allids=set()
    for line,raw in enumerate(gzip.open(ROOT/'labels.json.gz','rb'),1):
        e=json.loads(raw.decode('utf-8'));h=host(e['hostname']);unit=e['object']+'/'+e['action'];sc=mapping[h]
        k=(h,e['id']);assert k not in allids;allids.add(k);counts[sc]+=1;fields[unit].update(e['properties'].keys())
        if unit=='PROCESS/CREATE':creation[h].append((e['pid'],e['objectID'],e['timestamp']))
        if unit not in UNITS:continue
        text=payload(e)
        if not str(e['properties'].get('command_line' if unit=='PROCESS/CREATE' else 'payload','')).strip():continue
        rows.append({'id':sha((h+':'+e['id']).encode()),'host':h,'partition':sc,'unit':unit,'y':1,'text':text,'payload_sha256':sha(text.encode()),'provenance':{'source':'upstream_label_archive','line':line,'raw_sha256':sha(raw),'archive_sha256':LABEL_SHA}})
    csvcounts=collections.Counter();csvpids=collections.defaultdict(set);csvhash={}
    for sc in ('sc1','sc2','sc3'):
        name=f'labelling/host/ground_truths/ground_truth_corrected_{sc}_updated.csv';b=git(name);csvhash[name]=sha(b)
        for line in b.decode().splitlines():
            if not line.strip() or line.startswith('#'):continue
            parts=line.split(',');h=host(parts[0]);csvcounts[h]+=1;csvpids[h].add(int(parts[1]))
    audit.update(label_counts=dict(counts),properties_by_unit={k:dict(v) for k,v in fields.items()},csv_hashes=csvhash,creation_reconciliation={h:{'creation_events':len(v),'distinct_host_pid':len({x[0] for x in v}),'distinct_object_id':len({x[1] for x in v}),'csv_rows':csvcounts[h],'creation_pids_absent_from_csv':len({x[0] for x in v}-csvpids[h]),'repeated_pid_creation_events':len(v)-len({x[0] for x in v})} for h,v in creation.items()})
    dump('collection_audit.json',audit)
    print('Labels parsed',dict(counts),'eligible rows',len(rows),flush=True)
    url='https://entrepot.recherche.data.gouv.fr/api/access/datafile/713542';rf=RangeFile(url,df['filesize'])
    members=[]
    with tarfile.open(fileobj=rf,mode='r:') as tar:
        for m in tar:
            if m.isfile() and m.name.endswith('.json.gz'):
                match=re.search(r'(sysclient\d+)\.json.gz$',m.name,re.I)
                if not match:continue
                h=host(match[1]);members.append({'name':m.name,'offset':m.offset_data,'size':m.size,'host':h,'group':m.name.split('/')[-2]})
            if len(members) and len(members)%100==0:print('Indexed members',len(members),flush=True)
    groups=collections.defaultdict(list)
    for m in members:
        if m['host'] not in mapping:groups[m['group']].append(m)
    selected=[]
    for group,ms in sorted(groups.items()):selected+=sorted(ms,key=lambda m:sha(('42:'+m['host']).encode()))[:3]
    audit['archive_member_count']=len(members);audit['selected_hosts']=[m['host'] for m in selected];audit['whole_archive_md5_verified']=False;audit['sampling']='3 hash-priority non-attributed clients per available AIA group; 8 hash-priority events per host/unit/hour after whole member scan'
    dump('collection_audit.json',audit)
    populations=collections.Counter();memberproof=[];total_lines=0
    for idx,m in enumerate(selected):
        tmp=ROOT/'member.json.gz';r=get(url,headers={'Range':f"bytes={m['offset']}-{m['offset']+m['size']-1}"},stream=True)
        expected=f"bytes {m['offset']}-{m['offset']+m['size']-1}/{df['filesize']}"
        if r.status_code!=206 or r.headers.get('Content-Range')!=expected:raise ValueError('Member range mismatch')
        digest=hashlib.sha256();n=0
        with tmp.open('wb') as f:
            for chunk in r.iter_content(1024*1024):f.write(chunk);digest.update(chunk);n+=len(chunk)
        r.close();assert n==m['size'];reservoirs={};observed=collections.Counter()
        with gzip.open(tmp,'rb') as f:
            for lineno,raw in enumerate(f,1):
                total_lines+=1;e=json.loads(raw.decode('utf-8'));assert host(e['hostname'])==m['host']
                assert e['timestamp'].startswith('2019-09-16')
                unit=e['object']+'/'+e['action']
                if unit not in UNITS:continue
                observed[unit]+=1
                if not str(e['properties'].get('command_line' if unit=='PROCESS/CREATE' else 'payload','')).strip():continue
                hour=e['timestamp'][11:13];key=unit+'|'+hour;populations[m['host']+'|'+key]+=1
                sample=reservoirs.setdefault(key,PrioritySample(8));text=payload(e)
                row={'id':sha((m['host']+':'+e['id']).encode()),'host':m['host'],'partition':host_partition(m['host'],mapping),'unit':unit,'y':0,'text':text,'payload_sha256':sha(text.encode()),'provenance':{'source':'doi:10.57745/EG2WAI','member':m['name'],'line':lineno,'raw_sha256':sha(raw),'member_sha256':digest.hexdigest()},'hour':hour}
                sample.add(m['host']+':'+e['id'],row)
        for sample in reservoirs.values():rows+=sample.rows()
        memberproof.append({**m,'sha256':digest.hexdigest(),'gzip_eof_verified':True,'lines':lineno,'unit_counts':dict(observed)})
        tmp.unlink();print('Member complete',idx+1,'/',len(selected),'rows',len(rows),flush=True)
        if idx%5==0:dump('collection_progress.json',{'members_complete':idx+1,'members_selected':len(selected),'rows':len(rows)})
    target=ROOT/'records.jsonl'
    with target.open('w') as f:
        for row in rows:f.write(json.dumps(row)+'\n')
    audit.update(status='collected_not_evaluated',finished_utc=datetime.now(timezone.utc).isoformat(),member_provenance=memberproof,stratum_populations=dict(populations),sample_counts=dict(collections.Counter(r['unit']+'|'+str(r['y']) for r in rows)),records_sha256=sha(target.read_bytes()),records=len(rows),total_benign_lines_scanned=total_lines,host_to_campaign=mapping)
    dump('collection_audit.json',audit)
    print('COLLECTION COMPLETE',audit['sample_counts'],flush=True)
if __name__=='__main__':main()
